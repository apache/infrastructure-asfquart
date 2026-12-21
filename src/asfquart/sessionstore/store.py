"""The store: asfquart's session-store interface, kept in a SQLite database.

How it serves several processes
-------------------------------
Every process of the application opens the same database file, and SQLite's own locking, which
the kernel enforces between processes, is what keeps them from treading on each other. A worker
that dies gives up its locks with its file descriptors, so it cannot leave the store locked.
The database is in write-ahead mode: a read never waits for a write, and a write waits only for
another write, for as long as that one's transaction takes.

How it stays out of the event loop's way
----------------------------------------
``sqlite3`` blocks, so each process has one worker thread that owns the process's connection.
A store operation is handed to that thread as one function, which runs from its first statement
to its commit without returning to the event loop. Nothing else can therefore happen on the
connection in the middle of a transaction, a request that is cancelled cannot leave one open,
and the write lock is held for the time the statements take and no longer.

Fork
----
A SQLite connection must not be carried across ``fork()``. The store opens its connection on
first use, and closes it just before any fork, so that neither side inherits one; each opens a
new connection when it next needs it. A store made before the workers start is therefore safe.
"""

import asyncio
import contextlib
import dataclasses
import json
import logging
import os
import pathlib
import queue
import sqlite3
import threading
import time
import typing
import weakref

import asfquart.session

from . import files
from .files import StoreError

LOGGER = logging.getLogger(__name__)

SCHEMA_VERSION = 1
DEFAULT_MAX_IDLE = 86400  # seconds a session may go unused
DEFAULT_MAX_AGE = 7 * 86400  # seconds a session may last, used or not
DEFAULT_TOUCH_INTERVAL = 60  # how often, at most, the time a session was last used is written
DEFAULT_PURGE_INTERVAL = 300  # how often, at most, ended sessions are swept out
DEFAULT_BUSY_TIMEOUT = 5.0  # how long a write waits for another process's write

T = typing.TypeVar("T")
Job = typing.Callable[[sqlite3.Connection], T]

_STOP: typing.Any = object()

# Whether a session has ended, in SQL: SessionStore._ended() is the same test in Python. A limit of
# 0 is no limit. The statements below are put together from this constant and nothing else, which
# is why the warnings about building SQL from strings are turned off for them.
_ENDED_SQL = "((:idle > 0 AND last_used < :now - :idle) OR (:age > 0 AND created < :now - :age))"
_DELETE_ENDED = f"DELETE FROM sessions WHERE {_ENDED_SQL}"  # noqa: S608
_DELETE_IF_ENDED = f"DELETE FROM sessions WHERE hsid = :hsid AND {_ENDED_SQL}"  # noqa: S608
_COUNT_LIVE = f"SELECT count(*) FROM sessions WHERE NOT {_ENDED_SQL}"  # noqa: S608
_SELECT_LIVE = f"SELECT uid, created, last_used FROM sessions WHERE NOT {_ENDED_SQL}"  # noqa: S608

# Guards every store's worker: starting it, handing it a job, and stopping it. It is held across
# a fork, so that no thread can start a worker (and with it a connection) while one is under way.
_LOCK = threading.Lock()
# One database is set up by one thread of this process at a time; files.setup_lock() does the
# same between processes.
_SETUP_LOCK = threading.Lock()
_STORES: "weakref.WeakSet[SessionStore]" = weakref.WeakSet()


def _before_fork() -> None:
    _LOCK.acquire()
    for store in list(_STORES):
        try:
            store._stop_worker()
        except Exception:  # a fork must not fail because a store could not be closed
            LOGGER.exception("could not close the session store before a fork")


def _after_fork() -> None:
    _LOCK.release()


os.register_at_fork(before=_before_fork, after_in_parent=_after_fork, after_in_child=_after_fork)


def _deliver(future: asyncio.Future[typing.Any] | None, result: typing.Any, error: BaseException | None) -> None:
    """Gives a job's outcome to whoever awaits it, from the worker thread."""
    if future is None:
        return

    def settle() -> None:
        if future.done():  # the caller was cancelled, and is no longer waiting
            return
        if error is not None:
            future.set_exception(error)
        else:
            future.set_result(result)

    with contextlib.suppress(RuntimeError):  # that event loop has closed
        future.get_loop().call_soon_threadsafe(settle)


class _Worker:
    """The thread that owns one process's connection, and runs the store's jobs one at a time."""

    def __init__(self, connect: typing.Callable[[], sqlite3.Connection]) -> None:
        self.pid = os.getpid()
        self._connect = connect
        self._jobs: queue.SimpleQueue[tuple[asyncio.Future[typing.Any] | None, typing.Any]] = queue.SimpleQueue()
        # A daemon, so that an application which never closes its store can still exit
        self._thread = threading.Thread(target=self._run, name="sessionstore", daemon=True)
        self._thread.start()

    def submit(self, job: typing.Any) -> asyncio.Future[typing.Any]:
        future = asyncio.get_running_loop().create_future()
        self._jobs.put((future, job))
        return future

    def stop(self) -> None:
        """Lets the jobs already handed over finish, closes the connection, and waits for that."""
        self._jobs.put((None, _STOP))
        self._thread.join()

    def _run(self) -> None:
        conn: sqlite3.Connection | None = None
        while True:
            future, job = self._jobs.get()
            if job is _STOP:
                error: BaseException | None = None
                if conn is not None:
                    try:
                        conn.close()
                    except sqlite3.Error as failure:
                        error = failure
                _deliver(future, None, error)
                return
            try:
                if conn is None:
                    conn = self._connect()  # tried again by the next job, if it fails
                result = job(conn)
            except BaseException as failure:  # whatever it is, it is the caller's to see
                if conn is not None and conn.in_transaction:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                _deliver(future, None, failure)
            else:
                _deliver(future, result, None)


@contextlib.contextmanager
def _transaction(conn: sqlite3.Connection) -> typing.Iterator[None]:
    """A write transaction. It takes the write lock at once, waiting for another process's
    transaction if need be, so that what it reads cannot change before it writes."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


@dataclasses.dataclass(frozen=True)
class SessionInfo:
    """What the store tells about a session. It has no session id in it, hashed or otherwise."""

    uid: str | None
    created: float  # when the user logged in, in seconds since the epoch
    last_used: float  # when the session was last used, to within the store's touch interval
    expires: float | None  # when it ends if it is not used again; None if the store has no limits


def provider_data(session: asfquart.session.ClientSession) -> dict[str, typing.Any]:
    """The dictionary a ClientSession would have been made from.

    A ClientSession does not turn back into its own input: it holds the provider's ``pmcs`` as
    ``committees``, for one. This is that way back, taken from the session's attributes, which
    are what asfquart's requirements read, so ``ClientSession(provider_data(s)) == s``. Only
    the attributes a ClientSession sets itself are kept; anything else an application wants to
    keep belongs in ``metadata``."""
    return {
        "uid": session.uid,
        "dn": session.dn,
        "fullname": session.fullname,
        "email": session.email,
        "isMember": session.is_member,
        "isChair": session.is_chair,
        "isRoot": session.is_root,
        "pmcs": session.committees,
        "projects": session.projects,
        "mfa": session.mfa,
        "roleaccount": session.is_role,
        "metadata": session.metadata,
    }


def _encode(data: dict[str, typing.Any]) -> str:
    """Session data as it is stored. Raises TypeError or ValueError for what JSON cannot hold."""
    return json.dumps(data, allow_nan=False, separators=(",", ":"))


def _owner(data: dict[str, typing.Any]) -> str | None:
    uid = data.get("uid")
    return uid if isinstance(uid, str) else None


def _limit(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError(f"{name} must be a number of seconds, 0 or more; got {value!r}")
    return value


class SessionStore:
    """Sessions in a SQLite database that every process of the application shares.

    Use ``MemoryStore`` or ``DiskStore``, which are this class with the directory and the
    durability settings chosen. All processes of an application must give the store the same
    directory and the same limits.

    The class defines neither ``__len__`` nor ``__bool__``, on purpose: asfquart tests for a
    store with ``if app.sessions:``, and a store that is false while it is empty is taken for
    no store. Ask ``count()`` for the number of sessions.
    """

    def __init__(
        self,
        directory: str | os.PathLike[str],
        *,
        memory: bool = False,
        max_idle: float = DEFAULT_MAX_IDLE,
        max_age: float = DEFAULT_MAX_AGE,
        touch_interval: float | None = None,
        purge_interval: float = DEFAULT_PURGE_INTERVAL,
        busy_timeout: float = DEFAULT_BUSY_TIMEOUT,
        clock: typing.Callable[[], float] | None = None,
    ) -> None:
        """``max_idle`` and ``max_age`` are in seconds, and 0 means no limit. ``touch_interval``
        is how often, at most, a session's last use is written down: a minute, or a tenth of
        ``max_idle`` if that is less, unless given. ``purge_interval`` is how often, at most,
        ended sessions are swept out, by whichever process notices first; 0 leaves that to
        ``purge()``. ``busy_timeout`` is how long a write waits for another process's write
        before it fails. ``clock`` is for tests: it stands in for ``time.time``, and must be the
        wall clock in every process."""
        self.directory = pathlib.Path(directory).absolute()
        self.path = self.directory / files.DATABASE_NAME
        self.memory = memory
        self.max_idle = _limit("max_idle", max_idle)
        self.max_age = _limit("max_age", max_age)
        if touch_interval is None:
            touch_interval = min(DEFAULT_TOUCH_INTERVAL, max_idle / 10) if max_idle > 0 else DEFAULT_TOUCH_INTERVAL
        self.touch_interval = _limit("touch_interval", touch_interval)
        self.purge_interval = _limit("purge_interval", purge_interval)
        self.busy_timeout = _limit("busy_timeout", busy_timeout)
        # time.time is looked up at each call, so that a test which replaces it is obeyed
        self._clock = clock if clock is not None else (lambda: time.time())
        self._worker: _Worker | None = None
        self._sweep_due = 0.0  # on the store's clock; only the worker thread touches it
        _STORES.add(self)

    def __repr__(self) -> str:
        kind = "memory" if self.memory else "disk"
        return f"<{type(self).__name__} {kind} {self.directory}>"

    # -- the connection ----------------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        """Opens this process's connection, setting the database up if it is new. Runs in the
        worker thread."""
        with _SETUP_LOCK:
            directory_fd = files.open_directory(self.directory)
            try:
                with files.setup_lock(directory_fd):
                    files.prepare_database_file(directory_fd, self.directory)
                    if self.memory and files.is_memory_backed(self.directory) is False:
                        LOGGER.warning(
                            "the in-memory session store's directory %s is not on a memory filesystem:"
                            " sessions will be written to disk",
                            self.directory,
                        )
                    # isolation_level=None: no transaction is opened behind our back
                    conn = sqlite3.connect(self.path, timeout=self.busy_timeout, isolation_level=None)
                    try:
                        self._configure(conn)
                        self._migrate(conn)
                    except BaseException:
                        conn.close()
                        raise
                    return conn
            finally:
                os.close(directory_fd)

    def _configure(self, conn: sqlite3.Connection) -> None:
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if str(mode).lower() != "wal":
            # Still correct, as SQLite then locks the whole file for each write, but slower.
            # It happens on filesystems that cannot share memory between processes.
            LOGGER.warning("the session database %s could not use write-ahead logging (%s)", self.path, mode)
        # Memory: nothing to make durable. Disk: safe against a crash of the application, and
        # against a power cut the last moments' changes may be lost, but the database is not.
        conn.execute(f"PRAGMA synchronous = {'OFF' if self.memory else 'NORMAL'}")
        # A session that has ended is overwritten, not left in the file's free pages
        conn.execute("PRAGMA secure_delete = ON")

    def _migrate(self, conn: sqlite3.Connection) -> None:
        with _transaction(conn):
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value) WITHOUT ROWID")
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            version = int(row[0]) if row is not None else 0
            if version > SCHEMA_VERSION:
                raise StoreError(
                    f"the session database {self.path} has schema {version}, and this code knows"
                    f" {SCHEMA_VERSION}: it was written by a newer version"
                )
            if version < 1:
                conn.execute(
                    "CREATE TABLE sessions ("
                    " hsid TEXT PRIMARY KEY,"  # the SHA3-256 of the session id, as asfquart gives it
                    " uid TEXT,"
                    " created REAL NOT NULL,"
                    " last_used REAL NOT NULL,"
                    " data TEXT NOT NULL"  # JSON: the dictionary a ClientSession is made from
                    ") WITHOUT ROWID"
                )
                conn.execute("CREATE INDEX sessions_uid ON sessions (uid)")
                conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema', ?)", (SCHEMA_VERSION,))

    def _submit(self, job: Job[T]) -> asyncio.Future[T]:
        with _LOCK:
            if self._worker is not None and self._worker.pid != os.getpid():
                # A fork that went around Python's fork hooks. The worker's thread does not
                # exist here; its connection is the parent's and is left alone, unclosed.
                _ORPHANS.append(self._worker)
                self._worker = None
            if self._worker is None:
                self._worker = _Worker(self._connect)
            return self._worker.submit(job)

    def _stop_worker(self) -> None:
        """Closes this process's connection. The caller holds _LOCK."""
        worker, self._worker = self._worker, None
        if worker is not None and worker.pid == os.getpid():
            worker.stop()

    async def close(self) -> None:
        """Closes this process's connection to the store, once the operations under way have
        finished. The sessions stay, and the store opens again if it is used again."""
        with _LOCK:
            worker, self._worker = self._worker, None
        if worker is not None and worker.pid == os.getpid():
            await asyncio.get_running_loop().run_in_executor(None, worker.stop)

    # -- time limits -------------------------------------------------------------------------------

    def _ended(self, created: float, last_used: float, now: float) -> bool:
        return (self.max_idle > 0 and last_used < now - self.max_idle) or (
            self.max_age > 0 and created < now - self.max_age
        )

    def _limits(self, now: float) -> dict[str, typing.Any]:
        return {"now": now, "idle": self.max_idle, "age": self.max_age}

    def _expires(self, created: float, last_used: float) -> float | None:
        ends = []
        if self.max_idle > 0:
            ends.append(last_used + self.max_idle)
        if self.max_age > 0:
            ends.append(created + self.max_age)
        return min(ends) if ends else None

    def _delete_ended(self, conn: sqlite3.Connection, now: float) -> int:
        return conn.execute(_DELETE_ENDED, self._limits(now)).rowcount

    def _sweep(self, conn: sqlite3.Connection, now: float, *, force: bool = False) -> int:
        """Removes the sessions that have ended, unless some process did so within the purge
        interval. Returns how many were removed, and sets when this process next looks."""
        removed = 0
        wait = self.purge_interval
        with _transaction(conn):
            row = conn.execute("SELECT value FROM meta WHERE key = 'last_purge'").fetchone()
            since = now - float(row[0]) if row is not None else None
            # A negative 'since' is a clock that was set back: sweep, and record the new time
            if force or since is None or not 0 <= since < self.purge_interval:
                removed = self._delete_ended(conn, now)
                conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('last_purge', ?)", (now,))
            else:
                wait = self.purge_interval - since
        self._sweep_due = now + wait
        return removed

    def _sweep_if_due(self, conn: sqlite3.Connection, now: float) -> None:
        """The housekeeping that create() and validate() do in passing. It costs a comparison
        until the interval has passed, and then one process does the work: the others find the
        time it wrote and wait for the next round. A failure here is logged and goes no further,
        as the operation that triggered it has already succeeded."""
        # Not yet due. A due time further off than one interval is a clock that was set back,
        # and does not put the sweep off.
        if self.purge_interval <= 0 or 0 < self._sweep_due - now <= self.purge_interval:
            return
        try:
            removed = self._sweep(conn, now)
        except sqlite3.Error:
            LOGGER.warning("removing ended sessions failed; it will be tried again", exc_info=True)
            self._sweep_due = now + min(self.purge_interval, 60)
        else:
            if removed:
                LOGGER.info("removed %d ended session(s)", removed)

    # -- asfquart's interface ----------------------------------------------------------------------

    async def create(self, hsid: str, session_data: dict[str, typing.Any]) -> None:
        """Saves a new session. Raises TypeError or ValueError, before anything is saved, for
        data that is not a dictionary or that JSON cannot hold."""
        if isinstance(session_data, asfquart.session.ClientSession):
            session_data = provider_data(session_data)  # it would not read back as itself otherwise
        if not isinstance(session_data, dict):
            raise TypeError(f"session data must be a dictionary, not {type(session_data).__name__}")
        text, uid, now = _encode(session_data), _owner(session_data), self._clock()

        def job(conn: sqlite3.Connection) -> None:
            conn.execute(
                "INSERT OR REPLACE INTO sessions (hsid, uid, created, last_used, data) VALUES (?, ?, ?, ?, ?)",
                (hsid, uid, now, now, text),
            )
            self._sweep_if_due(conn, now)

        await self._submit(job)

    async def validate(self, hsid: str) -> asfquart.session.ClientSession | None:
        """Returns the session, or None if there is none or it has ended. Each call returns a
        new object, so a request that changes its session does not change the store's."""
        now = self._clock()

        def job(conn: sqlite3.Connection) -> str | None:
            row = conn.execute("SELECT created, last_used, data FROM sessions WHERE hsid = ?", (hsid,)).fetchone()
            text: str | None = None
            if row is not None:
                created, last_used, text = row
                if self._ended(created, last_used, now):
                    text = None
                    conn.execute(_DELETE_IF_ENDED, {"hsid": hsid, **self._limits(now)})
                elif now - last_used >= self.touch_interval:
                    # Most requests stop before this: a read, and no write lock taken
                    conn.execute("UPDATE sessions SET last_used = ? WHERE hsid = ? AND last_used < ?", (now, hsid, now))
            self._sweep_if_due(conn, now)
            return text

        text = await self._submit(job)
        return None if text is None else asfquart.session.ClientSession(json.loads(text))

    async def destroy(self, hsid: str) -> None:
        """Removes the session, if it is there."""

        def job(conn: sqlite3.Connection) -> None:
            conn.execute("DELETE FROM sessions WHERE hsid = ?", (hsid,))

        await self._submit(job)

    async def replace(self, old_hsid: str | None, new_hsid: str, session: asfquart.session.ClientSession) -> None:
        """Puts ``session`` under the new id, in place of the old session, in one step.

        The new session keeps the old one's creation time, so that replacing a session does not
        extend its life. If the old session has ended or was revoked, nothing is saved: it does
        not come back under a new id. Raises TypeError, with the old session untouched, for
        anything but a ClientSession: that is the one kind of session every process can rebuild
        from what is stored."""
        if type(session) is not asfquart.session.ClientSession:
            raise TypeError(
                "this store keeps sessions as JSON and can only replace a session with an"
                f" asfquart.session.ClientSession, not {type(session).__name__}"
            )
        data = provider_data(session)
        text, uid, now = _encode(data), _owner(data), self._clock()

        def job(conn: sqlite3.Connection) -> None:
            with _transaction(conn):
                created = now
                if old_hsid is not None:
                    old = conn.execute("SELECT created, last_used FROM sessions WHERE hsid = ?", (old_hsid,)).fetchone()
                    if old is None:
                        return
                    conn.execute("DELETE FROM sessions WHERE hsid = ?", (old_hsid,))
                    if self._ended(old[0], old[1], now):
                        return
                    created = old[0]
                conn.execute(
                    "INSERT OR REPLACE INTO sessions (hsid, uid, created, last_used, data) VALUES (?, ?, ?, ?, ?)",
                    (new_hsid, uid, created, now, text),
                )

        await self._submit(job)

    # -- for the application: not part of asfquart's interface -------------------------------------

    async def purge(self) -> int:
        """Removes the sessions that have ended, now. Returns how many there were."""
        now = self._clock()
        return await self._submit(lambda conn: self._sweep(conn, now, force=True))

    async def revoke(self, uid: str) -> int:
        """Ends every session of one user, in every process. Returns how many there were."""

        def job(conn: sqlite3.Connection) -> int:
            return conn.execute("DELETE FROM sessions WHERE uid = ?", (uid,)).rowcount

        return await self._submit(job)

    async def revoke_all(self) -> int:
        """Ends every session. Returns how many there were."""

        def job(conn: sqlite3.Connection) -> int:
            # "WHERE true" keeps SQLite from truncating the table, which would not report a count
            return conn.execute("DELETE FROM sessions WHERE true").rowcount

        return await self._submit(job)

    async def count(self) -> int:
        """How many sessions there are that have not ended."""
        now = self._clock()

        def job(conn: sqlite3.Connection) -> int:
            return conn.execute(_COUNT_LIVE, self._limits(now)).fetchone()[0]

        return await self._submit(job)

    async def sessions(self, uid: str | None = None) -> list[SessionInfo]:
        """The sessions that have not ended, oldest first: of one user, or of everybody."""
        now = self._clock()

        def job(conn: sqlite3.Connection) -> list[SessionInfo]:
            sql = _SELECT_LIVE
            params = self._limits(now)
            if uid is not None:
                sql += " AND uid = :uid"
                params["uid"] = uid
            rows = conn.execute(sql + " ORDER BY created, uid", params).fetchall()
            return [SessionInfo(owner, created, used, self._expires(created, used)) for owner, created, used in rows]

        return await self._submit(job)


# Workers found to belong to another process (see _submit). Kept, so that their connections
# are never closed here.
_ORPHANS: list[_Worker] = []


class DiskStore(SessionStore):
    """Sessions in a database on disk. They outlive a restart of the application and a reboot.

    ``directory`` is the store's own: it is created ``0700`` if it is not there, and refused if
    anybody else can get into it."""

    def __init__(self, directory: str | os.PathLike[str], **options: typing.Any) -> None:
        super().__init__(directory, memory=False, **options)


class MemoryStore(SessionStore):
    """Sessions in memory: a database on a memory filesystem, shared by every process.

    They outlive a restart of the application, and end when the machine is rebooted. Nothing is
    written to disk, unless the system swaps.

    With no ``directory`` the store uses ``/dev/shm/<name>-<uid>``, so two applications on one
    host need different names (asfquart's ``app.app_id`` is a good one). On a system without
    ``/dev/shm``, name a directory on a memory filesystem."""

    def __init__(
        self, directory: str | os.PathLike[str] | None = None, *, name: str = "asfquart", **options: typing.Any
    ) -> None:
        if directory is None:
            directory = files.default_memory_directory(name)
        super().__init__(directory, memory=True, **options)
