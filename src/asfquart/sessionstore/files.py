"""Where a store keeps its files, and the checks that make that place safe to use.

A store owns one directory. Its database, the database's write-ahead log and a lock file live
there and nowhere else. The directory is ``0700`` and the files ``0600``, and both must belong to
the user the application runs as: a session is as good as a login, so nobody else on the host
may read the store, and nobody else may put a file where the store will open one.

That matters most for the default home of the in-memory backend, ``/dev/shm``, which every user
can write to. A directory made there by somebody else, or a symbolic link left under the name
the store would use, is refused and never followed.
"""

import contextlib
import errno
import os
import pathlib
import re
import stat
import typing

try:
    import fcntl
except ImportError as error:  # pragma: no cover - not reached on a system the store supports
    raise ImportError("asfquart.sessionstore needs a POSIX system: there is no fcntl module here") from error

DATABASE_NAME = "sessions.sqlite"
LOCK_NAME = "sessions.lock"
SHM = pathlib.Path("/dev/shm")  # noqa: S108 - used through a directory of our own, checked below
MEMORY_FILESYSTEMS = frozenset({"tmpfs", "ramfs"})

PRIVATE_DIR = 0o700
PRIVATE_FILE = 0o600
OTHERS = 0o077  # any permission for the group or for everybody else


class StoreError(RuntimeError):
    """The store cannot be used as it is set up: an unsafe directory, no memory-backed place to
    put the in-memory backend, or a database written by a newer version."""


def default_memory_directory(name: str) -> pathlib.Path:
    """The directory an in-memory store uses when it is given none: ``/dev/shm/<name>-<uid>``,
    or the same under ``$XDG_RUNTIME_DIR`` on a system without ``/dev/shm``."""
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", name) or "asfquart"
    leaf = f"{safe}-{os.geteuid()}"
    if SHM.is_dir() and os.access(SHM, os.W_OK | os.X_OK):
        return SHM / leaf
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    if os.path.isabs(runtime) and os.path.isdir(runtime) and os.access(runtime, os.W_OK | os.X_OK):
        return pathlib.Path(runtime) / leaf
    raise StoreError(
        "no memory-backed directory found for the in-memory session store (no usable /dev/shm or"
        " $XDG_RUNTIME_DIR): give it the path of a directory on a memory filesystem"
    )


def open_directory(path: pathlib.Path) -> int:
    """Makes the store's directory if it is not there, checks that it is ours alone, and returns
    a descriptor for it. The caller closes the descriptor."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        os.mkdir(path, PRIVATE_DIR)
    except FileExistsError:
        pass  # checked below, whatever it is
    except OSError as error:
        raise StoreError(f"cannot create the session store directory {path}: {error.strerror}") from error
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
            raise StoreError(f"the session store directory {path} is a symbolic link or not a directory") from error
        raise StoreError(f"cannot open the session store directory {path}: {error.strerror}") from error
    try:
        _check_ours(os.fstat(fd), f"the session store directory {path}", "chmod 700")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _check_ours(status: os.stat_result, what: str, remedy: str) -> None:
    if status.st_uid != os.geteuid():
        raise StoreError(f"{what} belongs to another user (uid {status.st_uid})")
    if stat.S_IMODE(status.st_mode) & OTHERS:
        raise StoreError(
            f"{what} is open to other users (mode {stat.S_IMODE(status.st_mode):04o}): {remedy} it, or remove it"
        )


def prepare_database_file(directory_fd: int, directory: pathlib.Path) -> None:
    """Makes sure the database file is there with the right owner and mode before SQLite opens
    it. SQLite gives its write-ahead log and shared-memory file the mode of the database.

    An existing file is examined without being opened. Opening and closing a database file
    drops the locks that any SQLite connection of this process holds on it, which is how a
    database gets corrupted."""
    what = f"the session database {directory / DATABASE_NAME}"
    try:
        fd = os.open(
            DATABASE_NAME,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            PRIVATE_FILE,
            dir_fd=directory_fd,
        )
    except FileExistsError:
        status = os.stat(DATABASE_NAME, dir_fd=directory_fd, follow_symlinks=False)
        if not stat.S_ISREG(status.st_mode):
            raise StoreError(f"{what} is a symbolic link or not a regular file") from None
        _check_ours(status, what, "chmod 600")
    except OSError as error:
        raise StoreError(f"cannot create {what}: {error.strerror}") from error
    else:
        try:
            _check_ours(os.fstat(fd), what, "chmod 600")  # an odd umask can leave it wrong
        finally:
            os.close(fd)  # new, so no connection of this process has it open


@contextlib.contextmanager
def setup_lock(directory_fd: int) -> typing.Iterator[None]:
    """Held while one process sets a database up, so that two workers starting together do not
    both try to switch it to write-ahead logging or create its tables."""
    fd = os.open(LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, PRIVATE_FILE, dir_fd=directory_fd)
    try:
        fcntl.lockf(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # which also gives up the lock


def _unescape(field: str) -> str:
    r"""A path as /proc writes it: a space is ``\040``, and so on."""
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), field)


def filesystem_type(path: pathlib.Path, mountinfo: str = "/proc/self/mountinfo") -> str | None:
    """The type of the filesystem ``path`` is on (``tmpfs``, ``ext4``...), or None where that
    cannot be found out: this reads Linux's mount table, and other systems have none to read."""
    try:
        with open(mountinfo, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
        target = os.path.realpath(path)
    except OSError:
        return None
    best: tuple[int, str] | None = None
    for line in lines:
        head, separator, tail = line.partition(" - ")
        fields, after = head.split(), tail.split()
        if not separator or len(fields) < 5 or not after:
            continue
        mount_point = _unescape(fields[4])
        if target == mount_point or target.startswith(mount_point.rstrip("/") + "/"):
            # The longest mount point that holds the path wins; of two equal ones, the later
            # line, which is the mount that was made on top.
            if best is None or len(mount_point) >= best[0]:
                best = (len(mount_point), after[0])
    return best[1] if best else None


def is_memory_backed(path: pathlib.Path) -> bool | None:
    """Whether ``path`` is on a filesystem that lives in memory. None if that cannot be told."""
    kind = filesystem_type(path)
    return None if kind is None else kind in MEMORY_FILESYSTEMS
