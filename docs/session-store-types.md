# Session store types

An asfquart application can keep its sessions in one of four places. This page says what each
is good for, and how to plug each one into an application.

| Type | Sessions are kept | End a session from the server | Shared by several processes | After a restart | After a reboot |
|---|---|---|---|---|---|
| [Cookie](#cookie-sessions-no-store) (the default) | in the browser's cookie | no | yes | kept | kept |
| [`MemoryStore`](#memorystore-in-memory) | in memory, on the server | yes | yes | kept | gone |
| [`DiskStore`](#diskstore-on-disk) | on disk, on the server | yes | yes | kept | kept |
| [A store of your own](#a-store-of-your-own) | wherever it puts them | yes | if it shares them | up to the store | up to the store |

`MemoryStore` and `DiskStore` come with asfquart, in `asfquart.sessionstore`. They need a
POSIX system, are tested on Linux, and add no dependency: they use SQLite from Python's
standard library.

## Which one

- **Cookie sessions** need nothing, and are what an application gets if it does nothing. The
  price is that the application has no record of its sessions. It cannot end one, cannot see
  who is logged in, and a copy of a cookie taken before a logout still works until it expires.
- **`MemoryStore`** is the one to start with when the application should be able to end a
  session: an account that was disabled, a user who reports a stolen laptop, a logout that
  really logs out. Nothing about a session is written to disk, and a reboot logs everybody out.
- **`DiskStore`** is the same store with its file on disk, for an application whose users
  should stay logged in across a reboot.
- **A store of your own** is for sessions that belong in a service the application already
  has, such as its database, or that must be shared between several hosts.

## What every store has in common

Plugging in a store is always the same four steps.

1. **Give the store to the application** after constructing it, and before the first request:

   ```python
   app = asfquart.construct("myapp")
   app.sessions = store
   ```

2. **Change sessions with the asynchronous functions.** Reading is the same with a store as
   without one: `asfquart.session.read()`, `@asfquart.auth.require` and the OAuth endpoint all
   use the store. Changing is not:

   | Without a store | With a store |
   |---|---|
   | `asfquart.session.write(data)` | `await asfquart.session.awrite(data)` |
   | `asfquart.session.clear()` | `await asfquart.session.aclear()` |
   | | `await asfquart.session.areplace(session)` |

   `write()` and `clear()` raise a `RuntimeError` when the application has a store. `awrite()`
   and `aclear()` also work without one, so an application that uses them throughout can move
   between cookie sessions and a store by changing one line.

3. **Give the store the time limits.** asfquart's `MAX_SESSION_AGE` and `MAX_SESSION_IDLE`
   settings are applied by asfquart to sessions in the cookie. With a store they are not used:
   the store applies its own limits. See [Time limits](#time-limits) below.

4. **Keep the application secret.** The cookie that carries the session id is still signed
   with it. See [The application secret](app-secret.md).

## Cookie sessions (no store)

```python
import asfquart

app = asfquart.construct("myapp")
```

That is all: `app.sessions` is `None`, and the whole session travels in the cookie. The time
limits come from the configuration, and are described in [Session handling](sessions.md).

To go back from a store to cookie sessions, remove the line that sets `app.sessions`.
Everybody then logs in once more.

## `MemoryStore`: in memory

```python
import asfquart
import asfquart.sessionstore

app = asfquart.construct("myapp")
app.sessions = asfquart.sessionstore.MemoryStore(name=app.app_id)


@app.after_serving
async def close_sessions():
    await app.sessions.close()
```

`asfquart.sessionstore` is imported by name: `import asfquart` does not load it.

The sessions are in a small database on a memory filesystem, which every process of the
application opens. They are still there after the application restarts, and are gone after a
reboot.

**Where it is.** With no directory, the store uses `/dev/shm/<name>-<uid>`, where `<uid>` is
the numeric id of the user the application runs as. Two applications on one host need
different names, which is why the example passes `app.app_id`. The store makes the directory
itself, readable by that user only, and refuses to use one that somebody else made.

To put it elsewhere, name a directory on a memory filesystem as the first argument. Under
systemd, a runtime directory is a good choice:

```ini
[Service]
User=myapp
RuntimeDirectory=myapp
RuntimeDirectoryPreserve=yes
```

```python
app.sessions = asfquart.sessionstore.MemoryStore("/run/myapp/sessions")
```

`RuntimeDirectoryPreserve=yes` keeps the directory when the service stops, so that a restart
does not log anybody out.

**Run the application as a system user** when the store is in `/dev/shm`. For an ordinary
user account, systemd-logind removes the user's files there when their last login session
ends (`RemoveIPC=yes`, the default), which takes the store away under the running
application. System users are exempt. A runtime directory, as above, is not affected.

## `DiskStore`: on disk

```python
import asfquart
import asfquart.sessionstore

app = asfquart.construct("myapp")
app.sessions = asfquart.sessionstore.DiskStore("/var/lib/myapp/sessions")


@app.after_serving
async def close_sessions():
    await app.sessions.close()
```

The directory is the store's own: give it one that holds nothing else. The store creates it
if it is missing, readable by the application's user only.

The sessions outlive a reboot. Leave the directory out of backups: a session that is restored
from a backup is one that may have been ended since.

## A store of your own

```python
app = asfquart.construct("myapp")
app.sessions = MyStore()
```

A store is any object with asynchronous `create`, `validate` and `destroy` methods.
[Session stores](session-stores.md) describes the interface, what each method must do, and
has a complete small store to read. Two things from that page are worth repeating here:

- The store must be true when tested. asfquart looks for a store with `if app.sessions:`, so
  a store that is a `dict`, or that counts its sessions in `__len__()`, is taken for no store
  while it is empty.
- The store applies the time limits. asfquart does not.

## Time limits

`MemoryStore` and `DiskStore` take the limits as arguments, in seconds:

| Argument | Default | Meaning |
|---|---|---|
| `max_idle` | 86400 (a day) | How long a session may go unused. 0: no limit. |
| `max_age` | 604800 (seven days) | How long a session may last, however much it is used. 0: no limit. |

An application that has `MAX_SESSION_IDLE` and `MAX_SESSION_AGE` in its `config.yaml` passes
them on, so that the same settings work with or without a store. This function does that, and
chooses the store by a word, which can then come from the configuration too:

```python
import asfquart
import asfquart.session
import asfquart.sessionstore


def session_store(app, kind="memory", directory=None):
    """The session store for an app: "memory", "disk", or "cookie" for none."""
    if kind == "cookie":
        return None

    def limit(setting, default):
        value = app.cfg.get(setting)
        return default if value is None else value

    limits = {
        "max_idle": limit("MAX_SESSION_IDLE", asfquart.session.DEFAULT_MAX_SESSION_IDLE),
        "max_age": limit("MAX_SESSION_AGE", asfquart.session.DEFAULT_MAX_SESSION_AGE),
    }
    if kind == "memory":
        return asfquart.sessionstore.MemoryStore(directory, name=app.app_id, **limits)
    if kind == "disk" and directory:
        return asfquart.sessionstore.DiskStore(directory, **limits)
    raise ValueError(f"unknown session store {kind!r}, or a disk store with no directory")
```

```python
app = asfquart.construct("myapp")
app.sessions = session_store(app, app.cfg.get("SESSION_STORE", "memory"), app.cfg.get("SESSION_STORE_DIR"))
```

The defaults used here are asfquart's own for cookie sessions, seven days each, so that
plugging in a store does not change how long a session lasts.

An idle limit only has an effect when it is shorter than the maximum age. It is accurate to
within a minute, or a tenth of the limit if that is less: the store writes down a session's
last use that often at most, so that an ordinary request only reads.

## Looking after the sessions

`MemoryStore` and `DiskStore` have these methods for the application. All are asynchronous,
and all act on the sessions of every process.

| Method | Does |
|---|---|
| `revoke(uid)` | Ends every session of one user. Returns how many there were. |
| `revoke_all()` | Ends every session. Returns how many there were. |
| `sessions(uid=None)` | The sessions that have not ended, oldest first: `uid`, `created`, `last_used` and `expires` for each. No session id. |
| `count()` | How many sessions have not ended. |
| `purge()` | Removes the sessions that have ended, now. The store does this by itself every few minutes. |
| `close()` | Closes this process's connection. The sessions stay. |

A session that was ended stops working at that user's next request.

From the application, for instance when an account is disabled:

```python
@app.post("/admin/users/<uid>/disable")
@asfquart.auth.require(asfquart.auth.Requirements.root)
async def disable(uid):
    await disable_account(uid)
    ended = await app.sessions.revoke(uid)
    return {"sessions_ended": ended}
```

From a script, run beside the application as the same user. It is a second process on the
same store, and the application does not have to be told:

```python
import asyncio
import sys

import asfquart.sessionstore


async def main(uid):
    store = asfquart.sessionstore.MemoryStore(name="myapp")
    print(f"ended {await store.revoke(uid)} session(s) of {uid}")
    await store.close()


asyncio.run(main(sys.argv[1]))
```

The script must name the store as the application does: the same class, the same name or
directory. Run as another user it finds no store, or is refused.

## What a session can hold

`MemoryStore` and `DiskStore` keep a session as JSON, so that every process can read what
another wrote, and so that nothing in the store is ever executed.

- `awrite(data)` takes a dictionary of what JSON can hold: strings, numbers, booleans,
  `None`, lists, and dictionaries with string keys. Anything else is a `TypeError`, raised
  before the session is saved.
- A session is read back as an `asfquart.session.ClientSession`, as it is without a store.
- `areplace(session)` takes a `ClientSession` and no other class, not even a subclass:
  anything else is a `TypeError`, and the user's session is left as it was. An application
  with a session class of its own needs a [store of its own](#a-store-of-your-own).
- What an application adds to a session goes in `metadata`, which is kept as it is.

## Several processes

`MemoryStore` and `DiskStore` are made to be shared. Every process that opens the same
directory has the same sessions, and a change by one is seen by the others at their next
request. That covers:

- a script or a scheduled job beside the application, as in the example above;
- an application that is restarted, or replaced by a new version;
- the worker processes of an application server, such as `hypercorn --workers 3`.

Give every process the same store, with the same directory and the same limits. Each process
applies the limits itself, so two that disagree about them disagree about whether a session
has ended.

**A shared session store does not by itself make an asfquart application safe to run with
several workers.** [One process](one-process.md) lists what else assumes a single process.
Two of those matter at once:

- A login through OAuth that starts in one worker and returns to another fails, because a
  login in progress is kept in the memory of the worker that started it. Once a user is logged
  in, their session works in every worker.
- All workers must have the same application secret from the start: put the token file in
  place before the first of them starts.

The processes must be on one host. For several hosts, write a
[store of your own](#a-store-of-your-own) on a database or cache server they all reach.

## Reference: how the bundled stores work

### All the arguments

`MemoryStore(directory=None, *, name="asfquart", **options)` and
`DiskStore(directory, **options)`, where the options are:

| Option | Default | Meaning |
|---|---|---|
| `max_idle` | 86400 | Seconds a session may go unused. 0: no limit. |
| `max_age` | 604800 | Seconds a session may last. 0: no limit. |
| `touch_interval` | 60, or a tenth of `max_idle` if that is less | How often, at most, the time of a session's last use is written. 0: on every use. |
| `purge_interval` | 300 | How often, at most, ended sessions are swept out in passing. 0: never; call `purge()`. |
| `busy_timeout` | 5.0 | Seconds a write waits for another process's write before it fails. |

Nothing is opened or created until the store is first used, so a store can be made before the
workers are started.

### Files and permissions

A session is as good as a login, so the store's files are for the application's user alone.

```
<directory>/                 0700
  sessions.sqlite            0600   the database
  sessions.sqlite-wal        0600   its write-ahead log
  sessions.sqlite-shm        0600   shared memory for the processes that have it open
  sessions.lock              0600   held while one process sets the database up
```

The store checks the directory and the database every time it opens them, and raises
`asfquart.sessionstore.StoreError` when either is a symbolic link, belongs to another user, or
has any permission for the group or for others. This matters most in `/dev/shm`, where any
user of the host can make a directory under the name the store is about to use.

The store never has a session id. asfquart gives it the SHA3-256 hash of the id, and that is
the key in the database: somebody who reads the database cannot turn a key back into what a
browser would have to present. The hash is never logged. The session data itself, which is
what the OAuth provider said about the user, is not encrypted.

### One database, many processes

The store is a SQLite database in write-ahead mode. SQLite locks the file with the operating
system's locks, which hold between processes and which the kernel releases when a process
dies: a worker that is killed in the middle of a write leaves no lock behind, and its half-made
change is discarded.

- Reading a session never waits. A write waits only for another write, and those take a few
  statements each.
- Replacing a session (`areplace()`) is one transaction. If two processes replace the same
  session at the same moment, one of them gets it and the other saves nothing.
- Ended sessions that nobody asks for again are swept out in passing, by whichever process
  first notices that `purge_interval` has passed. There is no background task.

`sqlite3` blocks, so each process has one thread that owns that process's connection, and each
store operation runs on it as one function, from its first statement to its commit. The event
loop is never blocked, and a request that is cancelled cannot leave a transaction open.

A SQLite connection must not be carried across `fork()`. The store closes its connection
before any fork made through Python (`os.fork()`, `multiprocessing`), and each side opens a
new one when it next uses the store.

### When something goes wrong

The store raises, and asfquart answers the request with a `500`. It does not treat a fault as
"no session": asfquart would then take the session id out of the user's cookie, and a passing
fault would log everybody out. The store opens the database again at the next request, so it
recovers by itself once the cause is gone.

| Exception | When |
|---|---|
| `asfquart.sessionstore.StoreError` | The directory or database is unsafe, as above. No memory filesystem was found for a `MemoryStore` with no directory. The database was written by a newer version. |
| `sqlite3.OperationalError` | "database is locked": a write waited longer than `busy_timeout`. "database or disk is full": the disk, or the memory filesystem, is full. |
| `sqlite3.DatabaseError` | The file is not a database. |
| `TypeError`, `ValueError` | From `awrite()` and `areplace()`, for data the store cannot keep. Nothing was saved. |

### Limits to know about

- **One host**, and not a network filesystem: SQLite's locks are not reliable there.
- **Do not remove the store's files while the application runs.** The processes that have the
  database open carry on with the removed file, and one started later makes a new one, so
  that the two have different sessions. Stop the application first, or use `revoke_all()`.
- **The clock.** Times are wall-clock times, so that all processes agree and a `DiskStore`
  survives a reboot. If the clock is set back, sessions last that much longer.
- **Size.** A session with a login's usual data takes about half a kilobyte. A `MemoryStore`
  counts against the memory filesystem it is on.
- **`MemoryStore` without `/dev/shm`.** It uses `$XDG_RUNTIME_DIR` if that is set, and
  otherwise raises `StoreError` and asks for a directory. On Linux it logs a warning when the
  directory it was given is not on tmpfs or ramfs; it still works, on disk.
