"""Session stores that serve every process of an application at once.

    import asfquart
    import asfquart.sessionstore

    app = asfquart.construct("myapp")
    app.sessions = asfquart.sessionstore.MemoryStore(name=app.app_id)        # in memory, on tmpfs
    app.sessions = asfquart.sessionstore.DiskStore("/var/lib/myapp/sessions")  # or on disk

Both are the same store, a SQLite database that all the processes open; they differ in where the
file is. See ``docs/session-store-types.md``.

This package is not loaded by ``import asfquart``: it needs a POSIX system, and asfquart itself
does not. Import it by name, as above.
"""

from .files import StoreError, default_memory_directory, is_memory_backed
from .store import DiskStore, MemoryStore, SessionInfo, SessionStore, provider_data

__all__ = [
    "DiskStore",
    "MemoryStore",
    "SessionInfo",
    "SessionStore",
    "StoreError",
    "default_memory_directory",
    "is_memory_backed",
    "provider_data",
]
