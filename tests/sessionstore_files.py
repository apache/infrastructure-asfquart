#!/usr/bin/env python3
"""asfquart.sessionstore on a host shared with other users: who can read its files, what it does
with a file or a directory that somebody else put in its place, and what it lets into a log.

A session is as good as a login, so this is the part of the store that an attacker with an
account on the host would try."""

import ast
import asyncio
import logging
import os
import pathlib
import pickle
import stat
import subprocess
import sys

import pytest

import asfquart.session
import asfquart.sessionstore
from asfquart import sessionstore
from asfquart.sessionstore import files
from tests.sessionstore_helpers import BACKENDS, hsid, raw_rows

ALICE = {"uid": "alice", "fullname": "Alice Example", "isRoot": True, "pmcs": ["httpd"]}


def mode(path: pathlib.Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


# -- permissions -----------------------------------------------------------------------------------


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("umask", [0o022, 0o000])
async def test_the_directory_and_every_file_are_the_owners_alone(stores, backend, umask):
    """Whatever the umask: SQLite gives its write-ahead log and shared-memory file the mode of
    the database, so those are checked while they exist."""
    store = stores.make(backend)
    previous = os.umask(umask)
    try:
        await store.create(hsid("a"), ALICE)
        await store.validate(hsid("a"))
    finally:
        os.umask(previous)
    assert mode(store.directory) == 0o700
    names = sorted(path.name for path in store.directory.iterdir())
    assert names == ["sessions.lock", "sessions.sqlite", "sessions.sqlite-shm", "sessions.sqlite-wal"]
    for name in names:
        assert mode(store.directory / name) == 0o600, name


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("loose", [0o755, 0o750, 0o701, 0o777])
async def test_a_directory_that_others_can_enter_is_refused(stores, backend, loose):
    store = stores.make(backend)
    store.directory.mkdir(parents=True)
    store.directory.chmod(loose)
    with pytest.raises(sessionstore.StoreError, match="open to other users"):
        await store.create(hsid("a"), ALICE)
    assert list(store.directory.iterdir()) == []  # and nothing was put in it


@pytest.mark.parametrize("backend", BACKENDS)
async def test_a_directory_of_another_user_is_refused(stores, backend, monkeypatch):
    """Somebody who knows the name the store will use can make the directory first. To the
    store that looks like this: a directory that is there, and is not its own."""
    store = stores.make(backend)
    store.directory.mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(sessionstore.StoreError, match="belongs to another user"):
        await store.create(hsid("a"), ALICE)
    assert list(store.directory.iterdir()) == []


@pytest.mark.parametrize("backend", BACKENDS)
async def test_a_symbolic_link_in_place_of_the_directory_is_not_followed(stores, backend, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    store = stores.make(backend)
    store.directory.parent.mkdir(parents=True, exist_ok=True)
    store.directory.symlink_to(elsewhere, target_is_directory=True)
    try:
        with pytest.raises(sessionstore.StoreError, match="symbolic link"):
            await store.create(hsid("a"), ALICE)
        assert list(elsewhere.iterdir()) == []
    finally:
        store.directory.unlink()


@pytest.mark.parametrize("backend", BACKENDS)
async def test_a_symbolic_link_in_place_of_the_database_is_not_followed(stores, backend, tmp_path):
    target = tmp_path / "target.sqlite"
    target.write_bytes(b"")
    target.chmod(0o600)
    store = stores.make(backend)
    store.directory.mkdir(parents=True, mode=0o700)
    store.path.symlink_to(target)
    with pytest.raises(sessionstore.StoreError, match="symbolic link"):
        await store.create(hsid("a"), ALICE)
    assert target.read_bytes() == b""


@pytest.mark.parametrize("backend", BACKENDS)
@pytest.mark.parametrize("loose", [0o644, 0o640, 0o606, 0o666])
async def test_a_database_that_others_can_read_or_write_is_refused(stores, backend, loose):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.close()
    store.path.chmod(loose)
    with pytest.raises(sessionstore.StoreError, match="open to other users"):
        await store.validate(hsid("a"))


@pytest.mark.parametrize("backend", BACKENDS)
async def test_the_database_is_examined_without_being_opened(stores, backend, monkeypatch):
    """Opening and closing a database file drops the locks every SQLite connection of the
    process holds on it. An existing database must only ever be opened by SQLite."""
    first = stores.make(backend)
    await first.create(hsid("a"), ALICE)
    opened: list[str] = []
    real_open = os.open

    def watching(path, flags, *args, **kwargs):
        try:
            fd = real_open(path, flags, *args, **kwargs)
        except OSError:
            raise
        else:
            opened.append(os.fspath(path))
            return fd

    monkeypatch.setattr(os, "open", watching)
    second = stores.make(backend, first.directory)
    assert (await second.validate(hsid("a"))).uid == "alice"
    monkeypatch.undo()
    assert files.DATABASE_NAME not in [os.path.basename(path) for path in opened]
    assert files.LOCK_NAME in opened


# -- where the in-memory store goes ----------------------------------------------------------------


def test_the_default_directory_is_under_dev_shm_and_named_for_the_user():
    if not files.SHM.is_dir():
        pytest.skip("no /dev/shm here")
    path = sessionstore.default_memory_directory("myapp")
    assert path == files.SHM / f"myapp-{os.geteuid()}"
    assert str(files.SHM) == "/dev/shm"


@pytest.mark.parametrize(
    "name, leaf",
    [
        ("../../etc", "______etc"),
        ("my app/1", "my_app_1"),
        (".hidden", "_hidden"),
        ("", "asfquart"),
        ("ok-name_2", "ok-name_2"),
    ],
)
def test_a_name_cannot_lead_out_of_the_directory(name, leaf, tmp_path, monkeypatch):
    monkeypatch.setattr(files, "SHM", tmp_path)
    assert sessionstore.default_memory_directory(name) == tmp_path / f"{leaf}-{os.geteuid()}"


def test_without_dev_shm_the_runtime_directory_is_used(tmp_path, monkeypatch):
    monkeypatch.setattr(files, "SHM", tmp_path / "no-such-shm")
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    assert sessionstore.default_memory_directory("myapp") == tmp_path / f"myapp-{os.geteuid()}"


@pytest.mark.parametrize("runtime", [None, "", "relative/path", "/no/such/directory/anywhere"])
def test_with_no_memory_filesystem_the_store_asks_for_a_path(runtime, tmp_path, monkeypatch):
    monkeypatch.setattr(files, "SHM", tmp_path / "no-such-shm")
    if runtime is None:
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    else:
        monkeypatch.setenv("XDG_RUNTIME_DIR", runtime)
    with pytest.raises(sessionstore.StoreError, match="give it the path"):
        sessionstore.MemoryStore(name="myapp")


MOUNTINFO = """\
22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
30 28 0:25 / /dev/shm rw,nosuid,nodev shared:4 - tmpfs tmpfs rw,inode64
45 28 0:40 / /run/user/1000 rw,nosuid,nodev,relatime shared:500 - tmpfs tmpfs rw,size=3288000k
60 28 8:1 / /srv/with\\040space rw,relatime shared:9 - xfs /dev/sda1 rw
61 28 0:50 / /srv/layered rw,relatime shared:10 - ext4 /dev/sdb1 rw
62 28 0:51 / /srv/layered rw,relatime shared:11 - ramfs none rw
"""


@pytest.mark.parametrize(
    "path, kind",
    [
        ("/dev/shm/myapp-1000", "tmpfs"),
        ("/dev/shm", "tmpfs"),
        ("/dev/shmother", "ext4"),  # a name that begins the same is not inside it
        ("/run/user/1000/app", "tmpfs"),
        ("/var/lib/app", "ext4"),
        ("/srv/with space/x", "xfs"),
        ("/srv/layered/x", "ramfs"),  # of two mounts on one place, the one on top
    ],
)
def test_the_filesystem_type_is_read_from_the_mount_table(path, kind, tmp_path):
    table = tmp_path / "mountinfo"
    table.write_text(MOUNTINFO)
    assert files.filesystem_type(pathlib.Path(path), str(table)) == kind


def test_where_there_is_no_mount_table_the_type_is_unknown(tmp_path):
    assert files.filesystem_type(tmp_path, str(tmp_path / "no-such-file")) is None


def test_dev_shm_is_memory_backed_here():
    if files.filesystem_type(files.SHM) is None:
        pytest.skip("no mount table to read here")
    assert sessionstore.is_memory_backed(files.SHM) is True


@pytest.mark.parametrize("answer, warned", [(False, True), (True, False), (None, False)])
async def test_an_in_memory_store_on_a_disk_says_so(stores, answer, warned, monkeypatch, caplog):
    monkeypatch.setattr(files, "is_memory_backed", lambda path: answer)
    store = stores.make("memory")
    with caplog.at_level(logging.WARNING):
        await store.create(hsid("a"), ALICE)
    assert any("not on a memory filesystem" in r.getMessage() for r in caplog.records) is warned
    assert (await store.validate(hsid("a"))).uid == "alice"  # a warning, not a refusal


# -- what is stored, and what is logged ------------------------------------------------------------


@pytest.mark.parametrize("backend", BACKENDS)
async def test_nothing_in_the_store_can_run_code(stores, backend):
    """Sessions are JSON. A row that somebody managed to write is data to the reader, never a
    pickled object that runs when it is loaded."""
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.replace(hsid("a"), hsid("b"), asfquart.session.ClientSession(ALICE))
    for row in raw_rows(store):
        for value in row:
            assert not isinstance(value, bytes)
            with pytest.raises(Exception):
                pickle.loads(value.encode() if isinstance(value, str) else bytes(value))  # noqa: S301
    source = "".join(path.read_text() for path in pathlib.Path(asfquart.sessionstore.__file__).parent.glob("*.py"))
    assert "pickle" not in source and "marshal" not in source and "eval(" not in source


@pytest.mark.parametrize("backend", BACKENDS)
async def test_a_session_id_never_reaches_a_log(stores, backend, caplog):
    store = stores.make(backend, max_idle=0.01, purge_interval=0.01)
    ids = [hsid(name) for name in ("a", "b", "c", "d")]
    with caplog.at_level(logging.DEBUG):
        await store.create(ids[0], ALICE)
        await store.validate(ids[0])
        await store.replace(ids[0], ids[1], asfquart.session.ClientSession(ALICE))
        with pytest.raises(TypeError):
            await store.create(ids[2], {"uid": "alice", "bad": object()})
        with pytest.raises(TypeError):
            await store.replace(ids[1], ids[3], {"uid": "alice"})
        await store.destroy(ids[1])
        await store.create(ids[2], ALICE)
        await asyncio.sleep(0.05)
        await store.validate(ids[3])  # sweeps, and logs that it removed one
        await store.revoke("alice")
        await store.purge()
        await store.sessions()
    logged = "\n".join(record.getMessage() + str(record.exc_info or "") for record in caplog.records)
    assert "removed 1 ended session" in logged
    for value in ids:
        assert value not in logged and value[:12] not in logged
    assert all(value not in repr(store) for value in ids)


# -- the package stands on its own -----------------------------------------------------------------


def test_the_package_uses_only_the_standard_library_and_asfquart():
    """The store adds no dependency to asfquart: everything it needs is in Python itself."""
    package = pathlib.Path(asfquart.sessionstore.__file__).parent
    allowed = set(sys.stdlib_module_names) | {"asfquart"}
    seen: set[str] = set()
    for path in package.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                seen.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0:
                    seen.add((node.module or "").split(".")[0])
                else:
                    assert node.level == 1, f"{path.name} reaches outside the package"
    assert seen <= allowed, sorted(seen - allowed)


def test_importing_asfquart_does_not_load_the_store():
    """The store needs a POSIX system and asfquart does not, so it is imported by name."""
    code = "import sys, asfquart; sys.exit(any(name.startswith('asfquart.sessionstore') for name in sys.modules))"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0  # noqa: S603 - our own code
