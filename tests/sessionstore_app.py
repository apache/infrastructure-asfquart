#!/usr/bin/env python3
"""asfquart.sessionstore behind an asfquart application: the OAuth login, the session functions
and @require, with the sessions in each of the two stores.

tests/session_store.py does this for the example store in docs/session-stores.md, and its small
application and its helpers are used here. The code in docs/session-store-types.md is read from
that page and run, so the page cannot say one thing and the tests another."""

import asyncio
import pathlib
import re
import textwrap

import pytest
import quart
import quart.globals

import asfquart
import asfquart.session
from asfquart import sessionstore
from tests.session_store import DAY, _app, _hash, _json, _oauth_login
from tests.sessionstore_helpers import BACKENDS, memory_directory, raw_rows

DOC = pathlib.Path(__file__).parent.parent / "docs" / "session-store-types.md"
BLOCKS = re.findall(r"```python\n(.*?)```", DOC.read_text(encoding="utf-8"), flags=re.DOTALL)

pytestmark = pytest.mark.session


@pytest.fixture(autouse=True)
def real_session(monkeypatch):
    """Other tests replace quart.session with a plain dict; these need the session cookie."""
    monkeypatch.setattr(quart, "session", quart.globals.session)


@pytest.fixture
def clock(monkeypatch):
    """Lets a test move time on, for the store and for asfquart alike"""
    import time

    class Clock:
        now = time.time()

    monkeypatch.setattr(time, "time", lambda: Clock.now)
    return Clock


@pytest.fixture(params=BACKENDS)
def make_app(request, stores):
    """An application with its sessions in a MemoryStore or a DiskStore, in turn"""

    def make(**options):
        oauth = options.pop("oauth", False)
        return _app(store=stores.make(request.param, **options), oauth=oauth)

    return make


# ---- A login, in the store ----


async def test_cookie_holds_only_a_session_id(make_app, monkeypatch):
    app = make_app(oauth=True)
    client = app.test_client()
    await _oauth_login(client, monkeypatch)
    cookie = (await _json(client, "/whoami"))["cookie"]
    assert list(cookie) == ["sid"]
    ((hsid, uid, _created, _last_used, data),) = raw_rows(app.sessions)
    assert (hsid, uid) == (_hash(cookie["sid"]), "testuser")
    assert cookie["sid"] not in data and cookie["sid"] != hsid


async def test_oauth_login_reads_back_through_the_store(make_app, monkeypatch):
    """A login creates the session in the store, and reading, the /auth display and @require all use it."""
    app = make_app(oauth=True)
    client = app.test_client()
    await _oauth_login(client, monkeypatch)
    assert (await _json(client, "/whoami"))["uid"] == "testuser"
    shown = await _json(client, "/auth")
    assert shown["uid"] == "testuser"
    assert shown["committees"] == ["httpd"]  # the provider's "pmcs"
    assert (await client.get("/members", scheme="https")).status_code == 200
    assert [info.uid for info in await app.sessions.sessions()] == ["testuser"]


async def test_logout_removes_the_session_from_the_store(make_app, monkeypatch):
    app = make_app(oauth=True)
    client = app.test_client()
    await _oauth_login(client, monkeypatch)
    assert await app.sessions.count() == 1
    assert (await client.get("/auth?logout", scheme="https")).status_code == 200
    assert raw_rows(app.sessions) == []
    assert (await _json(client, "/whoami")) == {"uid": None, "cookie": None}


async def test_logging_in_again_gives_a_new_session_id(make_app, monkeypatch):
    app = make_app(oauth=True)
    client = app.test_client()
    await _oauth_login(client, monkeypatch)
    first = (await _json(client, "/whoami"))["cookie"]["sid"]
    await _oauth_login(client, monkeypatch)
    second = (await _json(client, "/whoami"))["cookie"]["sid"]
    assert second != first
    assert [row[0] for row in raw_rows(app.sessions)] == [_hash(second)]


# ---- The functions to use with a store ----


async def test_awrite_and_aclear(make_app):
    app = make_app()
    client = app.test_client()
    await client.get("/write?uid=alice", scheme="https")
    assert (await _json(client, "/whoami"))["uid"] == "alice"
    await client.get("/clear", scheme="https")
    assert (await _json(client, "/whoami"))["uid"] is None
    assert await app.sessions.count() == 0
    await client.get("/clear", scheme="https")  # with no session: not an error


async def test_areplace_puts_a_new_session_in_place_and_keeps_its_age(make_app, clock):
    app = make_app()
    client = app.test_client()
    await client.get("/write", scheme="https")
    before = (await _json(client, "/whoami"))["cookie"]["sid"]
    (created,) = [info.created for info in await app.sessions.sessions()]
    clock.now += 3600
    await client.get("/replace", scheme="https")
    after = (await _json(client, "/whoami"))["cookie"]["sid"]
    assert after != before
    assert [row[0] for row in raw_rows(app.sessions)] == [_hash(after)]
    (info,) = await app.sessions.sessions()
    assert (info.uid, info.created) == ("testuser", created)
    assert (await app.sessions.validate(_hash(after))).fullname == "Changed"


async def test_areplace_without_a_session_makes_one(make_app):
    app = make_app()
    client = app.test_client()
    await client.get("/login-as?uid=carol", scheme="https")
    assert (await _json(client, "/whoami"))["uid"] == "carol"
    assert await app.sessions.count() == 1


async def test_areplace_refuses_a_session_class_of_the_applications_own(make_app):
    """The store keeps sessions as JSON, and can make a ClientSession from that and nothing else.
    The refusal comes before the old session is touched, so the user stays logged in."""
    app = make_app()

    class Elsewhere:
        uid = "testuser"

    @app.route("/replace-with-own-class")
    async def replace_with_own_class():
        try:
            await asfquart.session.areplace(Elsewhere())
        except TypeError as error:
            return {"error": str(error)}
        return {"error": None}

    client = app.test_client()
    await client.get("/write", scheme="https")
    assert "ClientSession" in (await _json(client, "/replace-with-own-class"))["error"]
    assert (await _json(client, "/whoami"))["uid"] == "testuser"


async def test_awrite_refuses_what_json_cannot_hold_and_leaves_no_cookie(make_app):
    app = make_app()

    @app.route("/write-a-set")
    async def write_a_set():
        try:
            await asfquart.session.awrite({"uid": "testuser", "groups": {"a", "b"}})
        except TypeError:
            return {"refused": True}
        return {"refused": False}

    client = app.test_client()
    assert (await _json(client, "/write-a-set"))["refused"] is True
    assert (await _json(client, "/whoami")) == {"uid": None, "cookie": None}
    assert await app.sessions.count() == 0


# ---- Ending sessions, and the time limits ----


async def test_revoked_session_stops_working_at_the_next_request(make_app):
    app = make_app()
    alice, bob = app.test_client(), app.test_client()
    await alice.get("/write?uid=alice", scheme="https")
    await bob.get("/write?uid=bob", scheme="https")
    assert await app.sessions.revoke("alice") == 1
    assert (await _json(alice, "/whoami")) == {"uid": None, "cookie": None}
    assert (await _json(bob, "/whoami"))["uid"] == "bob"


async def test_replace_does_not_bring_back_a_revoked_session(make_app):
    app = make_app()

    @app.route("/revoke-then-replace")
    async def revoke_then_replace():
        session = await asfquart.session.read()
        await app.sessions.revoke(session.uid)  # as another process might, between the read and the replace
        await asfquart.session.areplace(asfquart.session.ClientSession({"uid": session.uid}))
        return "ok"

    client = app.test_client()
    await client.get("/write", scheme="https")
    await client.get("/revoke-then-replace", scheme="https")
    assert (await _json(client, "/whoami"))["uid"] is None
    assert await app.sessions.count() == 0


async def test_store_applies_the_idle_timeout(make_app, clock):
    app = make_app(max_idle=3600, max_age=DAY)
    client = app.test_client()
    await client.get("/write", scheme="https")
    for _ in range(5):
        clock.now += 3000  # used within the hour, each time
        assert (await _json(client, "/whoami"))["uid"] == "testuser"
    clock.now += 3601
    assert (await _json(client, "/whoami")) == {"uid": None, "cookie": None}
    assert raw_rows(app.sessions) == []


async def test_store_applies_the_maximum_lifetime(make_app, clock):
    app = make_app(max_idle=3600, max_age=DAY)
    client = app.test_client()
    await client.get("/write", scheme="https")
    for _ in range(28):
        clock.now += 3000  # in use all day
        assert (await _json(client, "/whoami"))["uid"] == "testuser"
    clock.now += 3000  # 87000 seconds after the login
    assert (await _json(client, "/whoami"))["uid"] is None


async def test_abandoned_sessions_are_swept_out(make_app, clock):
    app = make_app(max_idle=3600, max_age=DAY)
    for uid in ("alice", "bob", "carol"):
        await app.test_client().get(f"/write?uid={uid}", scheme="https")  # three browsers that never come back
    assert await app.sessions.count() == 3
    clock.now += 2 * DAY
    await app.test_client().get("/write?uid=dave", scheme="https")
    assert [row[1] for row in raw_rows(app.sessions)] == ["dave"]


async def test_a_fault_in_the_store_is_a_500_and_the_user_keeps_the_cookie(make_app):
    """A fault that passes must not log anybody out: the session id stays in the cookie."""
    app = make_app()
    client = app.test_client()
    await client.get("/write", scheme="https")
    await app.sessions.close()
    app.sessions.directory.chmod(0o755)  # open to others: the store refuses to use it
    try:
        assert (await client.get("/whoami", scheme="https")).status_code == 500
    finally:
        app.sessions.directory.chmod(0o700)
    assert (await _json(client, "/whoami"))["uid"] == "testuser"


async def test_sessions_are_still_there_for_a_new_application(make_app, stores):
    """A restart: a new app and a new store object, on the directory the old one used."""
    first = make_app()
    first.secret_key = "the secret in the token file, which a restart keeps"
    client = first.test_client()
    await client.get("/write", scheme="https")
    cookie = next(c for c in client.cookie_jar if c.name == first.config["SESSION_COOKIE_NAME"])
    await first.sessions.close()

    backend = "memory" if first.sessions.memory else "disk"
    second = _app(store=stores.make(backend, first.sessions.directory), oauth=False)
    second.secret_key = first.secret_key
    # The session cookie is stored under the app's name, and the tests' apps are numbered
    second.app_id = first.app_id
    again = second.test_client()
    again.set_cookie("localhost", cookie.name, cookie.value, secure=True)
    assert (await _json(again, "/whoami"))["uid"] == "testuser"


# ---- docs/session-store-types.md ----


def test_every_example_on_the_page_is_python():
    assert len(BLOCKS) >= 8
    for block in BLOCKS:
        compile(textwrap.dedent(block), str(DOC), "exec")  # a block inside a list is indented


def _session_store_from_the_docs():
    (source,) = [block for block in BLOCKS if "def session_store(" in block]
    namespace = {}
    exec(compile(source, str(DOC), "exec"), namespace)  # noqa: S102 - our own docs page
    return namespace["session_store"]


def test_the_pages_function_chooses_the_store_and_gives_it_the_limits(tmp_path):
    session_store = _session_store_from_the_docs()
    app = asfquart.construct("test_sessionstore_docs", token_file=None, oauth=False)
    assert session_store(app, "cookie") is None

    memory = session_store(app, "memory", memory_directory(tmp_path))
    assert type(memory) is sessionstore.MemoryStore
    # Nothing in the configuration: asfquart's own defaults for a session in the cookie
    assert (memory.max_idle, memory.max_age) == (
        asfquart.session.DEFAULT_MAX_SESSION_IDLE,
        asfquart.session.DEFAULT_MAX_SESSION_AGE,
    )

    app.cfg["MAX_SESSION_IDLE"] = 3600
    app.cfg["MAX_SESSION_AGE"] = 0
    disk = session_store(app, "disk", tmp_path / "sessions")
    assert type(disk) is sessionstore.DiskStore and disk.directory == tmp_path / "sessions"
    assert (disk.max_idle, disk.max_age) == (3600, 0)

    for kind, directory in (("redis", None), ("disk", None)):
        with pytest.raises(ValueError, match="session store"):
            session_store(app, kind, directory)
    assert not (tmp_path / "sessions").exists()  # made when first used, not before


def test_the_default_name_on_the_page_is_the_apps(monkeypatch, tmp_path):
    """MemoryStore(name=app.app_id): two applications on one host get a directory each."""
    monkeypatch.setattr(sessionstore.files, "SHM", tmp_path)
    session_store = _session_store_from_the_docs()
    one = asfquart.construct("test_sessionstore_one", token_file=None, oauth=False)
    other = asfquart.construct("test_sessionstore_other", token_file=None, oauth=False)
    assert session_store(one).directory.parent == tmp_path
    assert session_store(one).directory != session_store(other).directory
    assert session_store(one).directory == session_store(one).directory


def test_the_script_on_the_page_ends_sessions_from_a_second_store(monkeypatch, tmp_path):
    """The script makes a store of its own on the application's directory, as a second process does."""
    monkeypatch.setattr(sessionstore.files, "SHM", tmp_path)
    (source,) = [block for block in BLOCKS if "asyncio.run(main(sys.argv[1]))" in block]

    async def login():
        store = sessionstore.MemoryStore(name="myapp")
        await store.create(_hash("a"), {"uid": "alice"})
        await store.create(_hash("b"), {"uid": "bob"})
        await store.close()

    async def who():
        store = sessionstore.MemoryStore(name="myapp")
        try:
            return [info.uid for info in await store.sessions()]
        finally:
            await store.close()

    asyncio.run(login())
    monkeypatch.setattr("sys.argv", ["end_sessions.py", "alice"])
    exec(compile(source, str(DOC), "exec"), {"__name__": "__main__"})  # noqa: S102 - our own docs page
    assert asyncio.run(who()) == ["bob"]
