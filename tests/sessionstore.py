#!/usr/bin/env python3
"""asfquart.sessionstore in one process: the session-store interface, the time limits, and the
methods an application uses to look after its sessions. Every test runs against both backends.

What several processes do to one store is in tests/sessionstore_processes.py, and the store
behind an asfquart application in tests/sessionstore_app.py."""

import asyncio
import json
import sqlite3

import pytest

import asfquart.session
from asfquart import sessionstore
from tests.sessionstore_helpers import BACKENDS, Clock, hsid, raw_rows

ALICE = {
    "uid": "alice",
    "dn": "uid=alice,ou=people,dc=example,dc=org",
    "fullname": "Alice Example",
    "email": "alice@example.org",
    "isMember": True,
    "isChair": False,
    "isRoot": True,
    "pmcs": ["httpd", "tomcat"],
    "projects": ["httpd", "tomcat", "infra"],
    "mfa": True,
}
BOB = {"uid": "bob", "fullname": "Bob Example", "pmcs": ["httpd"]}

pytestmark = [pytest.mark.session, pytest.mark.parametrize("backend", BACKENDS)]


@pytest.fixture
def clock() -> Clock:
    return Clock()


# -- asfquart's interface --------------------------------------------------------------------------


async def test_is_true_while_empty(stores, backend):
    """asfquart looks for a store with `if app.sessions:`. A store that is false while it has
    no sessions would be taken for no store, and stay empty for ever."""
    store = stores.make(backend)
    assert await store.count() == 0
    assert bool(store) is True
    assert not hasattr(store, "__len__")


async def test_a_created_session_reads_back_as_a_client_session(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    session = await store.validate(hsid("a"))
    assert type(session) is asfquart.session.ClientSession
    assert session == asfquart.session.ClientSession(ALICE)
    assert (session.uid, session.is_root, session.mfa, session.committees) == ("alice", True, True, ["httpd", "tomcat"])


async def test_an_unknown_session_is_none(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    assert await store.validate(hsid("nobody")) is None


async def test_each_read_is_a_new_object(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    first = await store.validate(hsid("a"))
    first.is_root = False
    first.committees.append("made-up")
    first["uid"] = "mallory"
    second = await store.validate(hsid("a"))
    assert second is not first
    assert second == asfquart.session.ClientSession(ALICE)


async def test_the_data_given_to_create_is_not_kept_by_reference(stores, backend):
    store = stores.make(backend)
    data = dict(ALICE, pmcs=["httpd"])
    await store.create(hsid("a"), data)
    data["pmcs"].append("made-up")
    data["isRoot"] = False
    session = await store.validate(hsid("a"))
    assert session.committees == ["httpd"] and session.is_root is True


async def test_destroy_removes_and_does_not_mind_a_missing_session(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.create(hsid("b"), BOB)
    await store.destroy(hsid("a"))
    await store.destroy(hsid("a"))
    await store.destroy(hsid("never-there"))
    assert await store.validate(hsid("a")) is None
    assert (await store.validate(hsid("b"))).uid == "bob"


async def test_a_session_created_twice_is_the_later_one(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.create(hsid("a"), BOB)
    assert (await store.validate(hsid("a"))).uid == "bob"
    assert await store.count() == 1


@pytest.mark.parametrize(
    "data, error",
    [
        ({"uid": "alice", "when": object()}, TypeError),
        ({"uid": "alice", "raw": b"bytes"}, TypeError),
        ({"uid": "alice", "groups": {"a", "b"}}, TypeError),
        ({"uid": "alice", "score": float("nan")}, ValueError),
        (["uid", "alice"], TypeError),
        ("alice", TypeError),
        (None, TypeError),
    ],
)
async def test_data_that_json_cannot_hold_is_refused_before_anything_is_saved(stores, backend, data, error):
    """asfquart puts the session id in the cookie after create() returns. An error once the
    session was saved would leave one that no browser can reach, so the error comes first."""
    store = stores.make(backend)
    with pytest.raises(error):
        await store.create(hsid("a"), data)
    assert await store.validate(hsid("a")) is None
    assert await store.count() == 0


async def test_create_given_a_client_session_keeps_what_it_says(stores, backend):
    """A ClientSession is a dictionary, but not the one it was made from: its own keys would
    lose the committees when read back. The store goes by its attributes instead."""
    store = stores.make(backend)
    original = asfquart.session.ClientSession(ALICE)
    await store.create(hsid("a"), original)
    assert await store.validate(hsid("a")) == original


async def test_what_is_stored_is_json(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    ((stored_hsid, uid, created, last_used, data),) = raw_rows(store)
    assert (stored_hsid, uid) == (hsid("a"), "alice")
    assert created == last_used
    assert json.loads(data) == ALICE


# -- time limits -----------------------------------------------------------------------------------


async def test_a_session_ends_when_it_has_not_been_used_for_too_long(stores, backend, clock):
    store = stores.make(backend, max_idle=600, max_age=86400, clock=clock, purge_interval=0)
    await store.create(hsid("a"), ALICE)
    clock.tick(600)
    assert await store.validate(hsid("a")) is not None  # exactly at the limit is still in time
    clock.tick(601)
    assert await store.validate(hsid("a")) is None
    assert raw_rows(store) == []  # and it was removed, not only refused


async def test_use_keeps_a_session_from_going_idle(stores, backend, clock):
    store = stores.make(backend, max_idle=600, max_age=86400, clock=clock)
    await store.create(hsid("a"), ALICE)
    for _ in range(20):  # 20 x 500 s: far more than the idle limit in all
        clock.tick(500)
        assert await store.validate(hsid("a")) is not None


async def test_a_session_ends_at_its_maximum_age_however_much_it_is_used(stores, backend, clock):
    store = stores.make(backend, max_idle=600, max_age=3600, clock=clock, purge_interval=0)
    await store.create(hsid("a"), ALICE)
    for _ in range(7):
        clock.tick(500)
        assert await store.validate(hsid("a")) is not None
    clock.tick(500)  # 4000 s after it was created
    assert await store.validate(hsid("a")) is None
    assert raw_rows(store) == []


async def test_a_limit_of_zero_is_no_limit(stores, backend, clock):
    store = stores.make(backend, max_idle=0, max_age=0, clock=clock)
    await store.create(hsid("a"), ALICE)
    clock.tick(10 * 365 * 86400)
    assert await store.validate(hsid("a")) is not None
    assert (await store.sessions())[0].expires is None
    assert await store.purge() == 0


async def test_only_the_idle_limit_or_only_the_maximum_age(stores, backend, clock):
    idle_only = stores.make(backend, max_idle=600, max_age=0, clock=clock)
    await idle_only.create(hsid("a"), ALICE)
    for _ in range(50):
        clock.tick(500)
        assert await idle_only.validate(hsid("a")) is not None
    clock.tick(601)
    assert await idle_only.validate(hsid("a")) is None

    age_only = stores.make(backend, max_idle=0, max_age=3600, clock=clock)
    await age_only.create(hsid("b"), BOB)
    clock.tick(3600)
    assert await age_only.validate(hsid("b")) is not None
    clock.tick(1)
    assert await age_only.validate(hsid("b")) is None


@pytest.mark.parametrize("option", ["max_idle", "max_age", "touch_interval", "purge_interval", "busy_timeout"])
@pytest.mark.parametrize("value", [-1, "60", None, True])
async def test_limits_must_be_numbers_that_are_not_negative(stores, backend, option, value):
    if option == "touch_interval" and value is None:
        pytest.skip("None is touch_interval's default")
    with pytest.raises((ValueError, TypeError)):
        stores.make(backend, **{option: value})


# -- how often the last use is written -------------------------------------------------------------


async def test_the_last_use_is_written_at_most_once_per_touch_interval(stores, backend, clock):
    store = stores.make(backend, max_idle=86400, clock=clock)
    assert store.touch_interval == 60
    await store.create(hsid("a"), ALICE)
    created = clock.now
    clock.tick(59)
    await store.validate(hsid("a"))
    assert (await store.sessions())[0].last_used == created  # a read, and nothing written
    clock.tick(1)
    await store.validate(hsid("a"))
    assert (await store.sessions())[0].last_used == created + 60


async def test_a_short_idle_limit_is_kept_to_within_a_tenth_of_itself(stores, backend, clock):
    store = stores.make(backend, max_idle=100, clock=clock)
    assert store.touch_interval == 10
    await store.create(hsid("a"), ALICE)
    for _ in range(30):  # used every 95 s: always within the limit, if the last use is recorded
        clock.tick(95)
        assert await store.validate(hsid("a")) is not None


async def test_a_touch_interval_of_zero_writes_every_use(stores, backend, clock):
    store = stores.make(backend, touch_interval=0, clock=clock)
    await store.create(hsid("a"), ALICE)
    clock.tick(0.5)
    await store.validate(hsid("a"))
    assert (await store.sessions())[0].last_used == clock.now


# -- replace ---------------------------------------------------------------------------------------


async def test_replace_moves_the_session_to_the_new_id(stores, backend, clock):
    store = stores.make(backend, clock=clock)
    await store.create(hsid("old"), ALICE)
    session = await store.validate(hsid("old"))
    session.metadata["acting_as"] = "bob"
    await store.replace(hsid("old"), hsid("new"), session)
    assert await store.validate(hsid("old")) is None
    replaced = await store.validate(hsid("new"))
    assert replaced == session and replaced.metadata == {"acting_as": "bob"}
    assert await store.count() == 1


async def test_replace_does_not_extend_the_life_of_a_session(stores, backend, clock):
    store = stores.make(backend, max_idle=3600, max_age=7200, clock=clock)
    await store.create(hsid("s0"), ALICE)
    created = clock.now
    for step in range(1, 5):  # replaced every half hour
        clock.tick(1800)
        session = await store.validate(hsid(f"s{step - 1}"))
        if step < 4:
            assert session is not None
            await store.replace(hsid(f"s{step - 1}"), hsid(f"s{step}"), session)
            assert (await store.sessions())[0].created == created
    clock.tick(1)  # two hours and a second after the login
    assert await store.validate(hsid("s3")) is None


async def test_replace_with_no_old_session_starts_a_new_one(stores, backend, clock):
    store = stores.make(backend, clock=clock)
    await store.replace(None, hsid("new"), asfquart.session.ClientSession(ALICE))
    assert (await store.validate(hsid("new"))).uid == "alice"
    assert (await store.sessions())[0].created == clock.now


async def test_a_revoked_session_does_not_come_back_under_a_new_id(stores, backend):
    """The old id comes from the browser's cookie, and the session it names may have been
    ended since the application read it. replace() then saves nothing."""
    store = stores.make(backend)
    await store.create(hsid("old"), ALICE)
    session = await store.validate(hsid("old"))
    assert await store.revoke("alice") == 1
    await store.replace(hsid("old"), hsid("new"), session)
    assert await store.validate(hsid("new")) is None
    assert await store.count() == 0


async def test_an_ended_session_does_not_come_back_under_a_new_id(stores, backend, clock):
    store = stores.make(backend, max_idle=600, clock=clock, purge_interval=0)
    await store.create(hsid("old"), ALICE)
    session = await store.validate(hsid("old"))
    clock.tick(601)
    await store.replace(hsid("old"), hsid("new"), session)
    assert await store.validate(hsid("new")) is None
    assert raw_rows(store) == []  # the ended one was removed on the way


class Elsewhere:
    """A session class of an application's own."""

    uid = "alice"
    is_root = True


class Special(asfquart.session.ClientSession):
    """A subclass, which would be read back as a plain ClientSession."""


@pytest.mark.parametrize("session", [Elsewhere(), Special(ALICE), dict(ALICE), None])
async def test_replace_takes_a_client_session_and_nothing_else(stores, backend, session):
    store = stores.make(backend)
    await store.create(hsid("old"), ALICE)
    with pytest.raises(TypeError, match="ClientSession"):
        await store.replace(hsid("old"), hsid("new"), session)
    # Refused before anything was touched: the user is still logged in
    assert (await store.validate(hsid("old"))).uid == "alice"
    assert await store.validate(hsid("new")) is None


async def test_replace_goes_by_the_attributes_of_the_session(stores, backend):
    """An application changes a session by setting attributes, and asfquart's requirements read
    attributes. The dictionary side of a ClientSession is not updated by that, and is not used."""
    store = stores.make(backend)
    session = asfquart.session.ClientSession(ALICE)
    session.is_root = False
    session.committees = ["tomcat"]
    session.is_role = True
    await store.replace(None, hsid("new"), session)
    stored = await store.validate(hsid("new"))
    assert (stored.is_root, stored.committees, stored.is_role) == (False, ["tomcat"], True)
    assert (stored["isRoot"], stored["committees"], stored["isRole"]) == (False, ["tomcat"], True)


@pytest.mark.parametrize("data", [ALICE, BOB, {}, {"uid": "carol", "roleaccount": True, "metadata": {"k": [1, 2]}}])
async def test_provider_data_is_the_way_back_from_a_client_session(backend, data):
    session = asfquart.session.ClientSession(data)
    again = asfquart.session.ClientSession(sessionstore.provider_data(session))
    assert again == session
    assert again.__dict__ == session.__dict__


# -- looking after the sessions --------------------------------------------------------------------


async def test_revoke_ends_every_session_of_one_user_and_no_others(stores, backend):
    store = stores.make(backend)
    for name in ("a1", "a2", "a3"):
        await store.create(hsid(name), ALICE)
    await store.create(hsid("b1"), BOB)
    assert await store.revoke("alice") == 3
    assert await store.revoke("alice") == 0
    assert await store.revoke("nobody") == 0
    assert [await store.validate(hsid(name)) for name in ("a1", "a2", "a3")] == [None, None, None]
    assert (await store.validate(hsid("b1"))).uid == "bob"


async def test_revoke_finds_a_session_that_was_put_there_by_replace(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("old"), BOB)
    await store.replace(hsid("old"), hsid("new"), asfquart.session.ClientSession(ALICE))  # bob now acts as alice
    assert await store.revoke("bob") == 0
    assert await store.revoke("alice") == 1


async def test_revoke_all(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.create(hsid("b"), BOB)
    await store.create(hsid("c"), {"no": "uid"})
    assert await store.revoke_all() == 3
    assert await store.count() == 0
    assert await store.revoke_all() == 0


async def test_listing_sessions(stores, backend, clock):
    store = stores.make(backend, max_idle=600, max_age=3600, clock=clock)
    await store.create(hsid("a"), ALICE)
    clock.tick(100)
    await store.create(hsid("b"), BOB)
    clock.tick(100)
    await store.validate(hsid("a"))  # alice's is used again 200 s in
    start = clock.now - 200
    assert await store.sessions() == [
        sessionstore.SessionInfo("alice", start, start + 200, start + 800),
        sessionstore.SessionInfo("bob", start + 100, start + 100, start + 700),
    ]
    assert [info.uid for info in await store.sessions("bob")] == ["bob"]
    assert await store.sessions("nobody") == []
    clock.tick(3000)  # 3200 s in: bob's went idle long ago, alice's too
    assert await store.sessions() == [] and await store.count() == 0


async def test_a_session_expires_at_whichever_limit_comes_first(stores, backend, clock):
    store = stores.make(backend, max_idle=600, max_age=1000, clock=clock, touch_interval=0)
    await store.create(hsid("a"), ALICE)
    created = clock.now
    assert (await store.sessions())[0].expires == created + 600
    clock.tick(500)
    await store.validate(hsid("a"))
    assert (await store.sessions())[0].expires == created + 1000


async def test_the_listing_never_shows_a_session_id(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    (info,) = await store.sessions()
    assert hsid("a") not in repr(info) and hsid("a")[:16] not in repr(info)
    assert not any(isinstance(value, str) and len(value) >= 32 for value in vars(info).values())


# -- sweeping out the sessions that have ended -----------------------------------------------------


async def test_purge_removes_what_has_ended_and_says_how_many(stores, backend, clock):
    store = stores.make(backend, max_idle=600, clock=clock, purge_interval=0)
    for name in ("a", "b", "c"):
        await store.create(hsid(name), ALICE)
    clock.tick(500)
    await store.create(hsid("d"), BOB)
    clock.tick(200)  # a, b and c have been idle for 700 s, d for 200
    assert len(raw_rows(store)) == 4
    assert await store.purge() == 3
    assert [row[1] for row in raw_rows(store)] == ["bob"]
    assert await store.purge() == 0


async def test_ended_sessions_are_swept_out_in_passing(stores, backend, clock):
    """Nobody asks again for the session of a user who closed the browser. create() and
    validate() look for such sessions when the purge interval has passed."""
    store = stores.make(backend, max_idle=600, clock=clock, purge_interval=300)
    for name in ("a", "b", "c"):
        await store.create(hsid(name), ALICE)
    clock.tick(700)
    assert len(raw_rows(store)) == 3
    await store.validate(hsid("somebody-else"))
    assert raw_rows(store) == []


async def test_the_sweep_is_rate_limited_across_stores(stores, backend, clock):
    """Two stores on one database stand for two processes. Whichever notices first does the
    sweep and writes down when; the other finds that and leaves it for the next round."""
    first = stores.make(backend, max_idle=100, clock=clock, purge_interval=300)
    second = stores.make(backend, first.directory, max_idle=100, clock=clock, purge_interval=300)
    await first.create(hsid("a"), ALICE)  # first sweeps here, at time 0, and finds nothing
    clock.tick(200)  # a has ended
    await second.validate(hsid("x"))  # second looks: swept 200 s ago, so not now
    assert len(raw_rows(first)) == 1
    clock.tick(50)
    await second.validate(hsid("x"))  # nor does it look again before the interval has passed
    await first.validate(hsid("x"))
    assert len(raw_rows(first)) == 1
    clock.tick(51)  # 301 s after the sweep
    await second.validate(hsid("x"))
    assert raw_rows(first) == []


async def test_a_purge_interval_of_zero_leaves_it_to_purge(stores, backend, clock):
    store = stores.make(backend, max_idle=100, clock=clock, purge_interval=0)
    await store.create(hsid("a"), ALICE)
    clock.tick(10_000)
    await store.create(hsid("b"), BOB)
    await store.validate(hsid("x"))
    assert len(raw_rows(store)) == 2
    assert await store.purge() == 1


async def test_a_clock_that_was_set_back_does_not_stop_the_sweep(stores, backend, clock):
    store = stores.make(backend, max_idle=100, clock=clock, purge_interval=300)
    await store.create(hsid("a"), ALICE)  # swept, and recorded, at the present time
    clock.tick(-86400)  # the clock is corrected by a day
    await store.create(hsid("b"), ALICE)
    clock.tick(301)
    await store.validate(hsid("x"))  # 'a' looks a day in the future and stays; 'b' has ended
    assert [row[0] for row in raw_rows(store)] == [hsid("a")]


# -- the connection --------------------------------------------------------------------------------


async def test_two_stores_on_one_directory_share_their_sessions(stores, backend):
    first = stores.make(backend)
    second = stores.make(backend, first.directory)
    await first.create(hsid("a"), ALICE)
    assert (await second.validate(hsid("a"))).uid == "alice"
    await second.destroy(hsid("a"))
    assert await first.validate(hsid("a")) is None


async def test_a_closed_store_opens_again_when_it_is_used(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.close()
    await store.close()
    assert (await store.validate(hsid("a"))).uid == "alice"


async def test_closing_a_store_that_was_never_used_touches_nothing(stores, backend):
    store = stores.make(backend)
    await store.close()
    assert not store.directory.exists()


async def test_sessions_outlive_the_store_object(stores, backend):
    first = stores.make(backend)
    await first.create(hsid("a"), ALICE)
    await first.close()
    second = stores.make(backend, first.directory)
    assert (await second.validate(hsid("a"))).uid == "alice"


async def test_many_operations_at_once(stores, backend):
    store = stores.make(backend)
    await asyncio.gather(*(store.create(hsid(f"s{n}"), {"uid": f"user{n % 7}", "n": n}) for n in range(300)))
    sessions = await asyncio.gather(*(store.validate(hsid(f"s{n}")) for n in range(300)))
    assert [s.uid for s in sessions] == [f"user{n % 7}" for n in range(300)]
    await asyncio.gather(*(store.destroy(hsid(f"s{n}")) for n in range(0, 300, 2)))
    assert await store.count() == 150
    assert await store.revoke("user3") == len([n for n in range(1, 300, 2) if n % 7 == 3])


def test_one_store_serves_several_event_loops(stores, backend):
    """The connection belongs to the process, not to an event loop."""
    store = stores.make(backend)

    async def login() -> None:
        await store.create(hsid("a"), ALICE)

    async def read() -> str:
        return (await store.validate(hsid("a"))).uid

    asyncio.run(login())
    assert asyncio.run(read()) == "alice"
    asyncio.run(store.close())


async def test_a_cancelled_caller_does_not_stop_the_operation(stores, backend):
    """An operation is one function on the store's own thread. A request that goes away
    cannot leave it half done."""
    store = stores.make(backend)
    await store.count()  # opens the connection
    task = asyncio.ensure_future(store.create(hsid("a"), ALICE))
    await asyncio.sleep(0)  # handed to the thread, not yet answered
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (await store.validate(hsid("a"))).uid == "alice"


async def test_a_newer_database_is_refused(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.close()
    conn = sqlite3.connect(store.path)
    conn.execute("UPDATE meta SET value = 99 WHERE key = 'schema'")
    conn.commit()
    conn.close()
    with pytest.raises(sessionstore.StoreError, match="newer version"):
        await store.validate(hsid("a"))


async def test_a_broken_database_is_an_error_and_not_a_logged_out_user(stores, backend):
    """Were validate() to answer None for a fault, asfquart would take the session id out of
    the user's cookie: every user would be logged out by a fault that may pass."""
    store = stores.make(backend)
    await store.create(hsid("a"), ALICE)
    await store.close()
    for path in store.directory.iterdir():
        if path.name != "sessions.sqlite":
            path.unlink()
    store.path.write_bytes(b"this is not a database" * 500)
    with pytest.raises(sqlite3.DatabaseError):
        await store.validate(hsid("a"))
    with pytest.raises(sqlite3.DatabaseError):
        await store.create(hsid("b"), BOB)


async def test_the_store_recovers_once_the_fault_is_gone(stores, backend):
    store = stores.make(backend)
    store.directory.parent.mkdir(parents=True, exist_ok=True)
    store.directory.write_text("in the way")
    with pytest.raises(sessionstore.StoreError):
        await store.create(hsid("a"), ALICE)
    store.directory.unlink()
    await store.create(hsid("a"), ALICE)
    assert (await store.validate(hsid("a"))).uid == "alice"
