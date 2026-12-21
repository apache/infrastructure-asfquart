#!/usr/bin/env python3
"""One asfquart.sessionstore store, several processes at once.

Each test starts real processes (new Pythons, not forks) that open the store for themselves, as
the workers of an application do, and then checks what the store holds. The fork tests at the end
cover the other way an application gets its workers."""

import asyncio
import os
import pathlib
import sqlite3
import time

import pytest

import asfquart.session
from tests import sessionstore_procs as procs
from tests.sessionstore_helpers import BACKENDS, hsid, raw_rows

pytestmark = [pytest.mark.session, pytest.mark.parametrize("backend", BACKENDS)]

ALICE = {"uid": "alice", "isRoot": True, "pmcs": ["httpd"]}


def spec(store, **options) -> procs.Spec:
    return ("memory" if store.memory else "disk", str(store.directory), options)


async def in_thread(function, *args):
    """Runs a blocking call off the event loop, which the store's answers come back through."""
    return await asyncio.get_running_loop().run_in_executor(None, function, *args)


async def test_a_session_made_in_one_process_is_seen_in_the_others(stores, backend):
    store = stores.make(backend)
    await store.create(hsid("from-parent"), ALICE)
    results = await in_thread(procs.run_in_processes, procs.read_and_add, 4, spec(store))
    pids = {pid for pid, _uid in results}
    assert len(pids) == 4 and os.getpid() not in pids
    assert [uid for _pid, uid in results] == ["alice"] * 4
    for index in range(4):  # and what they made is seen here
        assert (await store.validate(hsid(f"from-child-{index}"))).uid == f"child{index}"
    assert await store.count() == 5


async def test_processes_writing_at_once_lose_nothing(stores, backend):
    """Every validate() writes here (touch_interval=0), so the processes contend for the write
    lock all the time. None may fail with 'database is locked', and every session must be there
    at the end."""
    store = stores.make(backend, touch_interval=0)
    workers, rounds = 6, 120
    barrier = procs.CONTEXT.Barrier(workers)
    done = await in_thread(procs.run_in_processes, procs.churn, workers, spec(store, touch_interval=0), barrier, rounds)
    assert done == [rounds] * workers
    assert await store.count() == workers * rounds // 2
    for index in range(workers):
        assert len(await store.sessions(f"user{index}")) == rounds // 2
    assert sqlite3.connect(store.path).execute("PRAGMA integrity_check").fetchone() == ("ok",)


async def test_racing_replaces_of_one_session_have_one_winner(stores, backend):
    """A browser that sends two requests at once has both replace the same session, in two
    workers. One gets it; the other finds it gone and saves nothing."""
    store = stores.make(backend)
    workers, rounds = 6, 12
    for round_number in range(rounds):
        await store.create(hsid(f"old-{round_number}"), ALICE)
    barrier = procs.CONTEXT.Barrier(workers)
    await in_thread(procs.run_in_processes, procs.race_to_replace, workers, spec(store), barrier, rounds)
    winners = set()
    for round_number in range(rounds):
        assert await store.validate(hsid(f"old-{round_number}")) is None
        found = [await store.validate(hsid(f"new-{round_number}-{index}")) for index in range(workers)]
        alive = [session for session in found if session is not None]
        assert len(alive) == 1, f"round {round_number}: {len(alive)} sessions came out of one"
        winners.add(alive[0].metadata["winner"])
    assert await store.count() == rounds
    assert len(winners) > 1  # it was a race: not the same process every time


async def test_a_revoked_user_is_logged_out_of_every_process(stores, backend):
    store = stores.make(backend)
    workers = 4
    for index in range(workers):
        await store.create(hsid(f"bob-{index}"), {"uid": "bob"})
    await store.create(hsid("alice"), ALICE)
    barrier = procs.CONTEXT.Barrier(workers + 1)
    children = asyncio.ensure_future(
        in_thread(procs.run_in_processes, procs.use_until_revoked, workers, spec(store), barrier)
    )
    await in_thread(barrier.wait, 60)  # every child has read its session, and is using it
    await asyncio.sleep(0.2)
    assert await store.revoke("bob") == workers
    took = await children
    assert max(took) < 5
    assert [info.uid for info in await store.sessions()] == ["alice"]


async def test_only_one_process_does_the_sweep(stores, backend):
    """Five workers all notice at the same moment that it is time to sweep. One of them does
    it, and the others find that it was done."""
    long_ago = stores.make(backend, purge_interval=0, clock=lambda: time.time() - 100_000)
    for n in range(40):
        await long_ago.create(hsid(f"ended-{n}"), {"uid": "gone"})
    store = stores.make(backend, long_ago.directory, purge_interval=0)
    await store.create(hsid("live"), ALICE)
    assert len(raw_rows(store)) == 41
    workers = 5
    barrier = procs.CONTEXT.Barrier(workers)
    removed = await in_thread(
        procs.run_in_processes, procs.use_once_and_report_the_sweep, workers, spec(store, purge_interval=300), barrier
    )
    assert sorted(removed) == [0, 0, 0, 0, 40]
    assert [row[1] for row in raw_rows(store)] == ["alice"]


async def test_a_process_killed_in_the_middle_of_a_write_leaves_no_lock_and_no_half_write(stores, backend):
    store = stores.make(backend, busy_timeout=0.3)
    await store.create(hsid("a"), ALICE)
    ready = procs.CONTEXT.Event()
    writer = procs.CONTEXT.Process(target=procs.hold_a_write_open, args=(str(store.path), ready, hsid("half")))
    writer.start()
    try:
        assert await in_thread(ready.wait, 30)
        # While that write is open, a read goes through, and another write gives up after the
        # busy timeout with an error. It does not hang, and it is not taken for "no session".
        assert (await store.validate(hsid("a"))).uid == "alice"
        started = time.monotonic()
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            await store.create(hsid("b"), ALICE)
        assert 0.2 < time.monotonic() - started < 5
    finally:
        writer.kill()
        writer.join(10)
    await store.create(hsid("b"), ALICE)  # the kernel gave the dead writer's lock up
    assert (await store.validate(hsid("b"))).uid == "alice"
    assert await store.validate(hsid("half")) is None
    assert sorted(row[0] for row in raw_rows(store)) == sorted([hsid("a"), hsid("b")])


# -- fork ------------------------------------------------------------------------------------------


def _database_descriptors(store) -> list[str]:
    """The files of the store that this process has open, by the names /proc gives them."""
    open_files = []
    for entry in pathlib.Path("/proc/self/fd").iterdir():
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith(str(store.directory)):
            open_files.append(target)
    return open_files


def test_a_store_that_was_used_before_a_fork_works_on_both_sides(stores, backend):
    """A SQLite connection must not cross a fork. The store closes its own just before one, so
    the child inherits nothing, and each side opens a new connection when it next needs one."""
    if not pathlib.Path("/proc/self/fd").is_dir():
        pytest.skip("no /proc to look at the open files in")
    store = stores.make(backend)

    async def before() -> None:
        await store.create(hsid("from-parent"), ALICE)
        assert (await store.validate(hsid("from-parent"))).uid == "alice"

    async def in_child() -> None:
        assert (await store.validate(hsid("from-parent"))).uid == "alice"
        await store.create(hsid("from-child"), {"uid": "child"})
        await store.replace(hsid("from-parent"), hsid("replaced"), asfquart.session.ClientSession(ALICE))

    async def after() -> None:
        assert (await store.validate(hsid("from-child"))).uid == "child"
        assert await store.validate(hsid("from-parent")) is None
        assert (await store.validate(hsid("replaced"))).uid == "alice"
        await store.create(hsid("later"), ALICE)
        assert await store.count() == 3

    asyncio.run(before())
    assert _database_descriptors(store)  # the parent has the database open
    pid = os.fork()
    if pid == 0:  # the child: report through the exit status, and never return into pytest
        status = 1
        try:
            if _database_descriptors(store):
                status = 3  # it inherited the parent's connection
            else:
                asyncio.run(in_child())
                status = 0
        finally:
            os._exit(status)
    _pid, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
    asyncio.run(after())
    asyncio.run(store.close())


def test_forked_children_use_the_store_together(stores, backend):
    """Workers made by forking after the store was made, each with its own connection."""
    store = stores.make(backend, touch_interval=0)
    asyncio.run(store.count())  # the parent has used it

    async def work(index: int) -> None:
        for n in range(60):
            mine = hsid(f"fork-{index}-{n}")
            await store.create(mine, {"uid": f"user{index}"})
            assert (await store.validate(mine)).uid == f"user{index}"

    children = []
    for index in range(4):
        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                asyncio.run(work(index))
                status = 0
            finally:
                os._exit(status)
        children.append(pid)
    for pid in children:
        _pid, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0

    async def check() -> None:
        assert await store.count() == 240
        await store.close()

    asyncio.run(check())
