#!/usr/bin/env python3
"""What the child processes of tests/sessionstore_processes.py run.

They are started with the ``spawn`` method: each is a new Python that imports this module and
opens the store for itself, as a worker of a real application does. Nothing but the directory
is shared with the test that started them."""

import asyncio
import logging
import multiprocessing
import os
import sqlite3
import time
import traceback
import typing

import asfquart.session
from asfquart import sessionstore
from tests.sessionstore_helpers import hsid

CONTEXT = multiprocessing.get_context("spawn")
Spec = tuple[str, str, dict[str, typing.Any]]  # backend, directory, options


def open_store(spec: Spec) -> sessionstore.SessionStore:
    backend, directory, options = spec
    cls = sessionstore.MemoryStore if backend == "memory" else sessionstore.DiskStore
    return cls(directory, **options)


def _entry(target, results, index: int, args: tuple) -> None:
    try:
        results.put((index, True, asyncio.run(target(index, *args))))
    except BaseException:
        results.put((index, False, traceback.format_exc()))


def run_in_processes(target, count: int, *args, timeout: float = 90) -> list[typing.Any]:
    """Runs ``await target(index, *args)`` in ``count`` new processes at once, and returns what
    each returned, in order. A child that raised fails the test with its traceback."""
    results = CONTEXT.Queue()
    processes = [CONTEXT.Process(target=_entry, args=(target, results, index, args)) for index in range(count)]
    for process in processes:
        process.start()
    try:
        collected: dict[int, typing.Any] = {}
        for _ in processes:
            index, ok, value = results.get(timeout=timeout)
            if not ok:
                raise AssertionError(f"child process {index} failed:\n{value}")
            collected[index] = value
        return [collected[index] for index in range(count)]
    finally:
        for process in processes:
            process.join(10)
            if process.is_alive():
                process.kill()
                process.join(10)


# -- the children ----------------------------------------------------------------------------------


async def read_and_add(index: int, spec: Spec) -> tuple[int, str | None]:
    """Reads the session the parent made, and leaves one of its own."""
    store = open_store(spec)
    session = await store.validate(hsid("from-parent"))
    await store.create(hsid(f"from-child-{index}"), {"uid": f"child{index}", "pid": os.getpid()})
    await store.close()
    return os.getpid(), None if session is None else session.uid


async def churn(index: int, spec: Spec, barrier, rounds: int) -> int:
    """Creates, reads and removes sessions as fast as it can, while the others do the same."""
    store = open_store(spec)
    await store.count()  # connected before the start, so the race is over the store itself
    barrier.wait(30)
    for n in range(rounds):
        mine = hsid(f"churn-{index}-{n}")
        await store.create(mine, {"uid": f"user{index}", "n": n})
        session = await store.validate(mine)
        assert session is not None and session.uid == f"user{index}", (index, n, session)
        if n % 2:
            await store.destroy(mine)
            assert await store.validate(mine) is None
    await store.close()
    return rounds


async def race_to_replace(index: int, spec: Spec, barrier, rounds: int) -> None:
    """In each round every process tries to replace the same session with one of its own."""
    store = open_store(spec)
    session = asfquart.session.ClientSession({"uid": "alice", "metadata": {"winner": index}})
    await store.count()
    for round_number in range(rounds):
        barrier.wait(30)
        await store.replace(hsid(f"old-{round_number}"), hsid(f"new-{round_number}-{index}"), session)
    await store.close()


async def use_until_revoked(index: int, spec: Spec, barrier) -> float:
    """Uses bob's session until it stops working, and returns how long that took."""
    store = open_store(spec)
    mine = hsid(f"bob-{index}")
    assert (await store.validate(mine)).uid == "bob"
    barrier.wait(30)
    started = time.monotonic()
    while await store.validate(mine) is not None:
        if time.monotonic() - started > 30:
            raise AssertionError("the session was never revoked here")
        await asyncio.sleep(0.005)
    took = time.monotonic() - started
    for _ in range(50):  # and it stays ended
        assert await store.validate(mine) is None
    assert (await store.validate(hsid("alice"))).uid == "alice"  # nobody else's was touched
    await store.close()
    return took


class _Removed(logging.Handler):
    """Notes how many sessions the store says it swept out."""

    def __init__(self) -> None:
        super().__init__()
        self.count = 0

    def emit(self, record: logging.LogRecord) -> None:
        if "removed %d ended session" in str(record.msg):
            self.count += record.args[0]  # type: ignore[index]


async def use_once_and_report_the_sweep(index: int, spec: Spec, barrier) -> int:
    """Uses the store once, which is when it looks for ended sessions, and returns how many
    this process removed."""
    handler = _Removed()
    logger = logging.getLogger("asfquart.sessionstore.store")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    store = open_store(spec)
    await store.count()
    barrier.wait(30)
    assert (await store.validate(hsid("live"))).uid == "alice"
    await store.close()
    return handler.count


def hold_a_write_open(path: str, ready, inserted_hsid: str) -> None:
    """Not a store at all: a process that begins a write, and is killed before it commits."""
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        "INSERT INTO sessions (hsid, uid, created, last_used, data) VALUES (?, 'mallory', ?, ?, '{}')",
        (inserted_hsid, time.time(), time.time()),
    )
    ready.set()
    time.sleep(120)
