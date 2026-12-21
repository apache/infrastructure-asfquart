#!/usr/bin/env python3
"""Shared by the tests of asfquart.sessionstore: places to put a store, a clock to move, session ids."""

import hashlib
import os
import pathlib
import shutil
import sqlite3
import uuid

import pytest

pytest.importorskip("fcntl", reason="asfquart.sessionstore needs a POSIX system")

from asfquart import sessionstore
from asfquart.sessionstore import files

BACKENDS = ("memory", "disk")


def hsid(name: str) -> str:
    """A hashed session id as asfquart makes one: 64 hexadecimal digits."""
    return hashlib.sha3_256(name.encode()).hexdigest()


class Clock:
    """The wall clock, as far as a store under test is concerned. Starts at a round number."""

    def __init__(self, now: float = 1_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def tick(self, seconds: float) -> None:
        self.now += seconds


def memory_directory(fallback: pathlib.Path) -> pathlib.Path:
    """A directory of its own on tmpfs, not yet made. The caller removes it. On a system with no
    /dev/shm it is under ``fallback`` instead: the in-memory store works on any directory."""
    name = f"asfquart-pytest-{os.geteuid()}-{uuid.uuid4().hex[:12]}"
    return (files.SHM if files.SHM.is_dir() else fallback) / name


class Stores:
    """Makes stores for a test, and clears up after it: closes them and removes their files."""

    def __init__(self, tmp_path: pathlib.Path) -> None:
        self.tmp_path = tmp_path
        self.made: list[sessionstore.SessionStore] = []
        self.directories: list[pathlib.Path] = []

    def directory(self, backend: str) -> pathlib.Path:
        if backend == "memory":
            path = memory_directory(self.tmp_path)
        else:
            path = self.tmp_path / f"sessions-{uuid.uuid4().hex[:8]}"
        self.directories.append(path)
        return path

    def make(self, backend: str, directory: pathlib.Path | None = None, **options) -> sessionstore.SessionStore:
        if directory is None:
            directory = self.directory(backend)
        cls = sessionstore.MemoryStore if backend == "memory" else sessionstore.DiskStore
        store = cls(directory, **options)
        self.made.append(store)
        return store

    async def close(self) -> None:
        for store in self.made:
            await store.close()
        for path in self.directories:
            shutil.rmtree(path, ignore_errors=True)


def raw_rows(store: sessionstore.SessionStore) -> list[tuple]:
    """Every row in the store's database, ended or not, read behind the store's back."""
    conn = sqlite3.connect(f"file:{store.path}?mode=ro", uri=True)
    try:
        return conn.execute("SELECT hsid, uid, created, last_used, data FROM sessions ORDER BY created").fetchall()
    finally:
        conn.close()
