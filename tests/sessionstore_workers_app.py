#!/usr/bin/env python3
"""A small asfquart application with its sessions in a store, for tests/sessionstore_workers.py.

It is served by hypercorn with several worker processes on one socket. Each worker calls
create_app() and so makes its own app and its own store, pointed at the same directory. Every
answer names the process that gave it, so the test can tell which worker it reached.

``?block=<seconds>`` makes a worker sit on its hands before it answers. A worker that is busy
cannot take the next connection, so a burst of such requests is spread over all the workers.

The users log in through /login, not through OAuth: a login in progress is kept in the memory
of one process (see docs/one-process.md), and that is not what is under test here."""

import os
import time

import quart

import asfquart
import asfquart.auth
import asfquart.session
from asfquart import sessionstore

USERS = {
    "alice": {"uid": "alice", "fullname": "Alice Example", "isRoot": True, "pmcs": ["httpd"]},
    "bob": {"uid": "bob", "fullname": "Bob Example", "isRoot": False, "pmcs": ["tomcat"]},
}


def create_app():  # noqa: C901 - one function per route
    app = asfquart.construct(
        "sessionapp",
        app_dir=os.environ["SESSIONAPP_DIR"],  # holds apptoken.txt: every worker signs with the same secret
        cfg_file="no-such-file.yaml",
        oauth=False,
        force_login=False,
    )
    app.config["SESSION_COOKIE_NAME"] = "sessionapp"  # plain http on loopback, so not __Host- and Secure
    app.config["SESSION_COOKIE_SECURE"] = False
    store_class = sessionstore.MemoryStore if os.environ["SESSIONAPP_BACKEND"] == "memory" else sessionstore.DiskStore
    app.sessions = store_class(os.environ["SESSIONAPP_STORE"])

    def answer(**fields):
        return {"pid": os.getpid(), **fields}

    @app.before_request
    async def block():
        seconds = float(quart.request.args.get("block", 0))
        if seconds:
            time.sleep(seconds)  # noqa: ASYNC251 - blocking on purpose, see the module docstring

    @app.after_serving
    async def close():
        await app.sessions.close()

    @app.post("/login/<uid>")
    async def login(uid):
        await asfquart.session.awrite(USERS.get(uid, {"uid": uid}))
        return answer(uid=uid)

    @app.get("/whoami")
    async def whoami():
        session = await asfquart.session.read()
        if session is None:
            return answer(uid=None)
        return answer(uid=session.uid, committees=session.committees, metadata=session.metadata)

    @app.get("/root")
    @asfquart.auth.require(asfquart.auth.Requirements.root)
    async def root():
        return answer(ok=True)

    @app.errorhandler(asfquart.auth.AuthenticationFailed)
    async def refused(error):
        return answer(ok=False, error=error.message), error.errorcode

    @app.post("/act-as/<uid>")
    async def act_as(uid):
        """Replaces the session with one for another user, as an administrator might."""
        current = await asfquart.session.read()
        if current is None:
            return answer(uid=None), 401
        session = asfquart.session.ClientSession({**USERS[uid], "metadata": {"acting_for": current.uid}})
        await asfquart.session.areplace(session)
        return answer(uid=uid)

    @app.post("/logout")
    async def logout():
        await asfquart.session.aclear()
        return answer()

    @app.post("/revoke/<uid>")
    async def revoke(uid):
        return answer(ended=await app.sessions.revoke(uid))

    @app.post("/revoke-all")
    async def revoke_all():
        return answer(ended=await app.sessions.revoke_all())

    @app.get("/count")
    async def count():
        return answer(count=await app.sessions.count())

    return app
