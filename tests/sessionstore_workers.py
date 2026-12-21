#!/usr/bin/env python3
"""An asfquart application with three worker processes and one session store, over real HTTP.

This is the case asfquart.sessionstore exists for. hypercorn starts three workers on one socket,
and each has its own app and its own connection to the store (tests/sessionstore_workers_app.py).
The tests log in through whichever worker takes the request, and then check the session with
every worker."""

import concurrent.futures
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest

import asfquart.auth
from tests.sessionstore_helpers import BACKENDS, memory_directory

pytestmark = pytest.mark.session

WORKERS = 3
REPO = pathlib.Path(__file__).resolve().parents[1]


class App:
    def __init__(self, base: str) -> None:
        self.base = base
        self.pids: set[int] = set()

    def call(self, method: str, path: str, cookie: str | None = None, **params) -> tuple[dict, str | None]:
        """One request on a connection of its own. Returns the answer and the session cookie the
        server set, if it set one ('' when it took the cookie away)."""
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        headers = {"Cookie": f"sessionapp={cookie}"} if cookie else {}
        request = urllib.request.Request(url, method=method, headers=headers)  # noqa: S310 - our own app, on loopback
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                status, body, sent = response.status, response.read(), response.headers
        except urllib.error.HTTPError as error:  # an answer with an error status is still an answer
            status, body, sent = error.code, error.read(), error.headers
        data = json.loads(body)
        data["status"] = status
        self.pids.add(data["pid"])
        for header in sent.get_all("Set-Cookie") or []:
            name, _, value = header.split(";")[0].partition("=")
            if name.strip() == "sessionapp":
                return data, value.strip()
        return data, None

    def login(self, uid: str) -> str:
        data, cookie = self.call("POST", f"/login/{uid}")
        assert data["status"] == 200 and cookie
        return cookie

    def everywhere(self, method: str, path: str, cookie: str | None = None) -> list[dict]:
        """The same request to every worker: bursts of requests that each hold a worker up for
        a moment, until all three have answered at least twice."""
        answers: list[dict] = []
        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            for _ in range(40):
                burst = [pool.submit(self.call, method, path, cookie, block=0.02) for _ in range(12)]
                answers += [future.result()[0] for future in burst]
                seen = [answer["pid"] for answer in answers]
                if len(set(seen)) == WORKERS and min(seen.count(pid) for pid in set(seen)) >= 2:
                    return answers
        raise AssertionError(f"reached only {len({a['pid'] for a in answers})} of {WORKERS} workers")

    def whoami_everywhere(self, cookie: str | None) -> set[str | None]:
        return {answer["uid"] for answer in self.everywhere("GET", "/whoami", cookie)}


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture(scope="module", params=BACKENDS)
def app(request, tmp_path_factory):
    home = tmp_path_factory.mktemp(f"sessionapp-{request.param}")
    token = home / "apptoken.txt"
    token.write_text("a-secret-for-signing-cookies-that-all-three-workers-share")
    token.chmod(0o600)  # there before the workers start, so that they do not each make one
    store = memory_directory(home) if request.param == "memory" else home / "sessions"
    port = _free_port()
    env = {
        **os.environ,
        "PYTHONUNBUFFERED": "1",
        "PYTHONPATH": os.pathsep.join([str(REPO / "src"), os.environ.get("PYTHONPATH", "")]),
        "SESSIONAPP_DIR": str(home),
        "SESSIONAPP_BACKEND": request.param,
        "SESSIONAPP_STORE": str(store),
    }
    log_path = home / "server.log"
    command = [sys.executable, "-m", "hypercorn", "--workers", str(WORKERS), "--bind", f"127.0.0.1:{port}"]
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(  # noqa: S603 - our own test app, fixed arguments
            [*command, "tests.sessionstore_workers_app:create_app()"],
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=REPO,
        )
    running = App(f"http://127.0.0.1:{port}")
    try:
        deadline = time.monotonic() + 60
        while True:
            try:
                if running.call("GET", "/count")[0]["status"] == 200:
                    break
            except OSError:
                pass  # not listening yet
            if proc.poll() is not None or time.monotonic() > deadline:
                raise AssertionError("the app did not start:\n" + log_path.read_text())
            time.sleep(0.1)
        yield running
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(30) == 0
        shutil.rmtree(store, ignore_errors=True)
        log = log_path.read_text()
        assert "Traceback" not in log and "database is locked" not in log, log
        assert len(running.pids) == WORKERS
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)


@pytest.fixture(autouse=True)
def nobody_logged_in(app):
    app.call("POST", "/revoke-all")


def test_a_login_through_one_worker_is_a_login_with_all_of_them(app):
    cookie = app.login("alice")
    answers = app.everywhere("GET", "/whoami", cookie)
    assert {answer["uid"] for answer in answers} == {"alice"}
    assert {tuple(answer["committees"]) for answer in answers} == {("httpd",)}
    assert len({answer["pid"] for answer in answers}) == WORKERS
    assert os.getpid() not in app.pids
    # asfquart's own decorator, which reads the session through the store
    assert {(a["status"], a["ok"]) for a in app.everywhere("GET", "/root", cookie)} == {(200, True)}
    refused = asfquart.auth.Requirements
    assert {a["error"] for a in app.everywhere("GET", "/root", app.login("bob"))} == {refused.E_NOT_ROOT}
    assert {a["error"] for a in app.everywhere("GET", "/root")} == {refused.E_NOT_LOGGED_IN}


def test_a_logout_through_one_worker_is_a_logout_from_all_of_them(app):
    cookie = app.login("alice")
    assert app.whoami_everywhere(cookie) == {"alice"}
    data, _cookie = app.call("POST", "/logout", cookie)
    assert data["status"] == 200
    # A copy of the cookie from before the logout is worth nothing to any worker
    assert app.whoami_everywhere(cookie) == {None}
    assert app.call("GET", "/count")[0]["count"] == 0


def test_a_revoked_user_is_logged_out_of_every_worker(app):
    laptop, phone, bob = app.login("alice"), app.login("alice"), app.login("bob")
    assert app.whoami_everywhere(laptop) == {"alice"} and app.whoami_everywhere(phone) == {"alice"}
    assert app.call("POST", "/revoke/alice")[0]["ended"] == 2
    assert app.whoami_everywhere(laptop) == {None}
    assert app.whoami_everywhere(phone) == {None}
    assert app.whoami_everywhere(bob) == {"bob"}


def test_a_replaced_session_is_replaced_for_every_worker(app):
    old = app.login("alice")
    data, new = app.call("POST", "/act-as/bob", old)
    assert data["status"] == 200 and new and new != old
    answers = app.everywhere("GET", "/whoami", new)
    assert {answer["uid"] for answer in answers} == {"bob"}
    assert {answer["metadata"]["acting_for"] for answer in answers} == {"alice"}
    assert app.whoami_everywhere(old) == {None}
    assert app.call("GET", "/count")[0]["count"] == 1


def test_one_session_replaced_through_several_workers_at_once_stays_one_session(app):
    """A browser sends requests side by side, and each lands on a different worker. All of
    them replace the same session; only one of the sessions they are given may work."""
    old = app.login("alice")
    with concurrent.futures.ThreadPoolExecutor(12) as pool:
        racing = [pool.submit(app.call, "POST", "/act-as/bob", old, block=0.05) for _ in range(12)]
        results = [future.result() for future in racing]
    assert len({data["pid"] for data, _cookie in results}) > 1
    # Every request was answered and given a cookie: asfquart sets it whatever the store did
    cookies = [cookie for data, cookie in results if data["status"] == 200]
    assert len(cookies) >= 1 and all(cookies)
    working = [cookie for cookie in cookies if app.call("GET", "/whoami", cookie)[0]["uid"] == "bob"]
    assert len(working) == 1
    assert app.whoami_everywhere(working[0]) == {"bob"}
    assert app.whoami_everywhere(old) == {None}
    assert app.call("GET", "/count")[0]["count"] == 1


def test_many_logins_at_once_through_all_workers(app):
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        logins = [pool.submit(app.call, "POST", f"/login/user{n}", None, block=0.01) for n in range(60)]
        cookies = {n: future.result()[1] for n, future in enumerate(logins)}
    assert app.call("GET", "/count")[0]["count"] == 60
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        reads = {n: pool.submit(app.call, "GET", "/whoami", cookie, block=0.01) for n, cookie in cookies.items()}
        assert {n: future.result()[0]["uid"] for n, future in reads.items()} == {n: f"user{n}" for n in range(60)}
