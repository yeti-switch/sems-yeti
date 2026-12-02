"""
SEMS redis module (apps/redis) and its clients against a fake Redis server. see redis_reconnect_loop.md

test_script_load_failure: reconnection when SCRIPT LOAD fails.

redis connections of one client ('target') are pointed to two fake Redis servers (lib/fake_redis.py),
ROLE: master. the other client stays on the local redis (127.0.0.1:6379). both clients use the same
redis_app thread of the SEMS redis module:
  * registrar: registrar_read / registrar_write load 2 scripts each, subscription_read 1 script
  * resources (yeti): resource_read loads 2 scripts (get_all_resources, check_resources),
    resource_write 1 script (invalidate_resources)

fake server modes:
  * loading: every SCRIPT LOAD is answered with '-LOADING' (replica in full resync after a master switch)
  * drop: the fake server closes the socket while both SCRIPT LOADs are pending (Sentinel CLIENT KILL,
    redis restart): hiredis runs the pending callbacks with a NULL reply before the disconnect callback

expected: SEMS drops the connection, reconnects every ~2s (RedisConnectionPool reconnect_timer) and,
once SCRIPT LOAD succeeds, all the target connections are connected (redis_connected metric).

with 2+ hosts RedisApp::Connection::on_disconnect called for the second failed SCRIPT LOAD while the
socket is still connected loops forever (RedisConnection::reconnect() returns -1 on each pass):
the redis_app thread spins, the socket is never closed and no connection is made anymore.
the test fails (and SEMS does not stop on SIGTERM) until it is fixed in SEMS.

test_password_auth (R5): password without username. registrar sends 'AUTH <password>', yeti resources
(ResourceRedisConnection::cfg2RedisCfg: need_auth = !username.empty()) send no AUTH at all:
every ROLE gets -NOAUTH and the resources connections never connect. fails for resources until fixed.

test_send_while_disconnecting (R2): the registrar_write context is 'disconnecting' (READONLY reply
received, another reply still pending) while the RedisConnection is still marked connected. a new
request fails in redisAsyncFormattedCommand; RedisConnectionPool::process_request_event has already
moved session_id/user_data into RedisReplyCtx, so no FailedToSend reply is posted and user_data is
deleted: the REGISTER gets no final reply. expected: 500. fails until fixed in SEMS.
"""

import contextlib
import os
import re
import threading
import time
import urllib.request

import pytest

from conftest import CONTROL_PORT, SPOOL_DIR, make_config_variant, run_sems
from fake_redis import FakeRedis
from profiles import AOR1, AOR2
from sip_ua import Registrant

FAKE_REDIS_PORTS = (16379, 16380)
REDIS_PASSWORD = "e2e-secret"
SHIFT = 700
SEMS_ADDR = ("127.0.0.1", CONTROL_PORT + SHIFT)
RTP_LOW = 36000  # below the variants ranges (srtp: 38000)
METRICS_URL = f"http://127.0.0.1:{8090 + SHIFT}/metrics"
RECONNECT_INTERVAL = 2

FAKE_HOSTS = "{ " + ", ".join(f'"127.0.0.1:{p}"' for p in FAKE_REDIS_PORTS) + " }"

# redis connection ids of the clients
TARGETS = {
    "registrar": {"conns": ("registrar_read", "registrar_write", "subscription_read")},
    "resources": {"conns": ("resource_read", "resource_write")},
}


def target_replace(target, options=()):
    """etc/sems.conf replacements: read/write hosts of the target client = fake redis ports,
    extra options (e.g. password) in both read and write sections"""
    if target == "registrar":
        lines = "".join(rf"\1{o}\n" for o in options)
        return [(r"( +)hosts = 127\.0\.0\.1:6379\n", rf"\1hosts = {FAKE_HOSTS}\n{lines}")]
    lines = "".join(rf"\2        {o}\n" for o in options)
    return [(r"(\n( +)resources \{\n +scripts_dir = \S+\n)",
             rf"\1\2    read {{\n\2        hosts = {FAKE_HOSTS}\n{lines}\2    }}\n"
             rf"\2    write {{\n\2        hosts = {FAKE_HOSTS}\n{lines}\2    }}\n")]


def redis_connected(conn_id):
    with urllib.request.urlopen(METRICS_URL, timeout=5) as r:
        text = r.read().decode()
    m = re.search(rf'^\w*redis_connected\{{[^}}]*connection="{conn_id}"[^}}]*\}}\s+(\d+)', text, re.MULTILINE)
    return int(m.group(1)) if m else None


def wait_connected(conn_ids, timeout):
    deadline = time.monotonic() + timeout
    while True:
        state = {c: redis_connected(c) for c in conn_ids}
        if all(v == 1 for v in state.values()) or time.monotonic() > deadline:
            return state
        time.sleep(0.2)


@pytest.fixture
def fake_redis():
    srv = FakeRedis(FAKE_REDIS_PORTS)
    yield srv
    srv.stop()


@pytest.fixture
def start_sems(spool, fake_redis, request):
    """factory: start_sems(target, options) runs SEMS with the target redis hosts = fake redis ports"""
    name = re.sub(r"\W+", "_", request.node.name).strip("_")
    with contextlib.ExitStack() as stack:
        def start(target, options=()):
            conf = os.path.join(SPOOL_DIR, f"sems_{name}.conf")
            make_config_variant(conf, SHIFT, rtp_low=RTP_LOW, replace=target_replace(target, options))
            log = os.path.join(SPOOL_DIR, f"sems_{name}.log")
            return stack.enter_context(run_sems(conf, log, CONTROL_PORT + SHIFT))
        yield start


def two_scripts_conns(conns):
    return [c for c in conns if c.script_loads >= 2]


@pytest.mark.parametrize("mode", ["loading", "drop"])
@pytest.mark.parametrize("target", list(TARGETS))
def test_script_load_failure(target, mode, fake_redis, start_sems):
    fake_redis.set_mode(mode)
    start_sems(target)

    # the first failed connection with 2 pending SCRIPT LOADs (registrar_read/write or resource_read)
    failed = fake_redis.wait(two_scripts_conns, timeout=10)
    assert failed, f"no connection with 2 SCRIPT LOADs: {fake_redis.snapshot()}"
    first = failed[0]
    t0 = time.monotonic()

    if mode == "loading":
        assert first.closed_by_peer.wait(3), \
            f"SEMS did not close the connection after SCRIPT LOAD errors (redis_app thread stuck?): {first}"

    # redis_app thread is alive: new connections keep coming and load scripts again
    reconnected = fake_redis.wait(
        lambda conns: len([c for c in two_scripts_conns(conns) if c.opened > t0]) >= 2,
        timeout=4 * RECONNECT_INTERVAL)
    assert reconnected, f"SEMS did not reconnect after failed SCRIPT LOAD: {fake_redis.snapshot()}"

    # recovery: SCRIPT LOAD succeeds, all the target connections are connected
    fake_redis.set_mode("ok")
    state = wait_connected(TARGETS[target]["conns"], timeout=5 * RECONNECT_INTERVAL)
    assert all(v == 1 for v in state.values()), f"{target} redis connections are not connected: {state}"


@pytest.mark.parametrize("target", list(TARGETS))
def test_password_auth(target, fake_redis, start_sems):
    fake_redis.password = REDIS_PASSWORD
    start_sems(target, options=[f'password = "{REDIS_PASSWORD}"'])

    state = wait_connected(TARGETS[target]["conns"], timeout=3 * RECONNECT_INTERVAL)
    assert all(v == 1 for v in state.values()), \
        f"{target} redis connections are not connected: {state}, fake redis: {fake_redis.snapshot()}"
    for c in fake_redis.snapshot():
        assert c.auth == [REDIS_PASSWORD], f"unexpected AUTH: {c}"


def contact(n):
    return f"<sip:device{n}@127.0.0.1:{40000 + n}>"


class RegisterThread(threading.Thread):
    """REGISTER in background: Registrant.register blocks until the final reply (or 5s timeout)"""

    def __init__(self, aor, n):
        super().__init__(daemon=True)
        self.registrant = Registrant(aor["user"], aor["password"])
        self.n = n
        self.reply = None
        self.start()

    def run(self):
        self.reply = self.registrant.register(SEMS_ADDR, contact(self.n))

    def finish(self, timeout=10):
        self.join(timeout)
        if self.registrant:
            self.registrant.stop()
            self.registrant = None
        return self.reply


def test_send_while_disconnecting(fake_redis, start_sems):
    start_sems("registrar")
    state = wait_connected(TARGETS["registrar"]["conns"], timeout=5 * RECONNECT_INTERVAL)
    assert all(v == 1 for v in state.values()), f"registrar redis connections are not connected: {state}"

    fake_redis.set_evalsha_mode("hold_readonly")
    threads = []
    held = None
    try:
        # A: bind EVALSHA is held
        threads.append(RegisterThread(AOR1, 1))
        conns = fake_redis.wait(lambda conns: [c for c in conns if c.evalsha_held >= 1], timeout=5)
        assert conns, f"no EVALSHA from REGISTER A: {fake_redis.snapshot()}"
        held = conns[0]

        # B: A is answered with READONLY, B stays pending. SEMS requests the disconnect,
        # hiredis waits for B reply: the context is 'disconnecting', RedisConnection is still connected
        threads.append(RegisterThread(AOR2, 2))
        assert fake_redis.readonly_sent.wait(5), f"no EVALSHA from REGISTER B: {fake_redis.snapshot()}"
        reply_a = threads[0].finish()
        assert reply_a is not None and reply_a.code == 500, \
            f"REGISTER A (READONLY reply): {reply_a and reply_a.raw}"

        # C: sent while the context is 'disconnecting'
        c = RegisterThread(AOR1, 3)
        threads.append(c)
        reply_c = c.finish()
        assert reply_c is not None, \
            "no final reply for REGISTER sent while the redis connection is closing (FailedToSend reply is lost)"
        assert reply_c.code == 500, reply_c.raw
    finally:
        # B gets NULL reply (I/O error) on close, SEMS reconnects
        if held:
            held.close()
        for t in threads:
            t.finish()
