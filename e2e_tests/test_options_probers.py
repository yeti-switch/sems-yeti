"""
SIP OPTIONS probers (load_sip_options_probers -> SEMS options_prober, OptionsSingleProbe).

probers are loaded from routing db on 'options_probers' version change in check_states()
(db_config fixture). all probers are replaced on reload.
  * OPTIONS sip:[ruri_username@]ruri_domain From: from_uri To: to_uri
  * Contact only if contact_uri is set, append_headers ('\\r\\n' escaped) are added
  * proxy / route_set: next hop
  * 401/407 challenge is answered with auth_username/auth_password. auth_realm (optional):
    challenge realm must be equal to it, missed/empty/null: any challenge realm is accepted
  * request every 'interval' seconds (the first one within the half of the interval).
    probers are checked by 1s timer, so the actual period is interval..interval+1s
state is checked by options_prober.show.probers
"""

import time

import pytest

from sip_ua import challenge_params, uri_of

PROBER_ID = 1


def prober_row(target, **fields):
    row = {
        "id": PROBER_ID,
        "name": "e2e-prober",
        "ruri_domain": f"{target.ip}:{target.port}",
        "ruri_username": "probe-user",
        "from_uri": "<sip:prober@yeti.e2e.invalid>",
        "to_uri": f"<sip:probe-user@{target.ip}:{target.port}>",
        "interval": 1,
    }
    row.update(fields)
    return row


def prober(rpc, prober_id=PROBER_ID):
    for p in rpc.call("options_prober.show.probers") or []:
        if p.get("id") == prober_id:
            return p
    return None


def wait_reply_code(rpc, code, timeout=5, prober_id=PROBER_ID):
    deadline = time.monotonic() + timeout
    while True:
        p = prober(rpc, prober_id)
        if (p and p["last_reply_code"] == code) or time.monotonic() > deadline:
            return p
        time.sleep(0.1)


def test_probe(rpc, db_config, make_remote):
    target = make_remote()
    db_config.set("options_probers", [prober_row(target)])

    req = target.wait_request("OPTIONS", timeout=3)
    assert req is not None, "OPTIONS is not sent"
    assert req.ruri == f"sip:probe-user@{target.ip}:{target.port}", req.raw
    assert uri_of(req.header("from")) == "sip:prober@yeti.e2e.invalid", req.raw
    assert uri_of(req.header("to")) == f"sip:probe-user@{target.ip}:{target.port}", req.raw
    assert req.header("contact") is None, req.raw

    p = wait_reply_code(rpc, 200)
    assert p and p["last_reply_code"] == 200, p


def test_interval(db_config, make_remote):
    interval = 2
    target = make_remote()
    db_config.set("options_probers", [prober_row(target, interval=interval)])
    assert target.wait_request("OPTIONS", timeout=3) is not None

    time.sleep(3 * (interval + 1) + 0.5)
    times = [r.time for r in target.requests_of("OPTIONS")]
    gaps = [round(b - a, 2) for a, b in zip(times, times[1:])]
    assert len(gaps) >= 3, f"{len(times)} OPTIONS with {interval}s interval"
    # probers are checked by 1s timer: the request is sent on the first tick after the interval
    assert all(interval - 0.3 <= g <= interval + 1.3 for g in gaps), f"gaps {gaps} with {interval}s interval"


def test_contact_and_append_headers(db_config, make_remote):
    target = make_remote()
    db_config.set("options_probers", [prober_row(
        target, contact_uri="sip:prober-contact@127.0.0.1:5060", append_headers="X-Probe: e2e\\r\\n")])

    req = target.wait_request("OPTIONS", timeout=3)
    assert req is not None
    # SEMS adds ;transport=udp (RFC 3261 19.1.4: equal URI)
    assert uri_of(req.header("contact")).split(";")[0] == "sip:prober-contact@127.0.0.1:5060", req.raw
    assert req.header("x-probe") == "e2e", req.raw


OTHER_REALM = "prober-realm.e2e.invalid"
AUTH = {"auth_username": "probe-auth", "auth_password": "probe-password"}


def authorized(target, code):
    hdr = "proxy-authorization" if code == 407 else "authorization"
    return [r.header(hdr) for r in target.requests_of("OPTIONS") if r.header(hdr)]


@pytest.mark.parametrize("auth_realm", ["missed", "empty", "null"])
@pytest.mark.parametrize("realm", ["ruri_domain", "other"])
@pytest.mark.parametrize("code", [401, 407])
def test_digest_auth(rpc, db_config, make_remote, code, realm, auth_realm):
    """auth_realm is not set: challenge is answered whether or not the realm equals ruri_domain"""
    target = make_remote()
    target.auth = ("probe-auth", "probe-password")
    target.auth_code = code
    target.REALM = f"{target.ip}:{target.port}" if realm == "ruri_domain" else OTHER_REALM
    row = prober_row(target, **AUTH)
    if auth_realm != "missed":
        row["auth_realm"] = "" if auth_realm == "empty" else None
    db_config.set("options_probers", [row])

    p = wait_reply_code(rpc, 200)
    assert p and p["last_reply_code"] == 200, p
    answers = authorized(target, code)
    assert answers, f"{code} challenge is not answered"
    assert challenge_params(answers[0])["realm"] == target.REALM
    assert challenge_params(answers[0])["username"] == "probe-auth"


@pytest.mark.parametrize("code", [401, 407])
def test_digest_auth_realm_match(rpc, db_config, make_remote, code):
    """auth_realm equals the challenge realm: challenge is answered"""
    target = make_remote()
    target.auth = ("probe-auth", "probe-password")
    target.auth_code = code
    target.REALM = OTHER_REALM
    db_config.set("options_probers", [prober_row(target, auth_realm=OTHER_REALM, **AUTH)])

    p = wait_reply_code(rpc, 200)
    assert p and p["last_reply_code"] == 200, p
    assert p["auth_realm"] == OTHER_REALM, p
    assert authorized(target, code), f"{code} challenge is not answered"


@pytest.mark.parametrize("code", [401, 407])
def test_digest_auth_realm_mismatch(rpc, db_config, make_remote, code):
    """auth_realm differs from the challenge realm: challenge is not answered"""
    target = make_remote()
    target.auth = ("probe-auth", "probe-password")
    target.auth_code = code
    target.REALM = OTHER_REALM
    db_config.set("options_probers", [prober_row(target, auth_realm="configured-realm.e2e.invalid", **AUTH)])

    p = wait_reply_code(rpc, code, timeout=3)
    assert p and p["last_reply_code"] == code, p
    assert not authorized(target, code), "challenge with foreign realm is answered"


def test_error_reply(rpc, db_config, make_remote):
    target = make_remote()
    target.reply_code = 503
    db_config.set("options_probers", [prober_row(target)])

    p = wait_reply_code(rpc, 503)
    assert p and p["last_reply_code"] == 503, p


@pytest.mark.parametrize("via", ["proxy", "route_set"])
def test_next_hop(db_config, make_remote, via):
    proxy = make_remote()
    hop = f"sip:{proxy.ip}:{proxy.port}"
    fields = {"ruri_domain": "target.e2e.invalid", "to_uri": "<sip:probe-user@target.e2e.invalid>"}
    if via == "proxy":
        fields["proxy"] = hop
    else:
        fields["route_set"] = f"<{hop};lr>"
    db_config.set("options_probers", [prober_row(proxy, **fields)])

    req = proxy.wait_request("OPTIONS", timeout=3)
    assert req is not None, "OPTIONS is not sent to the next hop"
    assert uri_of(req.ruri).endswith("target.e2e.invalid"), req.raw
    assert req.route_set == [f"<{hop};lr>"], req.raw


def test_removal(db_config, make_remote):
    target = make_remote()
    db_config.set("options_probers", [prober_row(target)])
    assert target.wait_request("OPTIONS", timeout=3) is not None

    db_config.set("options_probers", [])
    time.sleep(0.5)  # in-flight request
    t = time.monotonic()
    time.sleep(2.5)
    assert target.requests_of("OPTIONS", after=t) == [], "OPTIONS are sent after prober removal"


def test_multiple_probers(rpc, db_config, make_remote):
    target1, target2 = make_remote(), make_remote()
    db_config.set("options_probers", [prober_row(target1, id=1), prober_row(target2, id=2, name="e2e-prober-2")])

    assert target1.wait_request("OPTIONS", timeout=3) is not None
    assert target2.wait_request("OPTIONS", timeout=3) is not None
    assert wait_reply_code(rpc, 200, prober_id=1)["last_reply_code"] == 200
    assert wait_reply_code(rpc, 200, prober_id=2)["last_reply_code"] == 200


@pytest.mark.parametrize("append_headers, expected, absent", [
    pytest.param("X-Probe: e2e\\r\\n\\r\\nX-Probe-2: 2", {"x-probe": "e2e", "x-probe-2": "2"}, [], id="empty_line"),
    pytest.param("\\r\\nX-Probe: e2e", {"x-probe": "e2e"}, [], id="leading_line_break"),
    pytest.param("X-Probe: e2e\\r\\nX-Empty: \\r\\nX-Probe-2: 2", {"x-probe": "e2e", "x-probe-2": "2"}, ["x-empty"],
                 id="empty_value"),
])
def test_append_headers_line_breaks(db_config, make_remote, append_headers, expected, absent):
    """empty lines and headers with empty values in append_headers (see test_append_headers.py):
    the parser stops at an empty line, the headers after it are lost"""
    target = make_remote()
    db_config.set("options_probers", [prober_row(target, append_headers=append_headers)])

    req = target.wait_request("OPTIONS", timeout=3)
    assert req is not None
    for name, value in req.headers:
        assert name and value, f"empty header line '{name}: {value}':\n{req.raw}"
    for name, value in expected.items():
        assert req.header(name) == value, req.raw
    for name in absent:
        assert req.header(name) is None, req.raw
