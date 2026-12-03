"""
append headers from the routing DB on the SIP messages yeti sends.

the routing DB returns the headers separated by escaped line breaks ('\\r\\n' text). the routing
procedure returned an empty line for customer trunks without own append_headers:
'Allow: ...\\r\\n\\r\\nDiversion: ...'. yeti since v1.15.10 put it into the INVITE as one header value
with real line breaks: the empty line ends the INVITE headers, the rest of the headers is taken as
the body (udp) or as the next message (tcp: '400 Bad Request' from the gateway).

expected for every mechanism: each header on its own line, empty lines and headers with empty values
dropped, the body (SDP or none) is not changed.
`
profile fields (SBCCallProfile, evaluated by SBCCallProfile::evaluateHeaders):
  * append_headers: initial B-leg INVITE; the reply to the caller for a refusing profile
  * append_headers_req: every B-leg request (INVITE, BYE, ...)
  * aleg_append_headers_req: requests to the caller (BYE from the gateway side)
  * aleg_append_headers_reply: 180-189 and 200 replies to the caller
gateways cache (etc/db_map/load_gateway_attributes_cache.json, gateway 20):
  * transfer_append_headers_req: INVITE to transfer_tel_uri_host after REFER to a tel: URI.
    array of entries, an entry may have several headers
OPTIONS probers append_headers (SEMS options_prober): test_options_probers.py
"""

import pytest

from checks import assert_call_cleaned_up, no_active_calls
from profiles import NO_ROUTES, YETI, connect_call, route_to
from sip_ua import TerminationGateway, uri_user

ALLOW = "Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, UPDATE, INFO"
DIVERSION = "<sip:15550002@diversion.example.com>;reason=no-answer;privacy=off;counter=1"

# headers string as the routing DB returns it -> (expected headers, headers that must be absent)
CASES = {
    # routing DB: customer trunk append_headers is '' (or NULL) and Diversion relay is enabled
    "allow_empty_line_diversion": (
        f"{ALLOW}\\r\\n\\r\\nDiversion: {DIVERSION}",
        {"diversion": [DIVERSION]}, []),
    "trailing_line_breaks": (
        "X-A: 1\\r\\n\\r\\n",
        {"x-a": ["1"]}, []),
    "leading_line_breaks": (
        "\\r\\n\\r\\nX-A: 1",
        # we do not perform headers names unescaping and resulting header with '\' 'r' 'n' in it is a valid one
        {"\\r\\n\\r\\nx-a": ["1"]}, []),
    "empty_values": (
        "X-A: 1\\r\\nX-Empty: \\r\\nX-Spaces:   \\r\\nX-B: 2",
        {"x-a": ["1"], "x-b": ["2"]}, ["x-empty", "x-spaces"]),
    "same_name_headers": (
        "X-Same: 1\\r\\n\\r\\nX-Same: 2",
        {"x-same": ["1", "2"]}, []),
}

# gateway 20 in etc/db_map/load_gateway_attributes_cache.json
TRANSFER_GW_CACHE_ID = 20
TRANSFER_TARGET_PORT = 15060  # transfer_tel_uri_host 127.0.0.1:15060
TRANSFER_EXPECTED = {"x-transfer-a": ["1"], "x-transfer-b": ["2"], "x-transfer-c": ["3"]}
TRANSFER_ABSENT = ["x-transfer-empty"]


def check_headers(msg, expected, absent, sdp):
    """expected headers, no empty header lines and the body is not changed.
    sdp: True - SDP body, False - no body, None - either"""
    what = f"{msg.start_line}:\n{msg.raw}"
    for name, value in msg.headers:
        assert name and value, f"empty header line '{name}: {value}' in {what}"
    for name, values in expected.items():
        assert msg.header_all(name) == values, f"{name}: {msg.header_all(name)} in {what}"
    for name in absent:
        assert msg.header(name) is None, f"{name} with empty value is sent in {what}"
    if sdp is None:
        assert msg.body == "" or msg.body.startswith("v=0\r\n"), f"body is not SDP (headers in the body?) in {what}"
    elif sdp:
        assert msg.body.startswith("v=0\r\n"), f"body is not SDP (headers in the body?) in {what}"
    else:
        assert msg.body == "", f"unexpected body (headers in the body?) in {what}"
    assert int(msg.header("content-length") or 0) == len(msg.body.encode()), what


def check_case(msg, case, sdp):
    _, expected, absent = CASES[case]
    check_headers(msg, expected, absent, sdp)


@pytest.fixture(params=["udp", "tcp"])
def gw(request, sems):
    g = TerminationGateway(transport=request.param)
    yield g
    g.stop()


def gw_ruri(gw):
    return f"sip:term-user@{gw.ip}:{gw.port}" + ("" if gw.transport == "UDP" else f";transport={gw.transport.lower()}")


def hangup(rpc, cdrs, caller, gw):
    assert caller.bye().code == 200
    assert gw.wait_request("BYE", call_id=gw.call_id) is not None, "no BYE on termination side"
    assert_call_cleaned_up(rpc, cdrs, caller, gw)


@pytest.mark.parametrize("case", list(CASES))
def test_append_headers(rpc, routing, cdrs, caller, gw, case):
    """initial B-leg INVITE"""
    routing.set_profiles([route_to(gw, ruri=gw_ruri(gw), append_headers=CASES[case][0]), NO_ROUTES])

    reply = caller.invite(YETI)

    inv = gw.invite_req
    assert inv is not None, "termination gateway did not receive INVITE"
    check_case(inv, case, sdp=True)

    assert reply is not None and reply.code == 200, reply and reply.raw
    assert gw.wait_request("ACK", call_id=inv.call_id) is not None, "no ACK on termination side"
    hangup(rpc, cdrs, caller, gw)


@pytest.mark.parametrize("case", list(CASES))
def test_append_headers_refusing_profile(rpc, routing, cdrs, caller, term_gw, case):
    """reply to the caller for the refusing profile"""
    routing.set_profiles([{**NO_ROUTES, "append_headers": CASES[case][0]}])

    reply = caller.invite(YETI)
    assert reply is not None, "no final reply for INVITE"
    check_case(reply, case, sdp=False)
    assert reply.code == 404, reply.raw
    assert_call_cleaned_up(rpc, cdrs, caller, code=0, reason="", internal=(404, "No routes"))


@pytest.mark.parametrize("case", list(CASES))
def test_append_headers_req(rpc, routing, cdrs, caller, gw, case):
    """every B-leg request: initial INVITE and BYE"""
    routing.set_profiles([route_to(gw, ruri=gw_ruri(gw), append_headers_req=CASES[case][0]), NO_ROUTES])

    reply = caller.invite(YETI)
    inv = gw.invite_req
    assert inv is not None, "termination gateway did not receive INVITE"
    check_case(inv, case, sdp=True)
    assert reply is not None and reply.code == 200, reply and reply.raw
    assert gw.wait_request("ACK", call_id=inv.call_id) is not None, "no ACK on termination side"

    assert caller.bye().code == 200
    bye = gw.wait_request("BYE", call_id=inv.call_id)
    assert bye is not None, "no BYE on termination side"
    check_case(bye, case, sdp=False)
    assert_call_cleaned_up(rpc, cdrs, caller, gw)


@pytest.mark.parametrize("case", list(CASES))
def test_aleg_append_headers_req(rpc, routing, cdrs, caller, term_gw, case):
    """requests to the caller: BYE from the gateway side"""
    connect_call(routing, caller, term_gw, aleg_append_headers_req=CASES[case][0])

    assert term_gw.bye().code == 200
    bye = caller.wait_request("BYE", call_id=caller.call_id)
    assert bye is not None, "no BYE on the caller side"
    check_case(bye, case, sdp=False)
    assert_call_cleaned_up(rpc, cdrs, caller, term_gw)


@pytest.mark.parametrize("case", list(CASES))
def test_aleg_append_headers_reply(rpc, routing, cdrs, caller, term_gw, case):
    """200 OK to the caller"""
    reply = connect_call(routing, caller, term_gw, aleg_append_headers_reply=CASES[case][0])
    check_case(reply, case, sdp=True)
    hangup(rpc, cdrs, caller, term_gw)


def test_transfer_append_headers_req(rpc, routing, cdrs, caller, term_gw):
    """INVITE to the transfer target after REFER to a tel: URI (gateways cache transfer_append_headers_req)"""
    target = TerminationGateway(port=TRANSFER_TARGET_PORT)
    try:
        connect_call(routing, caller, term_gw, legb_gw_cache_id=TRANSFER_GW_CACHE_ID, bleg_max_transfers=1)

        refer = term_gw.in_dialog("REFER", extra=["Refer-To: <tel:+15550001>",
                                                  f"Referred-By: <sip:term-user@{term_gw.ip}:{term_gw.port}>"])
        assert refer is not None and refer.code == 202, refer and refer.raw

        inv = target.wait_request("INVITE", timeout=5)
        assert inv is not None, "transfer target did not receive INVITE"
        assert uri_user(inv.ruri) == "+15550001", inv.raw
        check_headers(inv, TRANSFER_EXPECTED, TRANSFER_ABSENT, sdp=None)
        assert target.wait_request("ACK", call_id=inv.call_id) is not None, "no ACK on the transfer target"

        assert caller.bye().code == 200
        assert target.wait_request("BYE", call_id=inv.call_id) is not None, "no BYE on the transfer target"
        assert no_active_calls(rpc, caller.remote_tag, inv.tag("from")), "yeti still has sessions of the call"
    finally:
        target.stop()
