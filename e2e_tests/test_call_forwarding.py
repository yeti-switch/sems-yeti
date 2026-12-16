"""
call forwarding: 301/302 from the termination side followed by yeti with Diversion,
181 Call Is Being Forwarded (src/CallForwarding.h, SBCCallLeg::followRedirect, SBCCallLeg::process_181)

termination gateway (B-leg cache) redirect_mode_id:
  0 core (default): the SEMS transaction layer re-sends the INVITE to the Contact (bleg_max_30x_redirects)
  1 diversion: yeti makes a new routing attempt to the first Contact with a Diversion header:
    the one the 3xx brought, otherwise <redirected R-URI>;reason=<redirect_diversion_reason>;counter=1,
    above the Diversion headers of the routing profile. a 301/302 that may not be followed is
    replied '403 Redirect is not allowed' (as the core does)

origination gateway (A-leg cache):
  relay_181_mode_id: 0 default, 1 keep 181 when early media is suppressed, 2 relay 181 as 180
  send_181_on_redirect: '181 Call Is Being Forwarded' to the caller when yeti follows a redirect

gateways (etc/db_map/load_gateway_attributes_cache.json):
  30 - redirect mode diversion, transfer_tel_uri_host 127.0.0.1:15064
  31 - redirect mode diversion, redirect_diversion_reason user-busy
  32 - relay 181 kept, 33 - relay 181 as 180, 34 - send 181 on redirect
  35 - History-Info and Diversion, 36 - History-Info instead of Diversion,
  37 - redirect mode diversion with History-Info

routing profile aleg_send_181: routing treated the number rewrite as a forward (customers auth
setting); the A leg sends '181 Call Is Being Forwarded' to the caller before it connects the B leg

termination gateway (B-leg cache) history_info_send_mode_id: 0 no (default), 1 History-Info built
from the Diversion headers of the INVITE (RFC 7044, RFC 6044 section 5), 2 the same and the
Diversion headers removed
"""

import pytest

from checks import assert_call_cleaned_up, no_active_calls
from profiles import NO_ROUTES, YETI, route_to
from sip_ua import EarlyReply, TerminationGateway

GW_REDIRECT_DIVERSION = 30
GW_REDIRECT_DIVERSION_USER_BUSY = 31
GW_RELAY_181_KEEP = 32
GW_RELAY_181_AS_180 = 33
GW_SEND_181_ON_REDIRECT = 34
GW_HISTORY_INFO = 35
GW_HISTORY_INFO_ONLY = 36
GW_REDIRECT_HISTORY_INFO = 37
TEL_TARGET_PORT = 15064  # transfer_tel_uri_host of gateway 30


class RedirectingGateway(TerminationGateway):
    """replies 302 with the Contact and extra headers to the initial INVITE"""

    def __init__(self, contact=None, headers=(), **kw):
        super().__init__(**kw)
        self.redirect_contact = contact
        self.headers = list(headers)

    def _on_initial_invite(self, req):
        if self.invite_req is not None and req.branch == self.invite_req.branch:
            return  # retransmission
        self.invite_req = req
        self.call_id = req.call_id
        self.final_code = 302
        self.reply(req, 302, "Moved Temporarily", to_tag=self.tag,
                   extra=[f"Contact: {self.redirect_contact}", *self.headers])


def contact_of(gw, user="forwarded"):
    return f"<sip:{user}@{gw.ip}:{gw.port}>"


def diversion_of(gw, user="term-user", reason="unconditional"):
    return f"<sip:{user}@{gw.ip}:{gw.port}>;reason={reason};counter=1"


@pytest.fixture
def target(make_agent):
    """UAS the call is redirected to"""
    return make_agent()


@pytest.fixture
def redirect(spool):
    gws = []

    def make(contact, headers=()):
        gw = RedirectingGateway(contact=contact, headers=headers)
        gws.append(gw)
        return gw
    yield make
    for gw in gws:
        gw.stop()


def call(routing, caller, gw, headers=(), **fields):
    """route the call to gw, returns the final reply of the caller"""
    routing.set_profiles([route_to(gw, **fields), NO_ROUTES])
    reply = caller.invite(YETI, headers=headers)
    assert reply is not None, "no final reply for INVITE"
    return reply


def hangup(rpc, cdrs, caller, target):
    assert target.wait_request("ACK", call_id=target.call_id) is not None, "no ACK on the target"
    assert caller.bye().code == 200
    assert target.wait_request("BYE", call_id=target.call_id) is not None, "no BYE on the target"
    return assert_call_cleaned_up(rpc, cdrs, caller, target)


def diversions(req):
    return [v.strip() for h in req.header_all("diversion") for v in h.split(",")]


def history_info(req):
    return [v.strip() for h in req.header_all("history-info") for v in h.split(",")]


def ruri_host(ruri):
    return ruri.split("@", 1)[1].split(";")[0].split(":")[0]


# routing profile Diversion headers: newest first, escaped CRLF separated
ROUTING_DIVERSIONS = ('Diversion: "Office" <sip:100@pbx.example.com;user=phone>;reason=user-busy;counter=1'
                      "\\r\\nDiversion: <tel:200>;reason=no-answer")


def history_info_of_routing_diversions(ruri):
    """RFC 6044 section 5: bottom Diversion first, each next entry with the cause for the reason
    of the Diversion below it (no-answer 408, user-busy 486), the Request-URI last"""
    return [f"<sip:200@{ruri_host(ruri)};user=phone>;index=1",
            '"Office" <sip:100@pbx.example.com;user=phone;cause=408>;index=1.1',
            f"<{ruri};cause=486>;index=1.1.1"]


def test_core_redirect(rpc, routing, cdrs, caller, redirect, target):
    """default mode: the core re-sends the INVITE to the Contact, no Diversion, one CDR"""
    gw = redirect(contact_of(target))
    reply = call(routing, caller, gw, bleg_max_30x_redirects=1)
    assert reply.code == 200, reply.raw
    assert target.invite_req.ruri == f"sip:forwarded@{target.ip}:{target.port}", target.invite_req.raw
    assert diversions(target.invite_req) == [], target.invite_req.raw
    hangup(rpc, cdrs, caller, target)
    assert [c["attempt_num"] for c in cdrs.wait(caller.call_id)] == [1]


def test_redirect_with_diversion(rpc, routing, cdrs, caller, redirect, target):
    gw = redirect(contact_of(target))
    reply = call(routing, caller, gw, bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_DIVERSION)
    assert reply.code == 200, reply.raw
    inv = target.invite_req
    assert inv.ruri == f"sip:forwarded@{target.ip}:{target.port}", inv.raw
    assert diversions(inv) == [diversion_of(gw)], inv.raw
    assert not [r for r in caller.provisional if r.code == 181], "181 is not enabled for the origination gateway"

    hangup(rpc, cdrs, caller, target)
    found = cdrs.wait(caller.call_id)
    assert [(c["attempt_num"], c["disconnect_code"], c["is_last"]) for c in found] == \
        [(1, 302, False), (2, 200, True)], found


def test_redirect_diversion_reason(rpc, routing, cdrs, caller, redirect, target):
    gw = redirect(contact_of(target))
    reply = call(routing, caller, gw, bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_DIVERSION_USER_BUSY)
    assert reply.code == 200, reply.raw
    assert diversions(target.invite_req) == [diversion_of(gw, reason="user-busy")], target.invite_req.raw
    hangup(rpc, cdrs, caller, target)


def test_redirect_diversion_from_3xx(rpc, routing, cdrs, caller, redirect, target):
    """Diversion of the 3xx is used as is"""
    div = "<sip:term-user@carrier.example.com>;reason=no-answer;counter=1"
    gw = redirect(contact_of(target), headers=[f"Diversion: {div}"])
    reply = call(routing, caller, gw, bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_DIVERSION)
    assert reply.code == 200, reply.raw
    assert diversions(target.invite_req) == [div], target.invite_req.raw
    hangup(rpc, cdrs, caller, target)


def test_redirect_diversion_is_not_evaluated(rpc, routing, cdrs, caller, redirect, target):
    """values from the 3xx do not go through the parameter replacement of profile headers"""
    div = "<sip:$H(X-Secret)$ci@carrier.example.com>;reason=no-answer"
    gw = redirect(contact_of(target), headers=[f"Diversion: {div}"])
    reply = call(routing, caller, gw, headers=["X-Secret: secret"],
                 bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_DIVERSION)
    assert reply.code == 200, reply.raw
    assert diversions(target.invite_req) == [div], target.invite_req.raw
    hangup(rpc, cdrs, caller, target)


def test_redirect_diversion_above_routing_ones(rpc, routing, cdrs, caller, redirect, target):
    """the new Diversion goes first, the profile ones (escaped CRLF separated) follow, other headers kept"""
    gw = redirect(contact_of(target))
    reply = call(routing, caller, gw, bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_DIVERSION,
                 append_headers_req="Diversion: <sip:100@pbx.example.com>;reason=user-busy;counter=1"
                                    "\\r\\nDiversion: <tel:+200>;reason=no-answer\\r\\nX-Other: 1")
    assert reply.code == 200, reply.raw
    inv = target.invite_req
    assert diversions(inv) == [diversion_of(gw), "<sip:100@pbx.example.com>;reason=user-busy;counter=1",
                               "<tel:+200>;reason=no-answer"], inv.raw
    assert inv.header("x-other") == "1", inv.raw
    hangup(rpc, cdrs, caller, target)


def test_redirect_tel_contact(rpc, routing, cdrs, caller, redirect):
    """tel: Contact goes to transfer_tel_uri_host of the gateway"""
    target = TerminationGateway(port=TEL_TARGET_PORT)
    try:
        gw = redirect("<tel:+15550002>")
        reply = call(routing, caller, gw, bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_DIVERSION)
        assert reply.code == 200, reply.raw
        assert target.invite_req.ruri == f"sip:+15550002@127.0.0.1:{TEL_TARGET_PORT}", target.invite_req.raw
        assert diversions(target.invite_req) == [diversion_of(gw)], target.invite_req.raw
        hangup(rpc, cdrs, caller, target)
    finally:
        target.stop()


def test_redirect_limit(rpc, routing, cdrs, caller, redirect):
    """the second 302 exceeds bleg_max_30x_redirects: refused as the core does, no 3xx to the caller"""
    second = redirect("<sip:again@127.0.0.1:9>")
    first = redirect(contact_of(second))
    reply = call(routing, caller, first, bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_DIVERSION)
    assert reply.code >= 400, reply.raw
    assert second.invite_req is not None, "the redirect was not followed"
    assert no_active_calls(rpc, caller.remote_tag)
    found = cdrs.wait(caller.call_id)
    assert [(c["attempt_num"], c["disconnect_code"], c["disconnect_reason"]) for c in found] == \
        [(1, 302, "Moved Temporarily"), (2, 403, "Redirect is not allowed")], found


def test_redirect_not_allowed(rpc, routing, cdrs, caller, redirect, target):
    """bleg_max_30x_redirects 0: the core refuses the 302 whatever the mode"""
    gw = redirect(contact_of(target))
    reply = call(routing, caller, gw, bleg_max_30x_redirects=0, legb_gw_cache_id=GW_REDIRECT_DIVERSION)
    assert reply.code >= 400, reply.raw
    assert target.invite_req is None, "redirect is followed"
    found = cdrs.wait(caller.call_id)
    assert [(c["attempt_num"], c["disconnect_code"]) for c in found] == [(1, 403)], found


def test_send_181_on_redirect(rpc, routing, cdrs, caller, redirect, target):
    gw = redirect(contact_of(target))
    reply = call(routing, caller, gw, bleg_max_30x_redirects=1,
                 lega_gw_cache_id=GW_SEND_181_ON_REDIRECT, legb_gw_cache_id=GW_REDIRECT_DIVERSION)
    assert reply.code == 200, reply.raw
    r181 = [r for r in caller.provisional if r.code == 181]
    assert r181 and r181[0].reason == "Call Is Being Forwarded", caller.provisional
    hangup(rpc, cdrs, caller, target)


@pytest.mark.parametrize("aleg_gw, suppress, expected", [
    (None, False, (181, "Call Is Being Forwarded")),
    (None, True, (180, "Ringing")),  # suppressed early media turns every 18x into 180
    (GW_RELAY_181_KEEP, True, (181, "Call Is Being Forwarded")),
    (GW_RELAY_181_KEEP, False, (181, "Call Is Being Forwarded")),
    (GW_RELAY_181_AS_180, False, (180, "Ringing")),
])
def test_relay_181(rpc, routing, cdrs, caller, term_gw, aleg_gw, suppress, expected):
    fields = {"suppress_early_media": suppress}
    if aleg_gw is not None:
        fields["lega_gw_cache_id"] = aleg_gw
    term_gw.early_replies = [EarlyReply(181, "Call Is Being Forwarded")]
    reply = call(routing, caller, term_gw, **fields)
    assert reply.code == 200, reply.raw
    r18x = [r for r in caller.provisional if 180 <= r.code < 190]
    assert r18x and (r18x[0].code, r18x[0].reason) == expected, caller.provisional
    # suppressed early media: no body; otherwise the SDP of the 181 is relayed
    assert bool(r18x[0].body) == (not suppress), r18x[0].raw
    assert caller.bye().code == 200
    assert_call_cleaned_up(rpc, cdrs, caller, term_gw)


def test_history_info_with_diversion(rpc, routing, cdrs, caller, term_gw):
    reply = call(routing, caller, term_gw, legb_gw_cache_id=GW_HISTORY_INFO, append_headers_req=ROUTING_DIVERSIONS)
    assert reply.code == 200, reply.raw
    inv = term_gw.invite_req
    assert diversions(inv) == ['"Office" <sip:100@pbx.example.com;user=phone>;reason=user-busy;counter=1',
                               "<tel:200>;reason=no-answer"], inv.raw
    assert history_info(inv) == history_info_of_routing_diversions(inv.ruri), inv.raw
    assert caller.bye().code == 200
    assert_call_cleaned_up(rpc, cdrs, caller, term_gw)


def test_history_info_instead_of_diversion(rpc, routing, cdrs, caller, term_gw):
    reply = call(routing, caller, term_gw, legb_gw_cache_id=GW_HISTORY_INFO_ONLY,
                 append_headers_req=ROUTING_DIVERSIONS)
    assert reply.code == 200, reply.raw
    inv = term_gw.invite_req
    assert diversions(inv) == [], inv.raw
    assert history_info(inv) == history_info_of_routing_diversions(inv.ruri), inv.raw
    assert caller.bye().code == 200
    assert_call_cleaned_up(rpc, cdrs, caller, term_gw)


@pytest.mark.parametrize("legb_gw", [None, GW_HISTORY_INFO])
def test_history_info_not_sent(rpc, routing, cdrs, caller, term_gw, legb_gw):
    """not configured, or nothing to build it from"""
    fields = {"append_headers_req": ROUTING_DIVERSIONS} if legb_gw is None else {"legb_gw_cache_id": legb_gw}
    reply = call(routing, caller, term_gw, **fields)
    assert reply.code == 200, reply.raw
    assert history_info(term_gw.invite_req) == [], term_gw.invite_req.raw
    assert caller.bye().code == 200
    assert_call_cleaned_up(rpc, cdrs, caller, term_gw)


def test_history_info_on_redirect(rpc, routing, cdrs, caller, redirect, target):
    """the redirect's Diversion gives the redirected Request-URI and the target as entries"""
    gw = redirect(contact_of(target))
    reply = call(routing, caller, gw, bleg_max_30x_redirects=1, legb_gw_cache_id=GW_REDIRECT_HISTORY_INFO)
    assert reply.code == 200, reply.raw
    assert history_info(gw.invite_req) == [], gw.invite_req.raw
    inv = target.invite_req
    assert diversions(inv) == [diversion_of(gw)], inv.raw
    assert history_info(inv) == [f"<sip:term-user@{gw.ip}:{gw.port}>;index=1", f"<{inv.ruri};cause=302>;index=1.1"], \
        inv.raw
    hangup(rpc, cdrs, caller, target)


@pytest.mark.parametrize("send_181", [True, False, None])
def test_send_181_on_number_rewrite(rpc, routing, cdrs, caller, term_gw, send_181):
    fields = {} if send_181 is None else {"aleg_send_181": send_181}
    reply = call(routing, caller, term_gw, **fields)
    assert reply.code == 200, reply.raw
    r181 = [r for r in caller.provisional if r.code == 181]
    if send_181:
        assert len(r181) == 1 and r181[0].reason == "Call Is Being Forwarded", caller.provisional
        assert caller.provisional.index(r181[0]) == min(
            i for i, r in enumerate(caller.provisional) if r.code > 100), "181 is the first 18x"
    else:
        assert r181 == [], caller.provisional
    assert caller.bye().code == 200
    assert_call_cleaned_up(rpc, cdrs, caller, term_gw)
