"""
answer codecs for in-dialog offers (re-INVITE, UPDATE, hold/unhold) with try_avoid_transcoding and
aleg_single_codec_in_200ok/bleg_single_codec_in_200ok, relayed or processed locally by yeti
(aleg/bleg_relay_reinvite, aleg/bleg_relay_update, aleg/bleg_relay_hold).
initial offer/answer codec negotiation is in test_codec_groups.py

both legs use the codecs group 3 (PCMA, PCMU, telephone-event), the gateway supports PCMU only.
with try_avoid_transcoding the caller gets PCMU in 200 OK (codec answered by the gateway), so the call
goes without transcoding. without it the caller gets PCMA (group order) and media is transcoded.

expected answer to an in-dialog offer:
  * relayed: answer of the other leg processed by processSdpAnswer: try_avoid_transcoding puts codecs
    answered by the other leg first, otherwise the group order
  * local (processSdpOffer with local=true): try_avoid_transcoding keeps the codec in use on both legs
    first if it is offered, otherwise the group order.
    yeti answers in the group order regardless of try_avoid_transcoding now, so the call switches
    to the transcoding in the middle: local cases with avoid-transcoding fail until fixed
  * single codec in 200 OK of the leg the offer came from: the first codec and telephone-event only
every in-dialog offer is sent twice: the choice must stay the same for the next negotiations
"""

import time

import pytest

from checks import assert_call_cleaned_up
from codec_checks import (CODEC_OF_PT, GROUP_PCMA_PCMU, PT_PCMA, PT_PCMU, TE, assert_media, audio, codecs,
                          first_pt, groups)
from profiles import connect_call
import sdp as sdplib
from sip_ua import uri_hostport

NOT_RELAYED_WAIT = 0.5
REOFFERS = 2

CALLER_CODECS = ["pcma", "pcmu", "telephone-event"]
GW_CODECS = ["pcmu", "telephone-event"]
GW_REOFFER_CODECS = ["pcma", "pcmu", "telephone-event"]

# caller re-offer codecs order: PCMU first (the codec in use with try_avoid_transcoding, the order
# UAs usually re-offer in) and the codecs group order
OFFER_ORDERS = {
    "pcmu-first": ["pcmu", "telephone-event", "pcma"],
    "pcma-first": ["pcma", "pcmu", "telephone-event"],
}

avoid_param = pytest.mark.parametrize("avoid", [True, False], ids=["avoid-transcoding", "group-order"])
single_param = pytest.mark.parametrize("single", [True, False], ids=["single-codec", "all-codecs"])
relay_param = pytest.mark.parametrize("relay", [True, False], ids=["relay", "local"])
method_param = pytest.mark.parametrize("method", ["INVITE", "UPDATE"])
order_param = pytest.mark.parametrize("order", list(OFFER_ORDERS))


def setup_call(routing, caller, term_gw, avoid, aleg_single=False, **fields):
    """call where the gateway answers PCMU. returns payload type used by the caller"""
    caller.codecs = list(CALLER_CODECS)
    term_gw.codecs = list(GW_CODECS)
    reply = connect_call(routing, caller, term_gw, **groups(
        GROUP_PCMA_PCMU, GROUP_PCMA_PCMU, try_avoid_transcoding=avoid,
        aleg_single_codec_in_200ok=aleg_single, **fields))

    caller_pt = PT_PCMU if avoid else PT_PCMA
    check_answer(reply, caller_pt, aleg_single, "initial INVITE")
    check_media(caller, caller_pt, term_gw, PT_PCMU)
    return caller_pt


def check_answer(reply, pt, single, what, direction="sendrecv"):
    assert reply is not None and reply.code == 200, f"{what}: {reply and reply.raw}"
    assert reply.sdp is not None, f"{what}: no SDP answer:\n{reply.raw}"
    assert first_pt(reply) == pt, f"{what}: {CODEC_OF_PT[pt]} expected first, got {codecs(reply)}:\n{reply.raw}"
    if single:
        assert codecs(reply) == [CODEC_OF_PT[pt], TE], f"{what}: single codec expected:\n{reply.raw}"
    assert audio(reply)["direction"] == direction, f"{what}:\n{reply.raw}"


def check_media(a, a_pt, b, b_pt):
    """media goes between the agents in the codecs negotiated with each of them"""
    assert_media(b, a, b_pt, a_pt)
    assert_media(a, b, a_pt, b_pt)


def wait_relayed(receiver, method, t, relay, what):
    """relayed offer received by the other agent (None if relay is disabled)"""
    req = receiver.wait_request(method, pred=lambda r: r.time >= t and r.tag("to") is not None and r.sdp is not None,
                                timeout=2 if relay else NOT_RELAYED_WAIT)
    if not relay:
        assert req is None, f"{what} is relayed while relay is disabled:\n{req.raw}"
        return None
    assert req is not None, f"{what} is not relayed"
    if method == "INVITE":
        # next offer is allowed only after ACK (yeti replies 491 otherwise)
        ack = receiver.wait_request("ACK", pred=lambda r: r.call_id == req.call_id and r.cseq[0] == req.cseq[0])
        assert ack is not None, f"ACK for relayed {what} is not relayed"
    return req


def send_offer(agent, method, codecs_order=None, direction="sendrecv"):
    body = None
    if codecs_order is not None:
        body = agent.offer(media=[sdplib.Media("audio", agent.rtp.port, codecs=codecs_order, direction=direction)])
    return agent.reinvite(direction, body=body) if method == "INVITE" else agent.update(direction, body=body)


def hangup(rpc, cdrs, caller, term_gw):
    assert caller.bye().code == 200
    assert_call_cleaned_up(rpc, cdrs, caller, term_gw)


# offers from the caller

def caller_expected_pt(avoid):
    """the gateway answers PCMU only: the caller keeps PCMU with try_avoid_transcoding, PCMA by group order"""
    return PT_PCMU if avoid else PT_PCMA


@order_param
@single_param
@avoid_param
@relay_param
@method_param
def test_reoffer_from_caller(rpc, routing, cdrs, caller, term_gw, method, relay, avoid, single, order):
    relay_field = "aleg_relay_reinvite" if method == "INVITE" else "aleg_relay_update"
    setup_call(routing, caller, term_gw, avoid, aleg_single=single, **{relay_field: relay})

    pt = caller_expected_pt(avoid)
    for i in range(REOFFERS):
        what = f"{method} #{i + 1}"
        t = time.monotonic()
        reply = send_offer(caller, method, OFFER_ORDERS[order])
        check_answer(reply, pt, single, what)
        wait_relayed(term_gw, method, t, relay, what)
        check_media(caller, pt, term_gw, PT_PCMU)

    hangup(rpc, cdrs, caller, term_gw)


@single_param
@avoid_param
@relay_param
def test_hold_from_caller(rpc, routing, cdrs, caller, term_gw, relay, avoid, single):
    """hold/unhold re-INVITEs with relay_reinvite disabled: relayed only if aleg_relay_hold is enabled"""
    setup_call(routing, caller, term_gw, avoid, aleg_single=single,
               aleg_relay_reinvite=False, aleg_relay_hold=relay)

    pt = caller_expected_pt(avoid)
    for i in range(REOFFERS):
        for action, answer_direction in (("hold", "recvonly"), ("unhold", "sendrecv")):
            what = f"{action} #{i + 1}"
            t = time.monotonic()
            reply = getattr(caller, action)()
            check_answer(reply, pt, single, what, direction=answer_direction)
            wait_relayed(term_gw, "INVITE", t, relay, what)
        check_media(caller, pt, term_gw, PT_PCMU)

    hangup(rpc, cdrs, caller, term_gw)


@single_param
@avoid_param
def test_local_late_offer_reinvite(rpc, routing, cdrs, caller, term_gw, avoid, single):
    """late offer re-INVITE (without SDP) processed locally: yeti offers in 200 OK, the caller answers in ACK.
    the codec in use stays first in the offer"""
    caller_pt = setup_call(routing, caller, term_gw, avoid, aleg_single=single, aleg_relay_reinvite=False)

    for i in range(REOFFERS):
        what = f"late offer re-INVITE #{i + 1}"
        t = time.monotonic()
        caller.cseq += 1
        cseq = caller.cseq
        dst = uri_hostport(caller.remote_target)
        caller.request("INVITE", caller.remote_target, cseq, dst)
        reply = caller.wait_reply("INVITE", cseq)
        assert reply is not None and reply.code == 200, f"{what}: {reply and reply.raw}"
        assert reply.sdp is not None, f"{what}: no SDP offer in 200 OK:\n{reply.raw}"
        assert first_pt(reply) == caller_pt, f"{what}: {CODEC_OF_PT[caller_pt]} expected first:\n{reply.raw}"
        caller.request("ACK", caller.remote_target, cseq, dst, body=caller.answer(reply.sdp_body))
        caller.learn_remote_media(reply)
        assert term_gw.wait_request("INVITE", pred=lambda r: r.time >= t and r.tag("to") is not None,
                                    timeout=NOT_RELAYED_WAIT) is None, f"{what} is relayed"
        check_media(caller, caller_pt, term_gw, PT_PCMU)

    hangup(rpc, cdrs, caller, term_gw)


# offers from the gateway

def gw_expected_pt(avoid, relay, caller_pt):
    if not avoid:
        return PT_PCMA  # the B-leg group order
    # relayed: codec answered by the caller. local: codec in use on both legs
    return caller_pt if relay else PT_PCMU


def caller_pt_after(req, relay, caller_pt):
    """the caller answers the relayed offer with the first offered codec"""
    return first_pt(req) if relay else caller_pt


@single_param
@avoid_param
@relay_param
@method_param
def test_reoffer_from_gateway(rpc, routing, cdrs, caller, term_gw, method, relay, avoid, single):
    relay_field = "bleg_relay_reinvite" if method == "INVITE" else "bleg_relay_update"
    caller_pt = setup_call(routing, caller, term_gw, avoid,
                           bleg_single_codec_in_200ok=single, **{relay_field: relay})
    term_gw.codecs = list(GW_REOFFER_CODECS)

    for i in range(REOFFERS):
        what = f"{method} #{i + 1}"
        t = time.monotonic()
        reply = send_offer(term_gw, method)
        req = wait_relayed(caller, method, t, relay, what)
        caller_pt = caller_pt_after(req, relay, caller_pt)
        pt = gw_expected_pt(avoid, relay, caller_pt)
        check_answer(reply, pt, single, what)
        check_media(caller, caller_pt, term_gw, pt)

    hangup(rpc, cdrs, caller, term_gw)


@single_param
@avoid_param
@relay_param
def test_hold_from_gateway(rpc, routing, cdrs, caller, term_gw, relay, avoid, single):
    """hold/unhold re-INVITEs with relay_reinvite disabled: relayed only if bleg_relay_hold is enabled"""
    caller_pt = setup_call(routing, caller, term_gw, avoid, bleg_single_codec_in_200ok=single,
                           bleg_relay_reinvite=False, bleg_relay_hold=relay)
    term_gw.codecs = list(GW_REOFFER_CODECS)

    for i in range(REOFFERS):
        for action, answer_direction in (("hold", "recvonly"), ("unhold", "sendrecv")):
            what = f"{action} #{i + 1}"
            t = time.monotonic()
            reply = getattr(term_gw, action)()
            req = wait_relayed(caller, "INVITE", t, relay, what)
            caller_pt = caller_pt_after(req, relay, caller_pt)
            pt = gw_expected_pt(avoid, relay, caller_pt)
            check_answer(reply, pt, single, what, direction=answer_direction)
        check_media(caller, caller_pt, term_gw, pt)

    hangup(rpc, cdrs, caller, term_gw)


# codec change

@single_param
def test_local_reoffer_follows_relayed_codec_change(rpc, routing, cdrs, caller, term_gw, single):
    """relayed re-INVITE from the gateway moves both legs to PCMA. the next caller offer answered locally
    keeps PCMA: the codec in use, not the one chosen by the initial negotiation"""
    setup_call(routing, caller, term_gw, True, aleg_single=single,
               bleg_relay_reinvite=True, aleg_relay_update=False)

    term_gw.codecs = list(GW_REOFFER_CODECS)
    t = time.monotonic()
    reply = term_gw.reinvite()
    req = wait_relayed(caller, "INVITE", t, True, "gateway re-INVITE")
    assert first_pt(req) == PT_PCMA, f"relayed re-INVITE is expected to offer PCMA first:\n{req.raw}"
    check_answer(reply, PT_PCMA, False, "gateway re-INVITE")
    check_media(caller, PT_PCMA, term_gw, PT_PCMA)

    for i in range(REOFFERS):
        what = f"caller UPDATE #{i + 1}"
        t = time.monotonic()
        reply = send_offer(caller, "UPDATE", ["pcmu", "pcma", "telephone-event"])
        check_answer(reply, PT_PCMA, single, what)
        wait_relayed(term_gw, "UPDATE", t, False, what)
        check_media(caller, PT_PCMA, term_gw, PT_PCMA)

    hangup(rpc, cdrs, caller, term_gw)
