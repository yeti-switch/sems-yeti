"""
SEMS #655 (part 1): a trailing space after the CSeq method must be accepted.

core/sip/parse_cseq.cpp returns as soon as whitespace follows the method token, without calling
parse_method, so sip_cseq::method is left uninitialised (the constructor sets only num). The SIP
parser then compares that garbage method against the request method and usually rejects the
request. RFC 3261 allows LWS after the method, so 'CSeq: 1 OPTIONS ' (one trailing space) is valid
and must be answered normally.

Upstream: https://github.com/sems-server/sems/issues/655

This does not crash SEMS (it is a parse-then-reject), so it runs against the shared instance.
This test fails until the fix is backported (the bug yields a non-200 reply).

The companion part-2 bug (missing break in _parse_gen_params, so 'tag = abc' is misparsed) and the
CSeq parser correctness itself are better covered by parse_cseq / parse_common unit tests in the
SEMS fork; only the externally visible reply code is checked here.
"""

import uuid

from sip import SipClient

CONTROL_PORT = 5060


def build_options(cseq="1 OPTIONS"):
    host = "127.0.0.1"
    lines = [
        f"OPTIONS sip:test@{host}:{CONTROL_PORT} SIP/2.0",
        f"Via: SIP/2.0/UDP {host}:9;branch=z9hG4bK{uuid.uuid4().hex[:16]};rport",
        "Max-Forwards: 70",
        f"From: <sip:e2e@{host}>;tag={uuid.uuid4().hex[:8]}",
        f"To: <sip:test@{host}:{CONTROL_PORT}>",
        f"Call-ID: {uuid.uuid4().hex}",
        f"CSeq: {cseq}",
        f"Contact: <sip:e2e@{host}:9>",
        "Content-Length: 0",
        "",
        "",
    ]
    return "\r\n".join(lines)


def test_options_is_answered_without_trailing_cseq_space(sems):
    """control: a plain OPTIONS is answered 200 (guards the raw builder / transport)."""
    reply = SipClient().raw(build_options(cseq="1 OPTIONS"), CONTROL_PORT)
    assert reply is not None and reply.code == 200, reply and reply.raw


def test_trailing_space_after_cseq_method(sems):
    # fails until SEMS #655 is backported: parse_cseq returns before parse_method on the trailing
    # space, so the CSeq method is left unparsed and the request is rejected.
    reply = SipClient().raw(build_options(cseq="1 OPTIONS "), CONTROL_PORT)
    assert reply is not None and reply.code == 200, (
        f"SEMS #655: a trailing space after the CSeq method was rejected "
        f"({reply.code if reply else 'no reply'})")
