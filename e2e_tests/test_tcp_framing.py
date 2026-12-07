"""
SEMS #646: the async TCP stream parser must reject an unparsable Content-Length.

core/sip/sip_parser_async.cpp ignores the return value of str2int() for Content-Length, and
str2int() (core/AmUtils.cpp) accepts a leading '-'. A negative Content-Length therefore sets a
negative content_len; the body stage only checks the upper bound, so the message is framed as
complete and parser_state::get_msg_len() returns a negative length. tcp_base_trsp.cpp only guards
msg_len > MAX_TCP_MSGLEN, so the negative length reaches sip_msg::copy_msg_buf():

    buf = new char[msg_len + 1];      // negative -> std::bad_array_new_length (uncaught) ...
    memcpy(buf, msg_buf, msg_len);    // ... or msg_len as size_t -> huge copy -> SIGSEGV

Either way the process terminates, from inside the libevent read callback, on an unauthenticated
TCP message. (UDP does not use this framer.)

Upstream: https://github.com/sems-server/sems/issues/646

Runs against an isolated SEMS (the crash must not disturb the shared suite); the test fails until
the fix is backported.

Note: the related duplicate-Content-Length *desync* is not tested here. The suggested fix rejects a
duplicate Content-Length by dropping the connection, so a black-box "was the pipelined request
answered?" cannot separate fixed (connection closed, request dropped safely) from buggy (request
smuggled as a body); that one belongs in a sip_parser_async unit test.
"""

import time
import uuid

from sip import SipReply
from transport import TcpTransport


def build_options(dst, content_length="0", extra=()):
    """a minimal, otherwise valid OPTIONS over TCP. content_length is emitted verbatim as the
    Content-Length value; extra are extra header lines."""
    host, port = dst
    lines = [
        f"OPTIONS sip:test@{host}:{port} SIP/2.0",
        f"Via: SIP/2.0/TCP {host}:9;branch=z9hG4bK{uuid.uuid4().hex[:16]};rport",
        "Max-Forwards: 70",
        f"From: <sip:e2e@{host}>;tag={uuid.uuid4().hex[:8]}",
        f"To: <sip:test@{host}:{port}>",
        f"Call-ID: {uuid.uuid4().hex}",
        "CSeq: 1 OPTIONS",
        f"Contact: <sip:e2e@{host}:9;transport=tcp>",
        *extra,
        f"Content-Length: {content_length}",
        "",
        "",
    ]
    return "\r\n".join(lines).encode()


def _send_and_wait(t, dst, msg, timeout=3):
    """send one message on a fresh connection and return the first reply (or None)."""
    replies = []
    t.on_message = lambda data, peer, conn: replies.append(data)
    t.send(msg, dst, new_connection=True)
    deadline = time.monotonic() + timeout
    while not replies and time.monotonic() < deadline:
        time.sleep(0.05)
    return SipReply(replies[0].decode(errors="replace")) if replies else None


def test_tcp_negative_content_length_does_not_crash(isolated_sems):
    sems = isolated_sems()
    t = TcpTransport()
    try:
        conn = t.connect(sems.addr)
        # one otherwise valid OPTIONS whose Content-Length is negative
        t.send(build_options(sems.addr, content_length="-100000"), sems.addr)

        deadline = time.monotonic() + 2
        while sems.alive() and conn.closed is None and time.monotonic() < deadline:
            time.sleep(0.05)

        # fails until SEMS #646 is backported: the negative Content-Length reaches
        # sip_msg::copy_msg_buf() with a negative length and crashes the process.
        assert sems.alive(), "SEMS #646: negative Content-Length over TCP crashed SEMS"

        # once fixed, SEMS survived (it may 400 the message or drop the connection; either is
        # fine). confirm it is still serving by answering a well-formed OPTIONS.
        reply = _send_and_wait(t, sems.addr, build_options(sems.addr))
        assert reply is not None and reply.code == 200, "SEMS did not answer a well-formed OPTIONS"
    finally:
        t.close()
