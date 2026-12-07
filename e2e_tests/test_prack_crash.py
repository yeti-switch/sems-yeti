"""
SEMS #648: a PRACK must match only an INVITE server transaction.

trans_bucket::match_1xx_prack() (core/sip/trans_table.cpp) matched any stored server
transaction whose request method equals the method named in the PRACK's RAck header. It did
not require the transaction to be a UAS INVITE transaction. RFC 3262 reliable provisional
replies exist only for INVITE, so a PRACK whose RAck names PRACK could match an earlier PRACK
server transaction, and trans_layer::received_msg() then hit

    assert(msg->u.request->method != inv_t->msg->u.request->method);

aborting the process (SIGABRT). The fork builds with asserts live (no -DNDEBUG; CMake adds
-D_DEBUG), so this is a remote crash, not a no-op.

Upstream fix: https://github.com/sems-server/sems/commit/a2036f9679308d9552ac976a67fd87e077689770
(require t->type == TT_UAS and an INVITE request in match_1xx_prack).

This runs against an isolated, function-scoped SEMS (the isolated_sems fixture): the attack is
meant to crash the process, which must not disturb the shared session-scoped instances. The
test fails until the fix is backported into the fork.

Attack:
  1. A-leg rel100 'require': yeti sends a reliable 183 to the caller, which the caller PRACKs.
     That genuine PRACK creates a PRACK *UAS* transaction in SEMS under hash(call_id, cseq),
     with last_rseq == 0 (reliable sequence numbers are never stored for a PRACK).
  2. The caller sends a second in-dialog PRACK with 'RAck: 0 <first_prack_cseq> PRACK'. The
     RAck cseq selects the bucket of the first PRACK; rseq 0 == last_rseq 0, method PRACK ==
     the stored PRACK, and the dialog tags/Call-ID match, so match_1xx_prack returns the PRACK
     transaction and the assert fires.
"""

import time

from profiles import NO_ROUTES, Routing, route_to
from sip_ua import EarlyReply, uri_hostport

REL100_SUPPORTED = 1
REL100_REQUIRE = 3


def test_prack_matching_a_prack_transaction_does_not_crash(isolated_sems, caller, term_gw):
    sems = isolated_sems()
    Routing(sems.rpc).set_profiles([
        route_to(term_gw, aleg_rel100_mode_id=REL100_REQUIRE, bleg_rel100_mode_id=REL100_SUPPORTED),
        NO_ROUTES,
    ])
    caller.supported = ["100rel"]
    term_gw.early_replies = [EarlyReply(183, "Session Progress", reliable=True)]

    reply = caller.invite(sems.addr)
    assert reply is not None and reply.code == 200, reply and reply.raw

    # the caller PRACKed yeti's reliable 183 (Caller.invite does it), leaving a PRACK UAS
    # transaction in SEMS. with a single reliable 183 the dialog cseq is: 1 INVITE, 2 PRACK.
    r183 = [r for r in caller.provisional if r.code == 183 and r.header("rseq") is not None]
    assert r183, f"caller did not get a reliable 183 to PRACK: {caller.provisional}"
    # the reliable 183 may be retransmitted, but only one PRACK is sent (deduped by rseq), so
    # the dialog cseq is 1 INVITE + 1 PRACK. that PRACK's cseq is what we point RAck at.
    assert caller.cseq == 2, f"unexpected dialog cseq after PRACK: {caller.cseq}"
    first_prack_cseq = caller.cseq

    # craft a PRACK whose RAck names PRACK and points at the first PRACK's cseq
    caller.cseq += 1
    caller.request("PRACK", caller.remote_target, caller.cseq,
                   uri_hostport(caller.remote_target),
                   extra=[f"RAck: 0 {first_prack_cseq} PRACK"])

    # let SEMS process the crafted PRACK (and abort, on an unfixed build)
    deadline = time.monotonic() + 2
    while sems.alive() and time.monotonic() < deadline:
        time.sleep(0.05)

    # fails until SEMS #648 is backported: match_1xx_prack matches the PRACK UAS transaction and
    # the assert in trans_layer::received_msg() aborts the process.
    assert sems.alive(), "SEMS #648: a PRACK whose RAck names PRACK aborted SEMS"

    # once fixed, SEMS survived and still serves the dialog
    assert caller.bye().code == 200
