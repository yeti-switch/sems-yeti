#include "YetiTest.h"
#include "../src/Q850.h"
#include "../src/ReasonParser.h"

using namespace q850;

namespace {

AmArg mode_row(int policy_id, int mode)
{
    AmArg r;
    r["o_policy_id"]    = policy_id;
    r["o_q850_mode_id"] = mode;
    return r;
}

AmArg code_row(int id, int ns, int code, int cause, const char *text = nullptr, int policy_id = -1)
{
    AmArg r;
    if (policy_id >= 0)
        r["o_policy_id"] = policy_id;
    r["o_id"]           = id;
    r["o_namespace_id"] = ns;
    r["o_code"]         = code;
    if (cause)
        r["o_q850_cause"] = cause;
    else
        r["o_q850_cause"] = AmArg(); // NULL in the DB
    if (text)
        r["o_q850_text"] = text;
    return r;
}

/* global relay; policy 5 disabled, 6 generate, 7 inherit
 * 113 (TM No routes) -> 3, 125 (TS Rtp timeout) -> 41, 1505 (TS Ringing timeout) -> 19 "Ringing timeout",
 * SIP 486 -> 21, 111 without a cause; policy 6 overrides 113 -> 2 and SIP 486 -> 17 */
void load_test_config(Config &cfg)
{
    AmArg modes;
    modes.push(mode_row(0, MODE_RELAY));
    modes.push(mode_row(5, MODE_DISABLED));
    modes.push(mode_row(6, MODE_GENERATE));
    modes.push(mode_row(7, MODE_INHERIT));
    cfg.load_modes(modes);

    AmArg codes;
    codes.push(code_row(113, 0, 404, 3));
    codes.push(code_row(111, 0, 404, 0));
    codes.push(code_row(125, 1, 200, 41));
    codes.push(code_row(1505, 1, 487, 19, "Ringing timeout"));
    codes.push(code_row(500486, 2, 486, 21));
    codes.push(code_row(130, 1, 408, 200)); // out of range, ignored
    cfg.load_codes(codes);

    AmArg overrides;
    overrides.push(code_row(113, 0, 404, 2, nullptr, 6));
    overrides.push(code_row(500486, 2, 486, 17, nullptr, 6));
    cfg.load_code_overrides(overrides);
}

} // namespace

TEST_F(YetiTest, Q850SipCodeMapping)
{
    ASSERT_EQ(cause_for_sip_code(404), 1);
    ASSERT_EQ(cause_for_sip_code(408), 102);
    ASSERT_EQ(cause_for_sip_code(480), 18);
    ASSERT_EQ(cause_for_sip_code(484), 28);
    ASSERT_EQ(cause_for_sip_code(486), 17);
    ASSERT_EQ(cause_for_sip_code(487), 127);
    ASSERT_EQ(cause_for_sip_code(488), 88);
    ASSERT_EQ(cause_for_sip_code(502), 38);
    ASSERT_EQ(cause_for_sip_code(503), 41);
    ASSERT_EQ(cause_for_sip_code(600), 17);
    ASSERT_EQ(cause_for_sip_code(603), 21);
    ASSERT_EQ(cause_for_sip_code(499), 31);
    ASSERT_EQ(cause_for_sip_code(200), 16);
    for (int code = 300; code < 700; code++)
        ASSERT_TRUE(valid_cause(cause_for_sip_code(code))) << code;
}

TEST_F(YetiTest, Q850ReasonValue)
{
    ASSERT_EQ(reason_value(Cause(17, "")), "Q.850;cause=17;text=\"User busy\"");
    ASSERT_EQ(reason_value(Cause(19, "Ringing timeout")), "Q.850;cause=19;text=\"Ringing timeout\"");
    ASSERT_EQ(reason_value(Cause(21, "say \"no\"\\")), "Q.850;cause=21;text=\"say \\\"no\\\"\\\\\"");
    ASSERT_EQ(reason_value(Cause(12, "")), "Q.850;cause=12"); // unknown cause: no text
    ASSERT_EQ(reason_value(Cause(16, "")), "Q.850;cause=16;text=\"Normal call clearing\"");
}

TEST_F(YetiTest, Q850HasReason)
{
    ASSERT_TRUE(has_q850_reason(hdrs_from_string("Reason: Q.850;cause=16;text=\"Terminated\"")));
    ASSERT_TRUE(has_q850_reason(hdrs_from_string("Reason: q.850;cause=34")));
    ASSERT_TRUE(has_q850_reason(hdrs_from_string(
        "Reason: SIP; cause=200; text=\"Call completed elsewhere\" , Q.850 ;cause=17 ;text=\"Busy, really\"")));
    ASSERT_TRUE(has_q850_reason(hdrs_from_string("Reason: SIP;cause=487\r\n"
                                                 "Reason: Q.850;cause=31")));

    ASSERT_FALSE(has_q850_reason(AmSipHeaderMap()));
    ASSERT_FALSE(has_q850_reason(hdrs_from_string("Reason: SIP;cause=200")));
    ASSERT_FALSE(has_q850_reason(hdrs_from_string("Reason: SIP;cause=487;text=\"Q.850;cause=16\"")));
    ASSERT_FALSE(has_q850_reason(hdrs_from_string("Reason: Q.850;cause=abc")));
    ASSERT_FALSE(has_q850_reason(hdrs_from_string("Reason: Q.850;cause=0")));
    ASSERT_FALSE(has_q850_reason(hdrs_from_string("Reason: Q.850;cause=128")));
}

TEST_F(YetiTest, Q850AddReason)
{
    AmSipHeaderMap hdrs;
    add_reason(hdrs, Cause(21, "a \"b\", c"));
    ASSERT_TRUE(has_q850_reason(hdrs));

    // round trip through ReasonParser, as a relayed cause would go
    ReasonParser p;
    p.parse_headers(hdrs);
    Cause c;
    ASSERT_TRUE(p.get_q850(c.cause, c.text));
    ASSERT_EQ(c.cause, 21);
    ASSERT_EQ(c.text, "a \"b\", c");
    ASSERT_EQ(reason_value(c), "Q.850;cause=21;text=\"a \\\"b\\\", c\"");

    ASSERT_FALSE(ReasonParser().get_q850(c.cause, c.text));
}

TEST_F(YetiTest, Q850ConfigModes)
{
    Config cfg;
    ASSERT_EQ(cfg.mode(0), MODE_DISABLED); // nothing loaded: disabled
    load_test_config(cfg);
    ASSERT_EQ(cfg.mode(0), MODE_RELAY);
    ASSERT_EQ(cfg.mode(5), MODE_DISABLED);
    ASSERT_EQ(cfg.mode(6), MODE_GENERATE);
    ASSERT_EQ(cfg.mode(7), MODE_RELAY); // inherit
    ASSERT_EQ(cfg.mode(99), MODE_RELAY);

    AmArg global_inherit;
    global_inherit.push(mode_row(0, MODE_INHERIT));
    cfg.load_modes(global_inherit);
    ASSERT_EQ(cfg.mode(0), MODE_DISABLED);
    ASSERT_EQ(cfg.mode(6), MODE_DISABLED); // policies reloaded too
}

TEST_F(YetiTest, Q850ConfigCodes)
{
    Config cfg;
    load_test_config(cfg);
    Cause c;
    ASSERT_TRUE(cfg.code_cause(113, 0, c));
    ASSERT_EQ(c.cause, 3);
    ASSERT_TRUE(cfg.code_cause(113, 6, c));
    ASSERT_EQ(c.cause, 2);
    ASSERT_TRUE(cfg.code_cause(113, 5, c)); // policy without override
    ASSERT_EQ(c.cause, 3);
    ASSERT_FALSE(cfg.code_cause(111, 0, c)); // NULL cause
    ASSERT_FALSE(cfg.code_cause(130, 0, c)); // invalid cause
    ASSERT_FALSE(cfg.code_cause(0, 0, c));
    ASSERT_TRUE(cfg.sip_cause(486, 0, c));
    ASSERT_EQ(c.cause, 21);
    ASSERT_TRUE(cfg.sip_cause(486, 6, c));
    ASSERT_EQ(c.cause, 17);
    ASSERT_FALSE(cfg.sip_cause(503, 0, c));

    AmArg info;
    cfg.getInfo(info);
    ASSERT_EQ(info["global_mode"].asCStr(), std::string("relay_or_generate"));
    ASSERT_EQ(info["code_causes"]["1505"]["cause"].asInt(), 19);
    ASSERT_EQ(info["code_overrides"]["6"]["113"]["cause"].asInt(), 2);
}

TEST_F(YetiTest, Q850ReplyCause)
{
    Config cfg;
    load_test_config(cfg);
    Cause          c;
    DisconnectInfo d;

    // disabled
    ASSERT_FALSE(cause_for_reply(cfg, MODE_DISABLED, 0, d, 404, c));
    ASSERT_FALSE(cause_for_reply(cfg, MODE_RELAY, 0, d, 200, c));

    // routing DB: No routes, configured cause, policy override
    d.initiator        = DisconnectByDB;
    d.internal_code_id = 113;
    ASSERT_TRUE(cause_for_reply(cfg, MODE_RELAY, 0, d, 404, c));
    ASSERT_EQ(c.cause, 3);
    ASSERT_TRUE(cause_for_reply(cfg, MODE_GENERATE, 6, d, 404, c));
    ASSERT_EQ(c.cause, 2);

    // routing DB code without a cause: from the SIP code sent
    d.internal_code_id = 111;
    ASSERT_TRUE(cause_for_reply(cfg, MODE_RELAY, 0, d, 404, c));
    ASSERT_EQ(c.cause, 1);

    // switch: ringing timeout with text
    d.initiator        = DisconnectByTS;
    d.internal_code_id = 1505;
    ASSERT_TRUE(cause_for_reply(cfg, MODE_RELAY, 0, d, 487, c));
    ASSERT_EQ(c.cause, 19);
    ASSERT_EQ(c.text, "Ringing timeout");

    // terminator rejected with its own Q.850 cause
    d               = DisconnectInfo();
    d.initiator     = DisconnectByDST;
    d.bleg_code     = 486;
    d.bleg_received = Cause(34, "No circuit");
    ASSERT_TRUE(cause_for_reply(cfg, MODE_RELAY, 0, d, 486, c));
    ASSERT_EQ(c.cause, 34);
    ASSERT_EQ(c.text, "No circuit");
    // generate mode ignores it: SIP namespace cause for 486
    ASSERT_TRUE(cause_for_reply(cfg, MODE_GENERATE, 0, d, 486, c));
    ASSERT_EQ(c.cause, 21);
    ASSERT_TRUE(cause_for_reply(cfg, MODE_GENERATE, 6, d, 486, c));
    ASSERT_EQ(c.cause, 17);

    // terminator without Q.850, code without a cause; Yeti rewrote 503 to 480
    d.bleg_code     = 503;
    d.bleg_received = Cause();
    ASSERT_TRUE(cause_for_reply(cfg, MODE_RELAY, 0, d, 480, c));
    ASSERT_EQ(c.cause, 18);

    // no CDR data at all
    ASSERT_TRUE(cause_for_reply(cfg, MODE_RELAY, 0, DisconnectInfo(), 403, c));
    ASSERT_EQ(c.cause, 21);
}

TEST_F(YetiTest, Q850ByeCause)
{
    Config cfg;
    load_test_config(cfg);
    Cause          c;
    DisconnectInfo d;

    ASSERT_FALSE(cause_for_bye(cfg, MODE_DISABLED, 0, d, true, c));

    // terminator hung up with a cause, BYE to the originator
    d.initiator     = DisconnectByDST;
    d.bleg_received = Cause(16, "Terminated");
    ASSERT_TRUE(cause_for_bye(cfg, MODE_RELAY, 0, d, true, c));
    ASSERT_EQ(c.cause, 16);
    ASSERT_EQ(c.text, "Terminated");
    d.bleg_received = Cause(31, "");
    ASSERT_TRUE(cause_for_bye(cfg, MODE_RELAY, 0, d, true, c));
    ASSERT_EQ(c.cause, 31);
    ASSERT_TRUE(cause_for_bye(cfg, MODE_GENERATE, 0, d, true, c));
    ASSERT_EQ(c.cause, 16);

    // originator hung up with a cause, BYE to the terminator
    d               = DisconnectInfo();
    d.initiator     = DisconnectByORG;
    d.aleg_received = Cause(31, "");
    ASSERT_TRUE(cause_for_bye(cfg, MODE_RELAY, 0, d, false, c));
    ASSERT_EQ(c.cause, 31);
    ASSERT_TRUE(cause_for_bye(cfg, MODE_RELAY, 0, d, true, c)); // not towards the side that hung up
    ASSERT_EQ(c.cause, 16);

    // RTP timeout: configured cause
    d                  = DisconnectInfo();
    d.initiator        = DisconnectByTS;
    d.internal_code_id = 125;
    d.internal_code    = 200;
    ASSERT_TRUE(cause_for_bye(cfg, MODE_RELAY, 0, d, true, c));
    ASSERT_EQ(c.cause, 41);

    // switch reasons without a code id (call duration limit, teardown): normal clearing
    d.internal_code_id = 0;
    ASSERT_TRUE(cause_for_bye(cfg, MODE_RELAY, 0, d, false, c));
    ASSERT_EQ(c.cause, 16);

    // switch error with a SIP code
    d.internal_code = 503;
    ASSERT_TRUE(cause_for_bye(cfg, MODE_GENERATE, 0, d, false, c));
    ASSERT_EQ(c.cause, 41);
}
