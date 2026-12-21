#include "YetiTest.h"
#include "../src/CallForwarding.h"
#include "../src/SBCCallProfile.h"
#include "../src/ParamReplacer.h"
#include "../src/GatewaysCache.h"

using namespace CallForwarding;

TEST_F(YetiTest, CallForwardingRedirectTarget)
{
    ASSERT_EQ(redirect_target("<sip:+37060000001@10.0.0.2:5070;transport=udp>", "").value(),
              "sip:+37060000001@10.0.0.2:5070;transport=udp");
    ASSERT_EQ(redirect_target("sip:200@example.com", "").value(), "sip:200@example.com");
    // first contact of a list, nameaddr params are not part of the target
    ASSERT_EQ(redirect_target("\"Fwd\" <sip:300@a.example>;q=0.5;expires=60, <sip:400@b.example>", "").value(),
              "sip:300@a.example");
    // URI headers are dropped
    ASSERT_EQ(redirect_target("<sip:500@c.example?Subject=x>", "").value(), "sip:500@c.example");
    // tel: needs a host
    ASSERT_FALSE(redirect_target("<tel:+37060000002>", "").has_value());
    ASSERT_EQ(redirect_target("<tel:+37060000002>", "gw.example").value(), "sip:+37060000002@gw.example");
    // garbage and other schemes
    ASSERT_FALSE(redirect_target("", "").has_value());
    ASSERT_FALSE(redirect_target("<mailto:a@b>", "x").has_value());
}

TEST_F(YetiTest, CallForwardingDivertingUri)
{
    ASSERT_EQ(diverting_uri("sip:+37052000001@192.0.2.10:5060;user=phone").value(), "sip:+37052000001@192.0.2.10:5060");
    ASSERT_EQ(diverting_uri("sip:100@example.com").value(), "sip:100@example.com");
    ASSERT_EQ(diverting_uri("sips:100@example.com;transport=tls").value(), "sips:100@example.com");
    ASSERT_FALSE(diverting_uri("tel:+100").has_value());
}

TEST_F(YetiTest, CallForwardingDiversion)
{
    ASSERT_EQ(build_diversion("sip:100@example.com", "user-busy"), "<sip:100@example.com>;reason=user-busy;counter=1");
    ASSERT_EQ(build_diversion("sip:100@example.com", ""), "<sip:100@example.com>;reason=unconditional;counter=1");

    ASSERT_EQ(escape_for_replacer("<sip:1@a>;reason=user-busy"), "<sip:1@a>;reason=user-busy");
    ASSERT_EQ(escape_for_replacer("<sip:$H(X)\\r@a>"), "<sip:\\$H(X)\\\\r@a>");

    ASSERT_TRUE(is_followed_redirect_code(301));
    ASSERT_TRUE(is_followed_redirect_code(302));
    ASSERT_FALSE(is_followed_redirect_code(300));
    ASSERT_FALSE(is_followed_redirect_code(305));
    ASSERT_FALSE(is_followed_redirect_code(380));
}

TEST_F(YetiTest, CallForwardingGatewaySettings)
{
    GatewaysCacheALeg aleg;
    AmArg             aleg_rows;
    aleg_rows.push(AmArg{
        {                   "id",  1LL },
        {    "relay_181_mode_id",    2 },
        { "send_181_on_redirect", true }
    });
    aleg_rows.push(AmArg{
        { "id", 2LL }
    });
    aleg.update(aleg_rows);

    auto s1 = aleg.get_sip_settings(1);
    ASSERT_TRUE(s1.has_value());
    ASSERT_EQ(s1->relay_181_mode_id, GatewaysCacheDataBase::SipSettings::RELAY_181_AS_180);
    ASSERT_TRUE(s1->send_181_on_redirect);

    // defaults keep the behaviour of a gateway without these settings
    auto s2 = aleg.get_sip_settings(2);
    ASSERT_TRUE(s2.has_value());
    ASSERT_EQ(s2->relay_181_mode_id, GatewaysCacheDataBase::SipSettings::RELAY_181_DEFAULT);
    ASSERT_FALSE(s2->send_181_on_redirect);

    GatewaysCacheBLeg bleg;
    AmArg             bleg_rows;
    bleg_rows.push(AmArg{
        {                        "id",           10LL },
        {          "redirect_mode_id",              1 },
        { "redirect_diversion_reason",    "follow-me" },
        {     "transfer_tel_uri_host",  "tel.example" },
        { "history_info_send_mode_id",              2 },
        // throttling parsing returns early; redirect settings must not depend on it
        {          "throttling_codes", AmArg{ "503" } }
    });
    bleg_rows.push(AmArg{
        { "id", 11LL }
    });
    bleg.update(bleg_rows);

    auto r10 = bleg.get_redirect_settings(10);
    ASSERT_TRUE(r10.has_value());
    ASSERT_EQ(r10->mode_id, GatewayDataBleg::RedirectSettings::REDIRECT_MODE_DIVERSION);
    ASSERT_EQ(r10->diversion_reason, "follow-me");
    ASSERT_EQ(r10->tel_uri_host, "tel.example");

    auto r11 = bleg.get_redirect_settings(11);
    ASSERT_TRUE(r11.has_value());
    ASSERT_EQ(r11->mode_id, GatewayDataBleg::RedirectSettings::REDIRECT_MODE_CORE);
    ASSERT_EQ(r11->diversion_reason, DEFAULT_REDIRECT_DIVERSION_REASON);

    ASSERT_FALSE(bleg.get_redirect_settings(12).has_value());

    ASSERT_EQ(bleg.get_history_info_send_mode(10), HISTORY_INFO_INSTEAD_OF_DIVERSION);
    ASSERT_EQ(bleg.get_history_info_send_mode(11), HISTORY_INFO_NO_SEND);
    ASSERT_EQ(bleg.get_history_info_send_mode(12), HISTORY_INFO_NO_SEND);

    AmArg arg, ret;
    arg.assertArray();
    bleg.info(arg, ret);
    ASSERT_EQ(ret["gateways"]["10"]["redirect"]["mode"].asCStr(), string("diversion"));
    ASSERT_EQ(ret["gateways"]["10"]["redirect"]["diversion_reason"].asCStr(), string("follow-me"));
    ASSERT_EQ(ret["gateways"]["10"]["history_info_send_mode"].asCStr(), string("instead_of_diversion"));
    aleg.info(arg, ret);
    ASSERT_EQ(ret["gateways"]["1"]["sip"]["relay_181_mode_id"].asCStr(), string("as_180"));
    ASSERT_EQ(ret["gateways"]["1"]["sip"]["send_181_on_redirect"].asBool(), true);
}

TEST_F(YetiTest, CallForwardingAddDiversion)
{
    // routing headers before evaluation: several header lines joined by the escaped CRLF
    AmSipHeaderMap hdrs{
        {            "X-Before",                                                            "1" },
        {           "Diversion", "<sip:1@a>;reason=user-busy;counter=1\\r\\nDiversion: <tel:2>" },
        { "P-Asserted-Identity",                                                    "<sip:3@c>" }
    };

    // a value from the network must not be expanded by the parameter replacer
    add_diversion(hdrs, "<sip:$H(X-Secret)\\r@b>;reason=no-answer");

    ParamReplacerCtx ctx;
    AmSipRequest     req;
    req.hdrs.emplace("X-Secret", "secret");

    auto evaluated = SBCCallProfile::evaluateHeaders(ctx, req, hdrs, "append_headers_req");
    auto values    = getHeaderValues(evaluated, "Diversion");
    ASSERT_TRUE(values.has_value());
    ASSERT_EQ(values.value(), (std::list<std::string>{ "<sip:$H(X-Secret)\\r@b>;reason=no-answer",
                                                       "<sip:1@a>;reason=user-busy;counter=1", "<tel:2>" }));
    ASSERT_EQ(getHeader(evaluated, "X-Before"), "1");
    ASSERT_EQ(getHeader(evaluated, "P-Asserted-Identity"), "<sip:3@c>");

    // no Diversion yet
    AmSipHeaderMap empty;
    add_diversion(empty, "<sip:1@a>;reason=unconditional;counter=1");
    ASSERT_EQ(getHeader(empty, "Diversion"), "<sip:1@a>;reason=unconditional;counter=1");
}

TEST_F(YetiTest, CallForwardingHistoryInfo)
{
    // RFC 6044 section 7.1: three diversions (newest first, one header with a list and one more header)
    ASSERT_EQ(history_info({ "<sip:user3@example.com>;reason=unconditional;counter=1;privacy=off, "
                             "<sip:user2@example.com>;reason=user-busy;counter=1;privacy=full",
                             "<sip:user1@example.com>;reason=no-answer;counter=1;privacy=off" },
                           "sip:target@example.com")
                  .value(),
              "<sip:user1@example.com>;index=1,"
              "<sip:user2@example.com;cause=408?Privacy=history>;index=1.1,"
              "<sip:user3@example.com;cause=486>;index=1.1.1,"
              "<sip:target@example.com;cause=302>;index=1.1.1.1");

    // display name kept, tel: becomes a SIP URI at the Request-URI host, unknown reason gives 404
    ASSERT_EQ(history_info({ "\"Office\" <tel:+380441112233>;reason=user-busy", "<sip:100@pbx.example;user=phone>" },
                           "sip:380501112233@10.0.0.1:5060;user=phone")
                  .value(),
              "<sip:100@pbx.example;user=phone>;index=1,"
              "\"Office\" <sip:+380441112233@10.0.0.1;user=phone;cause=404>;index=1.1,"
              "<sip:380501112233@10.0.0.1:5060;user=phone;cause=486>;index=1.1.1");

    // a single Diversion with "deflection", URI headers of the Diversion dropped
    ASSERT_EQ(history_info({ "<sip:200@a.example?X=1>;reason=deflection" }, "sip:300@b.example").value(),
              "<sip:200@a.example>;index=1,<sip:300@b.example;cause=480>;index=1.1");

    ASSERT_FALSE(history_info({}, "sip:300@b.example").has_value());
    ASSERT_FALSE(history_info({ "" }, "sip:300@b.example").has_value());
    ASSERT_FALSE(history_info({ "<mailto:a@b>;reason=user-busy" }, "sip:300@b.example").has_value());

    ASSERT_EQ(string(history_info_send_mode2str(HISTORY_INFO_INSTEAD_OF_DIVERSION)), "instead_of_diversion");
}

TEST_F(YetiTest, CallForwardingApplyHistoryInfo)
{
    const string ruri = "sip:300@b.example";
    const string div  = "<sip:200@a.example>;reason=unconditional;counter=1";
    const string hi   = "<sip:200@a.example>;index=1,<sip:300@b.example;cause=302>;index=1.1";

    {
        // not configured
        AmSipHeaderMap append, req;
        append.emplace("Diversion", div);
        ASSERT_FALSE(apply_history_info(HISTORY_INFO_NO_SEND, append, req, ruri));
        ASSERT_FALSE(hasHeader(append, "History-Info"));
    }
    {
        // with the Diversion headers from routing
        AmSipHeaderMap append, req;
        append.emplace("Diversion", div);
        append.emplace("X-Other", "1");
        ASSERT_TRUE(apply_history_info(HISTORY_INFO_WITH_DIVERSION, append, req, ruri));
        ASSERT_EQ(getHeader(append, "History-Info"), hi);
        ASSERT_EQ(getHeader(append, "Diversion"), div);
    }
    {
        // instead of the Diversion headers: routing's and relayed ones are removed
        AmSipHeaderMap append, req;
        append.emplace("Diversion", div);
        req.emplace("Diversion", "<sip:9@c.example>");
        ASSERT_TRUE(apply_history_info(HISTORY_INFO_INSTEAD_OF_DIVERSION, append, req, ruri));
        ASSERT_EQ(getHeader(append, "History-Info"), hi);
        ASSERT_FALSE(hasHeader(append, "Diversion"));
        ASSERT_FALSE(hasHeader(req, "Diversion"));
    }
    {
        // no Diversion from routing: the relayed one is used
        AmSipHeaderMap append, req;
        req.emplace("Diversion", div);
        ASSERT_TRUE(apply_history_info(HISTORY_INFO_WITH_DIVERSION, append, req, ruri));
        ASSERT_EQ(getHeader(append, "History-Info"), hi);
    }
    {
        // the request already carries History-Info: left alone, Diversion too
        AmSipHeaderMap append, req;
        append.emplace("Diversion", div);
        req.emplace("History-Info", "<sip:1@x>;index=1");
        ASSERT_FALSE(apply_history_info(HISTORY_INFO_INSTEAD_OF_DIVERSION, append, req, ruri));
        ASSERT_TRUE(hasHeader(append, "Diversion"));
        ASSERT_FALSE(hasHeader(append, "History-Info"));
    }
    {
        // nothing to build from
        AmSipHeaderMap append, req;
        ASSERT_FALSE(apply_history_info(HISTORY_INFO_INSTEAD_OF_DIVERSION, append, req, ruri));
    }
}
