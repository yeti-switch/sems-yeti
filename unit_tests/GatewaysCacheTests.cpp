#include "YetiTest.h"
#include "../src/GatewaysCache.h"

TEST_F(YetiTest, GatewaysCacheThrottling)
{
    GatewaysCacheBLeg cache;
    cache.update({ { AmArg{
        { "id", 1LL },
        { "throttling_codes", AmArg{ "local408", "408" } },
        { "throttling_minimum_calls", 2 },
        { "throttling_window", 5 },
        { "throttling_threshold_start", 30.0 },
        { "throttling_threshold_end", 70.0 },
    } } });

    AmArg ret;
    AmArg arg;
    arg.assertArray();
    cache.info(arg, ret);
    // DBG("ret: %s", ret.print().data());
    ASSERT_EQ(ret["gateways"]["1"]["throttling"]["enabled"].asBool(), true);

    AmSipReply reply;
    reply.code           = 408;
    int now              = 5;
    reply.recv_timestamp = { now, 0 };

    cache.update_reply_stats(1, reply);
    cache.info(arg, ret);
    // we have not reached throttling_minimum_calls yet
    ASSERT_EQ(ret["gateways"]["1"]["throttling"]["stats"]["failure_rate"].asDouble(), 0.0);
    ASSERT_EQ(ret["gateways"]["1"]["throttling"]["stats"]["skip_rate"].asDouble(), 0.0);
    ASSERT_FALSE(cache.should_skip(1, now));

    cache.update_reply_stats(1, reply);
    cache.info(arg, ret);
    // throttling_minimum_calls reached. expect 100 failure rate
    ASSERT_EQ(ret["gateways"]["1"]["throttling"]["stats"]["failure_rate"].asDouble(), 100.0);
    ASSERT_EQ(ret["gateways"]["1"]["throttling"]["stats"]["skip_rate"].asDouble(), 100.0);
    ASSERT_TRUE(cache.should_skip(1, now));

    reply.code = 200;
    cache.update_reply_stats(1, reply);
    cache.update_reply_stats(1, reply);
    cache.info(arg, ret);
    // have 2 more successful calls. failure rate is 50
    ASSERT_EQ(ret["gateways"]["1"]["throttling"]["stats"]["failure_rate"].asDouble(), 50.0);
    ASSERT_EQ(ret["gateways"]["1"]["throttling"]["stats"]["skip_rate"].asDouble(), 60.0);

    // check skip probability
    int skipped = 0, allowed = 0;
    for (auto _ = 10000; _--;) {
        if (cache.should_skip(1, now))
            skipped += 1;
        else
            allowed += 1;
    }
    auto skip_rate = skipped * 100 / (allowed + skipped);
    DBG("failure/skip 50%/60%. skipped:%d, allowed:%d, rate:%d", skipped, allowed, skip_rate);
    ASSERT_LE(skip_rate, 65);
    ASSERT_GE(skip_rate, 55);

    cache.update_reply_stats(1, reply);
    cache.update_reply_stats(1, reply);
    // skip probability should be decreased 60% -> 26.6(6)
    skipped = allowed = 0;
    for (auto _ = 10000; _--;) {
        if (cache.should_skip(1, now))
            skipped += 1;
        else
            allowed += 1;
    }
    skip_rate = skipped * 100 / (allowed + skipped);
    DBG("failure/skip 33.3(3)%/26.6(6)%. skipped:%d, allowed:%d, rate:%d", skipped, allowed, skip_rate);
    ASSERT_LE(skip_rate, 31);
    ASSERT_GE(skip_rate, 21);

    // move time forward to obsolete old counters
    reply.recv_timestamp = { now + 20, 0 };
    cache.update_reply_stats(1, reply);
    ASSERT_FALSE(cache.should_skip(1, now));
}

TEST_F(YetiTest, GatewaysCacheMediaSettings)
{
    AmArg arg, ret;
    arg.assertArray();

    GatewaysCacheALeg cache;

    // check defaults
    cache.update({ { AmArg{ { "id", 1LL } } } });

    {
        cache.info(arg, ret);
        const auto &media = ret["gateways"]["1"]["media"];
        ASSERT_EQ(media["ice_mode_id"], "enable_when_offered");
        ASSERT_EQ(media["rtcp_mux_mode_id"], "enable_when_offered");
        ASSERT_EQ(media["rtcp_feedback_mode_id"], "enable_when_offered");
    }

    // check parsing
    cache.update(
        { { AmArg{ { "id", 1LL },
                   { "ice_mode_id", GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_DISABLED },
                   { "rtcp_mux_mode_id", GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_DISABLED },
                   { "rtcp_feedback_mode_id", GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_DISABLED } } } });

    {
        cache.info(arg, ret);
        const auto &media = ret["gateways"]["1"]["media"];
        ASSERT_EQ(media["ice_mode_id"], "disabled");
        ASSERT_EQ(media["rtcp_mux_mode_id"], "disabled");
        ASSERT_EQ(media["rtcp_feedback_mode_id"], "disabled");
    }
}

TEST_F(YetiTest, GatewaysCacheSipSettings_contact_params)
{
    AmArg arg;
    arg.assertArray();

    GatewaysCacheALeg cache;
    auto              gw_id = 1LL;

    // default value
    cache.update({ { AmArg{ { "id", gw_id } } } });
    {
        auto s = cache.get_sip_settings(gw_id).value();
        ASSERT_TRUE(s.contact_params.empty());
        ASSERT_EQ(s.contact_params_str, "");
    }

    // check parsing
    auto params = AmArg{ "ob", "test" };
    params.push(AmArg{}); // add null/undef element to the tail. it's expected to be ignored
    cache.update({ { AmArg{ { "id", gw_id }, { "contact_params", params } } } });
    {
        auto s = cache.get_sip_settings(gw_id).value();
        ASSERT_FALSE(s.contact_params.empty());
        ASSERT_EQ(s.contact_params_str, "ob;test");
    }
}


TEST_F(YetiTest, GatewaysCacheSipSettings_contact_and_via_use_fqdn)
{
    AmArg arg;
    arg.assertArray();

    GatewaysCacheALeg cache;
    auto              gw_id = 1LL;

    // default values
    cache.update({ { AmArg{ { "id", gw_id } } } });
    {
        auto s = cache.get_sip_settings(gw_id).value();
        ASSERT_FALSE(s.contact_use_fqdn);
        ASSERT_FALSE(s.via_use_fqdn);
    }

    // check parsing
    cache.update({ { AmArg{ { "id", gw_id }, { "contact_use_fqdn", true }, { "via_use_fqdn", true } } } });
    {
        auto s = cache.get_sip_settings(gw_id).value();
        ASSERT_TRUE(s.contact_use_fqdn);
        ASSERT_TRUE(s.via_use_fqdn);
    }
}
