#include "YetiTest.h"

#include "../src/codec_params.h"
#include "amci/amci.h"

#include <cstring>
#include <string>

#ifdef AMCI_CODEC_EXT_VERSION

/* codec_params with a stand-in codec "TST/8000": its rules are simple string
 * ones, so these tests check how the SDP filters use the rules, not the
 * rules (the AMR ones are tested with the SEMS amr plug-in) */

static int out_str(const std::string &s, char *out, unsigned int len)
{
    if (s.size() + 1 > len)
        return -1;
    memcpy(out, s.c_str(), s.size() + 1);
    return (int)s.size();
}

static int tst_supported(const char *f)
{
    return strstr(f, "crc=1") ? 0 : 1;
}

/* answer: the offer without "x=1", plus "pref:" and the preference */
static int tst_answer(const char *offer, const char *pref, char *out, unsigned int len)
{
    if (!tst_supported(offer))
        return -1;
    std::string o(offer);
    auto        p = o.find("x=1");
    if (p != std::string::npos)
        o.erase(p, 3);
    return out_str(o + (*pref ? std::string("|pref:") + pref : std::string()), out, len);
}

/* offer: configured, then what came in */
static int tst_offer(const char *in, const char *cfg, char *out, unsigned int len)
{
    return out_str(std::string(cfg) + "|in:" + in, out, len);
}

static amci_codec_ext_t tst_ext = { .size           = sizeof(amci_codec_ext_t),
                                    .codec_id       = 1000,
                                    .fmtp_supported = tst_supported,
                                    .fmtp_answer    = tst_answer,
                                    .fmtp_offer     = tst_offer };

static const amci_codec_ext_t *tst_lookup(const std::string &name, int rate)
{
    return (name == "TST" && rate == 8000) ? &tst_ext : nullptr;
}

static SdpPayload pl(int pt, const char *name, int rate, const char *fmtp)
{
    SdpPayload p(pt, name, rate, -1);
    p.sdp_format_parameters = fmtp;
    return p;
}

static AmSdp audio(std::vector<SdpPayload> pls)
{
    AmSdp sdp;
    sdp.media.emplace_back();
    auto &m     = sdp.media.back();
    m.type      = MT_AUDIO;
    m.transport = TP_RTPAVP;
    m.port      = 4000;
    m.payloads  = std::move(pls);
    return sdp;
}

TEST_F(YetiTest, CodecParams_DropUnsupported)
{
    codec_params::set_rules_lookup(tst_lookup);
    AmSdp sdp = audio({ pl(96, "TST", 8000, "crc=1"), pl(97, "TST", 8000, "a=1"), pl(8, "PCMA", 8000, ""),
                        pl(101, "telephone-event", 8000, "0-15") });
    ASSERT_TRUE(codec_params::drop_unsupported(sdp));
    auto &p = sdp.media[0].payloads;
    ASSERT_EQ(p.size(), 3u);
    ASSERT_EQ(p[0].payload_type, 97);
    ASSERT_EQ(p[1].payload_type, 8);

    // nothing but unsupported codecs and telephone-event left: no codec
    AmSdp only = audio({ pl(96, "TST", 8000, "crc=1"), pl(101, "telephone-event", 8000, "0-15") });
    ASSERT_FALSE(codec_params::drop_unsupported(only));
    codec_params::set_rules_lookup(nullptr);
}

TEST_F(YetiTest, CodecParams_Offer)
{
    codec_params::set_rules_lookup(tst_lookup);
    AmSdp incoming = audio({ pl(96, "TST", 8000, "a=1"), pl(8, "PCMA", 8000, "") });
    AmSdp out      = audio({ pl(96, "TST", 8000, "cfg"), pl(8, "PCMA", 8000, "") });
    codec_params::offer_fmtp(out, incoming, { pl(-1, "TST", 8000, "cfg"), pl(8, "PCMA", 8000, "") });
    ASSERT_EQ(out.media[0].payloads[0].sdp_format_parameters, "cfg|in:a=1");
    ASSERT_EQ(out.media[0].payloads[1].sdp_format_parameters, ""); // no rules: unchanged

    // a codec the group adds (not in the incoming offer)
    AmSdp out2 = audio({ pl(8, "PCMA", 8000, ""), pl(96, "TST", 8000, "cfg") });
    codec_params::offer_fmtp(out2, audio({ pl(8, "PCMA", 8000, "") }), { pl(-1, "TST", 8000, "cfg") });
    ASSERT_EQ(out2.media[0].payloads[1].sdp_format_parameters, "cfg|in:");
    codec_params::set_rules_lookup(nullptr);
}

TEST_F(YetiTest, CodecParams_Answer)
{
    codec_params::set_rules_lookup(tst_lookup);
    // the other leg negotiated the same codec: its parameters are preferred
    AmSdp answer = audio({ pl(96, "TST", 8000, "a=1;x=1"), pl(101, "telephone-event", 8000, "0-15") });
    AmSdp other  = audio({ pl(97, "TST", 8000, "m=2") });
    codec_params::answer_fmtp(answer.media, other.media, { pl(-1, "TST", 8000, "cfg") });
    ASSERT_EQ(answer.media[0].payloads[0].sdp_format_parameters, "a=1;|pref:m=2");
    ASSERT_EQ(answer.media[0].payloads[1].sdp_format_parameters, "0-15");

    // transcoding (other leg has another codec): the codec group's
    AmSdp answer2 = audio({ pl(96, "TST", 8000, "a=1") });
    codec_params::answer_fmtp(answer2.media, audio({ pl(8, "PCMA", 8000, "") }).media, { pl(-1, "TST", 8000, "cfg") });
    ASSERT_EQ(answer2.media[0].payloads[0].sdp_format_parameters, "a=1|pref:cfg");

    // a payload type the rules reject leaves the answer
    AmSdp answer3 = audio({ pl(96, "TST", 8000, "crc=1"), pl(8, "PCMA", 8000, "") });
    codec_params::answer_fmtp(answer3.media, {}, {});
    ASSERT_EQ(answer3.media[0].payloads.size(), 1u);
    ASSERT_EQ(answer3.media[0].payloads[0].payload_type, 8);
    codec_params::set_rules_lookup(nullptr);
}

TEST_F(YetiTest, CodecParams_NoRules)
{
    // no extension table (e.g. the stock plug-ins): Yeti's behaviour
    AmSdp sdp = audio({ pl(96, "TST", 8000, "crc=1") });
    ASSERT_TRUE(codec_params::drop_unsupported(sdp));
    ASSERT_EQ(sdp.media[0].payloads.size(), 1u);
    AmSdp answer = audio({ pl(96, "TST", 8000, "a=1;x=1") });
    codec_params::answer_fmtp(answer.media, {}, {});
    ASSERT_EQ(answer.media[0].payloads[0].sdp_format_parameters, "a=1;x=1");
}


/* "TSB/8000": a codec with bandwidth rules (34 kbit/s at IPv4, 36 at IPv6,
 * 100 with two channels) and RTCP-APP request names */
static int tsb_bandwidth(const char *fmtp, unsigned int ptime, unsigned int overhead)
{
    if (strstr(fmtp, "channels=2"))
        return 100;
    return ptime == 20 ? 30 + (int)overhead / 10 : 1;
}

static amci_codec_ext_t make_tsb()
{
    amci_codec_ext_t e = tst_ext;
    e.codec_id         = 1001;
    e.fmtp_bandwidth   = tsb_bandwidth;
    e.rtcp_app_names   = "AmrCmr,RedReq";
    return e;
}
static amci_codec_ext_t tsb_ext = make_tsb();

static const amci_codec_ext_t *tsb_lookup(const std::string &name, int rate)
{
    if (name == "TSB" && rate == 8000)
        return &tsb_ext;
    return tst_lookup(name, rate);
}

TEST_F(YetiTest, CodecParams_Bandwidth)
{
    codec_params::set_rules_lookup(tsb_lookup);
    auto m = [](std::vector<SdpPayload> p) { return audio(std::move(p)).media[0]; };
    // the codec's own computation; telephone-event does not count
    ASSERT_EQ(
        codec_params::media_bandwidth(m({ pl(96, "TSB", 8000, ""), pl(101, "telephone-event", 8000, "") }), false),
        34u);
    ASSERT_EQ(codec_params::media_bandwidth(m({ pl(96, "TSB", 8000, "") }), true), 36u);
    // the highest of the codecs: G.711 at 20 ms is (160 + 40) * 8 / 20 = 80
    ASSERT_EQ(codec_params::media_bandwidth(m({ pl(96, "TSB", 8000, ""), pl(8, "PCMA", 8000, "") }), false), 80u);
    // no codec with rules, or a codec whose rate is not known: none
    ASSERT_EQ(codec_params::media_bandwidth(m({ pl(8, "PCMA", 8000, "") }), false), 0u);
    ASSERT_EQ(codec_params::media_bandwidth(m({ pl(96, "TSB", 8000, ""), pl(111, "opus", 48000, "") }), false), 0u);
    // channels reach the rules as "channels=<n>"
    SdpPayload two     = pl(96, "TSB", 8000, "");
    two.encoding_param = 2;
    ASSERT_EQ(codec_params::media_bandwidth(m({ two }), false), 100u);
    // SRTP: 10 octets more per packet
    SdpMedia s  = m({ pl(96, "TSB", 8000, "") });
    s.transport = TP_RTPSAVP;
    ASSERT_EQ(codec_params::media_bandwidth(s, false), 35u);
    codec_params::set_rules_lookup(nullptr);
}

TEST_F(YetiTest, CodecParams_OfferChannels)
{
    codec_params::set_rules_lookup(tst_lookup);
    // the codec group's channels=2: a=rtpmap gets 2 channels, the fmtp loses it
    AmSdp out = audio({ pl(96, "TST", 8000, "") });
    codec_params::offer_fmtp(out, audio({ pl(96, "TST", 8000, "a=1") }), { pl(-1, "TST", 8000, "channels=2; b=2") });
    ASSERT_EQ(out.media[0].payloads[0].encoding_param, 2);
    ASSERT_EQ(out.media[0].payloads[0].sdp_format_parameters, "b=2|in:a=1");
    // none configured: the incoming offer's
    SdpPayload two     = pl(96, "TST", 8000, "a=1");
    two.encoding_param = 2;
    AmSdp in2;
    in2.media  = audio({ two }).media;
    AmSdp out2 = audio({ pl(96, "TST", 8000, "") });
    codec_params::offer_fmtp(out2, in2, { pl(-1, "TST", 8000, "c=3") });
    ASSERT_EQ(out2.media[0].payloads[0].encoding_param, 2);
    codec_params::set_rules_lookup(nullptr);
}

TEST_F(YetiTest, CodecParams_Finalize)
{
    codec_params::set_rules_lookup(tsb_lookup);
    AmSdp sdp         = audio({ pl(96, "TSB", 8000, ""), pl(101, "telephone-event", 8000, "") });
    sdp.conn.address  = "192.0.2.10";
    sdp.conn.addrType = AT_V4;
    sdp.bandwidths.emplace_back("AS", 999); // the other leg's
    sdp.media[0].bandwidths.emplace_back("TIAS", 12345);
    sdp.media[0].attributes.push_back(SdpAttribute("3gpp_mtsi_app_adapt", "FrameAggReq"));
    sdp.media.emplace_back(); // a rejected stream
    sdp.media.back().type = MT_VIDEO;

    // an offer: b=AS only
    AmSdp o = sdp;
    codec_params::finalize(o, nullptr);
    ASSERT_TRUE(o.bandwidths.empty());
    ASSERT_EQ(o.media[0].bandwidths.size(), 1u);
    ASSERT_EQ(o.media[0].getBandwidth("AS"), 34);
    int n = 0;
    for (auto &a : o.media[0].attributes)
        if (a.attribute == "3gpp_mtsi_app_adapt") {
            n++;
            ASSERT_EQ(a.value, "AmrCmr,RedReq");
        }
    ASSERT_EQ(n, 1);
    ASSERT_TRUE(o.media[1].bandwidths.empty());

    // an answer to an offer with b=RS:0 and b=RR:0 (RTCP off): the same
    AmSdp offer               = audio({ pl(96, "TSB", 8000, "") });
    offer.media[0].bandwidths = { SdpBandwidth("AS", 41), SdpBandwidth("RS", 0), SdpBandwidth("RR", 0) };
    AmSdp a                   = sdp;
    codec_params::finalize(a, &offer);
    ASSERT_EQ(a.media[0].getBandwidth("AS"), 34);
    ASSERT_EQ(a.media[0].getBandwidth("RS"), 0);
    ASSERT_EQ(a.media[0].getBandwidth("RR"), 0);
    std::string body;
    a.print(body);
    ASSERT_NE(body.find("b=AS:34\r\nb=RS:0\r\nb=RR:0\r\n"), std::string::npos) << body;

    // without RS / RR in the offer, or IPv6: none / 36
    offer.media[0].bandwidths = { SdpBandwidth("RR", 2000) };
    AmSdp a2                  = sdp;
    a2.conn.addrType          = AT_V6;
    codec_params::finalize(a2, &offer);
    ASSERT_EQ(a2.media[0].getBandwidth("RS"), -1);
    ASSERT_EQ(a2.media[0].getBandwidth("RR"), -1);
    ASSERT_EQ(a2.media[0].getBandwidth("AS"), 36);

    // G.711 only: no b= lines and no RTCP-APP attribute, as before
    AmSdp g = audio({ pl(8, "PCMA", 8000, "") });
    g.media[0].bandwidths.emplace_back("AS", 64);
    codec_params::finalize(g, nullptr);
    ASSERT_TRUE(g.media[0].bandwidths.empty());
    for (auto &at : g.media[0].attributes)
        ASSERT_NE(at.attribute, "3gpp_mtsi_app_adapt");
    codec_params::set_rules_lookup(nullptr);
}

TEST_F(YetiTest, CodecParams_KeepAppAdapt)
{
    AmSdp sdp = audio({ pl(96, "TST", 8000, "") });
    sdp.media[0].attributes.push_back(SdpAttribute("3gpp_mtsi_app_adapt", "AmrCmr"));
    sdp.media[0].attributes.push_back(SdpAttribute("foo", "1"));
    auto keep = codec_params::save_sems_attributes(sdp);
    sdp.media[0].attributes.clear(); // what Yeti's default a-line whitelist does
    codec_params::restore_sems_attributes(sdp, keep);
    ASSERT_EQ(sdp.media[0].attributes.size(), 1u);
    ASSERT_EQ(sdp.media[0].attributes[0].value, "AmrCmr");
}


#endif
