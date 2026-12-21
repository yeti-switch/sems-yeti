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

#endif
