#include "codec_params.h"

#include "AmPlugIn.h"
#include "amci/amci.h"
#include "log.h"

#include <strings.h>

namespace codec_params {

#ifdef AMCI_CODEC_EXT_VERSION

static const amci_codec_ext_t *plugin_rules(const std::string &encoding_name, int clock_rate)
{
    return AmPlugIn::instance()->payloadCodecExt(encoding_name, static_cast<unsigned int>(clock_rate));
}

static RulesLookup lookup = plugin_rules;

void set_rules_lookup(RulesLookup f)
{
    lookup = f ? f : plugin_rules;
}

const amci_codec_ext_t *rules(const SdpPayload &p)
{
    if (p.encoding_name.empty())
        return nullptr;
    return lookup(p.encoding_name, p.clock_rate);
}

static bool same_codec(const SdpPayload &a, const SdpPayload &b)
{
    return a.clock_rate == b.clock_rate && !strcasecmp(a.encoding_name.c_str(), b.encoding_name.c_str());
}

static bool signaling_only(const SdpPayload &p)
{
    return !strcasecmp(p.encoding_name.c_str(), "telephone-event") || !strcasecmp(p.encoding_name.c_str(), "CN");
}

bool drop_unsupported(AmSdp &sdp)
{
    bool ok = true;
    for (auto &m : sdp.media) {
        if (m.type != MT_AUDIO || !m.port)
            continue;
        bool                    had_codec = false, has_codec = false;
        std::vector<SdpPayload> kept;
        for (const auto &p : m.payloads) {
            bool codec = !signaling_only(p);
            had_codec |= codec;
            const amci_codec_ext_t *r = rules(p);
            if (AMCI_CODEC_EXT_HAS(r, fmtp_supported) && !r->fmtp_supported(p.sdp_format_parameters.c_str())) {
                DBG("codec_params: offered %d %s/%d [%s] not supported, removed", p.payload_type,
                    p.encoding_name.c_str(), p.clock_rate, p.sdp_format_parameters.c_str());
                continue;
            }
            has_codec |= codec;
            kept.push_back(p);
        }
        if (had_codec && !has_codec)
            ok = false;
        m.payloads = std::move(kept);
    }
    return ok;
}

static const SdpPayload *find_codec(const std::vector<SdpPayload> &pls, const SdpPayload &p)
{
    for (const auto &x : pls)
        if (same_codec(x, p))
            return &x;
    return nullptr;
}

void offer_fmtp(AmSdp &out, const AmSdp &incoming, const std::vector<SdpPayload> &configured)
{
    char buf[1024];
    for (size_t i = 0; i < out.media.size(); ++i) {
        auto &m = out.media[i];
        if (m.type != MT_AUDIO)
            continue;
        const SdpMedia *in_m =
            i < incoming.media.size() && incoming.media[i].type == MT_AUDIO ? &incoming.media[i] : nullptr;
        for (auto &p : m.payloads) {
            const amci_codec_ext_t *r = rules(p);
            if (!AMCI_CODEC_EXT_HAS(r, fmtp_offer))
                continue;
            const SdpPayload *in_p  = in_m ? find_codec(in_m->payloads, p) : nullptr;
            const SdpPayload *cfg_p = find_codec(configured, p);
            std::string       in_f  = in_p ? in_p->sdp_format_parameters : std::string();
            std::string       cfg_f = cfg_p ? cfg_p->sdp_format_parameters : p.sdp_format_parameters;
            int               n     = r->fmtp_offer(in_f.c_str(), cfg_f.c_str(), buf, sizeof(buf));
            if (n < 0 || n >= (int)sizeof(buf))
                continue;
            DBG("codec_params: offer %s/%d [%s] (incoming [%s], configured [%s])", p.encoding_name.c_str(),
                p.clock_rate, buf, in_f.c_str(), cfg_f.c_str());
            p.sdp_format_parameters.assign(buf, n);
        }
    }
}

void answer_fmtp(std::vector<SdpMedia> &answer, const std::vector<SdpMedia> &other_leg,
                 const std::vector<SdpPayload> &configured)
{
    char buf[1024];
    for (size_t i = 0; i < answer.size(); ++i) {
        auto &m = answer[i];
        if (m.type != MT_AUDIO)
            continue;
        const SdpMedia         *o_m = i < other_leg.size() && other_leg[i].type == MT_AUDIO ? &other_leg[i] : nullptr;
        std::vector<SdpPayload> kept;
        for (auto &p : m.payloads) {
            const amci_codec_ext_t *r = rules(p);
            if (!AMCI_CODEC_EXT_HAS(r, fmtp_answer)) {
                kept.push_back(p);
                continue;
            }
            /* relay: what the other leg negotiated for the same codec; else
             * the codec group's parameters */
            const SdpPayload *pref = o_m ? find_codec(o_m->payloads, p) : nullptr;
            if (!pref)
                pref = find_codec(configured, p);
            std::string pref_f = pref ? pref->sdp_format_parameters : std::string();
            int         n      = r->fmtp_answer(p.sdp_format_parameters.c_str(), pref_f.c_str(), buf, sizeof(buf));
            if (n < 0 || n >= (int)sizeof(buf)) {
                DBG("codec_params: %s/%d [%s] cannot be answered, removed", p.encoding_name.c_str(), p.clock_rate,
                    p.sdp_format_parameters.c_str());
                continue;
            }
            DBG("codec_params: answer %s/%d [%s] (offer [%s], preferred [%s])", p.encoding_name.c_str(), p.clock_rate,
                buf, p.sdp_format_parameters.c_str(), pref_f.c_str());
            p.sdp_format_parameters.assign(buf, n);
            kept.push_back(p);
        }
        m.payloads = std::move(kept);
    }
}

#else // SEMS without the codec extension table: Yeti's behaviour

void                    set_rules_lookup(RulesLookup) {}
const amci_codec_ext_t *rules(const SdpPayload &)
{
    return nullptr;
}
bool drop_unsupported(AmSdp &)
{
    return true;
}
void offer_fmtp(AmSdp &, const AmSdp &, const std::vector<SdpPayload> &) {}
void answer_fmtp(std::vector<SdpMedia> &, const std::vector<SdpMedia> &, const std::vector<SdpPayload> &) {}

#endif

} // namespace codec_params
