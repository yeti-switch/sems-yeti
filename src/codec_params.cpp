#include "codec_params.h"

#include "AmPlugIn.h"
#include "amci/amci.h"
#include "log.h"
#include "AmUtils.h"

#include <algorithm>
#include <cstdlib>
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

/* removes "channels=<n>" from a format parameter string; returns n, or 0 */
static int take_channels(std::string &fmtp)
{
    int                      n = 0;
    std::string              out;
    std::vector<std::string> items = explode(fmtp, ";");
    for (auto &it : items) {
        std::string t = trim(it, " \t");
        if (!strncasecmp(t.c_str(), "channels", 8)) {
            std::string v = trim(t.substr(8), " \t");
            if (!v.empty() && v[0] == '=') {
                int c = atoi(v.c_str() + 1);
                if (c > 0) {
                    n = c;
                    continue;
                }
            }
        }
        if (!t.empty())
            out += (out.empty() ? "" : "; ") + t;
    }
    if (n)
        fmtp = out;
    return n;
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
            // channels: a=rtpmap's (RFC 4855 / 4867 8.2), the codec group's
            // "channels=<n>", else the incoming offer's
            int ch = take_channels(cfg_f);
            if (ch > 0)
                p.encoding_param = ch > 1 ? ch : -1;
            else if (in_p && in_p->encoding_param > 1)
                p.encoding_param = in_p->encoding_param;
            int n = r->fmtp_offer(in_f.c_str(), cfg_f.c_str(), buf, sizeof(buf));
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

/* bytes per packet of ptime_ms for codecs without bandwidth rules; -1: not known */
static long builtin_packet_bytes(const SdpPayload &p, unsigned ptime, unsigned &packet_ms)
{
    const char *n  = p.encoding_name.c_str();
    unsigned    ch = p.encoding_param > 1 ? static_cast<unsigned>(p.encoding_param) : 1;
    packet_ms      = ptime;
    if (!strcasecmp(n, "PCMU") || !strcasecmp(n, "PCMA") || !strcasecmp(n, "G722"))
        return 8L * ptime * ch;
    if (!strcasecmp(n, "G729") || !strcasecmp(n, "G729a"))
        return ptime; // 10 octets per 10 ms
    if (!strcasecmp(n, "L16"))
        return 2L * p.clock_rate / 1000 * ptime * ch;
    if (!strcasecmp(n, "GSM")) {
        packet_ms = std::max(20u, ptime / 20 * 20);
        return 33L * (packet_ms / 20);
    }
    if (!strcasecmp(n, "iLBC")) {
        bool     m30 = p.sdp_format_parameters.find("mode=30") != std::string::npos;
        unsigned f   = m30 ? 30 : 20;
        packet_ms    = std::max(f, ptime / f * f);
        return (m30 ? 50L : 38L) * (packet_ms / f);
    }
    return -1;
}

unsigned long media_bandwidth(const SdpMedia &m, bool ipv6)
{
    unsigned overhead = ipv6 ? 60 : 40; // IP, UDP (8), RTP (12)
    if (m.transport == TP_RTPSAVP || m.transport == TP_RTPSAVPF || m.transport == TP_UDPTLSRTPSAVP ||
        m.transport == TP_UDPTLSRTPSAVPF)
        overhead += 10; // SRTP authentication tag (80 bit)
    unsigned ptime = m.frame_size > 0 ? static_cast<unsigned>(m.frame_size) : 20;

    unsigned long max       = 0;
    bool          has_rules = false;
    for (const auto &p : m.payloads) {
        if (signaling_only(p))
            continue;
        const amci_codec_ext_t *r = rules(p);
        long                    kbps;
        if (AMCI_CODEC_EXT_HAS(r, fmtp_bandwidth)) {
            std::string f = p.sdp_format_parameters;
            if (p.encoding_param > 1)
                f += (f.empty() ? "" : "; ") + std::string("channels=") + std::to_string(p.encoding_param);
            kbps      = r->fmtp_bandwidth(f.c_str(), ptime, overhead);
            has_rules = true;
        } else {
            unsigned packet_ms;
            long     bytes = builtin_packet_bytes(p, ptime, packet_ms);
            kbps           = bytes < 0 ? -1 : static_cast<long>(((bytes + overhead) * 8 + packet_ms - 1) / packet_ms);
        }
        if (kbps <= 0) {
            DBG("codec_params: no bandwidth known for %s/%d", p.encoding_name.c_str(), p.clock_rate);
            return 0;
        }
        max = std::max(max, static_cast<unsigned long>(kbps));
    }
    return has_rules ? max : 0;
}

static const SdpMedia *media_at(const AmSdp *sdp, size_t i, const SdpMedia &like)
{
    if (!sdp || i >= sdp->media.size() || sdp->media[i].type != like.type)
        return nullptr;
    return &sdp->media[i];
}

void finalize(AmSdp &sdp, const AmSdp *offer)
{
    // SEMS terminates the media: the other leg's b= lines do not describe it
    sdp.bandwidths.clear();
    for (size_t i = 0; i < sdp.media.size(); ++i) {
        SdpMedia &m = sdp.media[i];
        m.bandwidths.clear();
        if (m.type != MT_AUDIO || !m.port)
            continue;
        m.attributes.erase(std::remove_if(m.attributes.begin(), m.attributes.end(),
                                          [](const SdpAttribute &a) { return a.attribute == "3gpp_mtsi_app_adapt"; }),
                           m.attributes.end());

        bool ipv6 = (m.conn.address.empty() ? sdp.conn.addrType : m.conn.addrType) == AT_V6;
        if (unsigned long as = media_bandwidth(m, ipv6))
            m.setBandwidth("AS", as);

        // TS 26.114 7.3.1: answer RS / RR with the offer's (0 / 0: no RTCP on this leg)
        if (const SdpMedia *o = media_at(offer, i, m)) {
            long rs = o->getBandwidth("RS"), rr = o->getBandwidth("RR");
            if (rs >= 0 && rr >= 0) {
                m.setBandwidth("RS", static_cast<unsigned long>(rs));
                m.setBandwidth("RR", static_cast<unsigned long>(rr));
            }
        }

        // TS 26.114 10.2.3: the RTCP-APP requests SEMS acts on
        std::vector<std::string> names;
        for (const auto &p : m.payloads) {
            const amci_codec_ext_t *r = rules(p);
            if (!AMCI_CODEC_EXT_HAS(r, rtcp_app_names))
                continue;
            for (auto &n : explode(r->rtcp_app_names, ","))
                if (std::find(names.begin(), names.end(), n) == names.end())
                    names.push_back(n);
        }
        if (!names.empty()) {
            std::string v;
            for (auto &n : names)
                v += (v.empty() ? "" : ",") + n;
            m.attributes.push_back(SdpAttribute("3gpp_mtsi_app_adapt", v));
        }
    }
}

SavedAttributes save_sems_attributes(const AmSdp &sdp)
{
    SavedAttributes out(sdp.media.size());
    for (size_t i = 0; i < sdp.media.size(); ++i)
        for (const auto &a : sdp.media[i].attributes)
            if (a.attribute == "3gpp_mtsi_app_adapt")
                out[i].push_back(a);
    return out;
}

void restore_sems_attributes(AmSdp &sdp, const SavedAttributes &saved)
{
    for (size_t i = 0; i < sdp.media.size() && i < saved.size(); ++i)
        for (const auto &a : saved[i]) {
            bool have = false;
            for (const auto &x : sdp.media[i].attributes)
                have |= x.attribute == a.attribute;
            if (!have)
                sdp.media[i].attributes.push_back(a);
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
void            offer_fmtp(AmSdp &, const AmSdp &, const std::vector<SdpPayload> &) {}
void            answer_fmtp(std::vector<SdpMedia> &, const std::vector<SdpMedia> &, const std::vector<SdpPayload> &) {}
void            finalize(AmSdp &, const AmSdp *) {}
SavedAttributes save_sems_attributes(const AmSdp &)
{
    return {};
}
void          restore_sems_attributes(AmSdp &, const SavedAttributes &) {}
unsigned long media_bandwidth(const SdpMedia &, bool)
{
    return 0;
}

#endif

} // namespace codec_params
