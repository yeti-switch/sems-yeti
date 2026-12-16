#pragma once

#include "AmArg.h"
#include "AmThread.h"
#include "AmSipMsg.h"
#include "GatewayStats.h"
#include "CallForwarding.h"

#include <unordered_map>
#include <set>
#include <random>
#include <optional>

struct GatewaysCacheDataBase {
    using GatewayIdType = uint64_t;

    struct SipSettings {
        enum SuppressEarlyMediaModeId {
            SUPPRESS_EARLY_MEDIA_DISABLED       = 0,  // do not supress
            SUPPRESS_EARLY_MEDIA_NOT_AUTHORIZED = 10, // suppress not authorized(no P-Early-Media hdr)
            SUPPRESS_EARLY_MEDIA_ALWAYS         = 20  // always suppress
        };

        SuppressEarlyMediaModeId suppress_early_media_mode_id = SUPPRESS_EARLY_MEDIA_DISABLED;

        // 181 Call Is Being Forwarded towards the originator (origination gateway)
        enum Relay181ModeId {
            RELAY_181_DEFAULT = 0, // relay; turned into 180 with the other 18x when early media is suppressed
            RELAY_181_KEEP    = 1, // relay as 181, also when early media is suppressed (SDP removed)
            RELAY_181_AS_180  = 2  // relay as 180 Ringing
        };

        Relay181ModeId relay_181_mode_id    = RELAY_181_DEFAULT;
        bool           send_181_on_redirect = false; // send own 181 when Yeti follows a redirect

        vector<string> allowed_methods;
        vector<string> supported_tags;

        static const char *supress_early_media_mode2str(SuppressEarlyMediaModeId mode_id)
        {
            switch (mode_id) {
            case SUPPRESS_EARLY_MEDIA_DISABLED:       return "disabled";
            case SUPPRESS_EARLY_MEDIA_NOT_AUTHORIZED: return "not_authorized_only";
            case SUPPRESS_EARLY_MEDIA_ALWAYS:         return "always";
            default:                                  return "unknown";
            }
        }

        static const char *relay_181_mode2str(Relay181ModeId mode_id)
        {
            switch (mode_id) {
            case RELAY_181_DEFAULT: return "default";
            case RELAY_181_KEEP:    return "keep";
            case RELAY_181_AS_180:  return "as_180";
            default:                return "unknown";
            }
        }
    };

    struct MediaSettings {
        enum MediaModeId {
            MEDIA_MODE_DISABLED = 0,        // ignore/reject in incoming Offer, do not announce in outgoing Offer
            MEDIA_MODE_ENABLE_WHEN_OFFERED, // accept in incoming Offer, do not announce in outgoing Offer
            MEDIA_MODE_ENABLED              // accept in incoming Offer, announce in outgoing Offer
        };

        MediaModeId ice_mode_id;
        MediaModeId rtcp_mux_mode_id;
        MediaModeId rtcp_feedback_mode_id;

        MediaSettings()
            : ice_mode_id(MEDIA_MODE_ENABLE_WHEN_OFFERED)
            , rtcp_mux_mode_id(MEDIA_MODE_ENABLE_WHEN_OFFERED)
            , rtcp_feedback_mode_id(MEDIA_MODE_ENABLE_WHEN_OFFERED)
        {
        }

        static const char *mode2str(MediaModeId mode_id)
        {
            switch (mode_id) {
            case MEDIA_MODE_DISABLED:            return "disabled";
            case MEDIA_MODE_ENABLE_WHEN_OFFERED: return "enable_when_offered";
            case MEDIA_MODE_ENABLED:             return "enabled";
            }
        }
    };

    GatewayIdType id;

    SipSettings   sip_settings;
    MediaSettings media_settings;

    GatewaysCacheDataBase(GatewayIdType gateway_id, const AmArg &r);
    void    serialize_base(AmArg &ret) const;
    virtual operator AmArg() const = 0;
};

template <typename GatewayDataType> class GatewaysCacheBase {
  protected:
    using GatewaysContainer = std::unordered_map<GatewaysCacheDataBase::GatewayIdType, GatewayDataType>;
    GatewaysContainer gateways;
    AmMutex           mutex;

    virtual void merge(GatewayDataType &dst, const GatewayDataType &src) = 0;

  public:
    void update(const AmArg &data)
    {
        if (!isArgArray(data))
            return;

        GatewaysContainer tmp;
        for (size_t i = 0; i < data.size(); ++i) {
            auto                                &row        = data[i];
            GatewaysCacheDataBase::GatewayIdType gateway_id = row["id"].asLongLong();
            try {
                tmp.try_emplace(gateway_id, gateway_id, row);
            } catch (...) {
                ERROR("got exception on gateway emplacing: %s", row.print().data());
            }
        }

        AmLock lock(mutex);
        gateways.swap(tmp);

        /* copy runtime stats data for gateways with enabled throttling
         * TODO: move stats to another container */
        for (const auto &old_gw : tmp) {
            if (auto it = gateways.find(old_gw.first); it != gateways.end()) {
                merge(it->second, old_gw.second);
            }
        }
    }

    void info(const AmArg &arg, AmArg &ret)
    {
        auto &entries = ret["gateways"];
        entries.assertStruct();

        AmLock lock(mutex);

        if (0 == arg.size()) {
            for (const auto &[id, gw] : gateways)
                entries[long2str(id)] = gw;
        } else {
            auto gw = gateways.find(arg2int(arg[0]));
            if (gw != gateways.end())
                entries[long2str(gw->first)] = gw->second;
        }
    }

    std::optional<GatewaysCacheDataBase::SipSettings> get_sip_settings(GatewaysCacheDataBase::GatewayIdType gateway_id)
    {
        AmLock lock(mutex);

        auto gw_it = gateways.find(gateway_id);
        if (gw_it == gateways.end())
            return std::nullopt;

        return gw_it->second.sip_settings;
    }

    std::optional<GatewaysCacheDataBase::SipSettings::SuppressEarlyMediaModeId>
    get_suppress_early_media_mode_id(GatewaysCacheDataBase::GatewayIdType gateway_id)
    {
        AmLock lock(mutex);

        auto gw_it = gateways.find(gateway_id);
        if (gw_it == gateways.end())
            return std::nullopt;

        return gw_it->second.sip_settings.suppress_early_media_mode_id;
    }

    // 181 relay mode and 'send 181 on redirect' flag
    std::tuple<GatewaysCacheDataBase::SipSettings::Relay181ModeId, bool>
    get_181_settings(GatewaysCacheDataBase::GatewayIdType gateway_id)
    {
        AmLock lock(mutex);

        auto gw_it = gateways.find(gateway_id);
        if (gw_it == gateways.end())
            return { GatewaysCacheDataBase::SipSettings::RELAY_181_DEFAULT, false };

        const auto &s = gw_it->second.sip_settings;
        return { s.relay_181_mode_id, s.send_181_on_redirect };
    }

    // return [ice_enabled, rtcp_mux_enabled, rtcp_feedback_enabled]
    std::tuple<bool, bool, bool> get_media_settings_enabled(GatewaysCacheDataBase::GatewayIdType gateway_id)
    {
        AmLock lock(mutex);

        auto gw_it = gateways.find(gateway_id);
        if (gw_it == gateways.end())
            return { false, false, false };

        const auto &m = gw_it->second.media_settings;
        return { m.ice_mode_id == GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_ENABLED,
                 m.rtcp_mux_mode_id == GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_ENABLED,
                 m.rtcp_feedback_mode_id == GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_ENABLED };
    }

    // return [ice_allowed, rtcp_mux_allowed, rtcp_feedback_allowed]
    std::tuple<bool, bool, bool> get_media_settings_allowed(GatewaysCacheDataBase::GatewayIdType gateway_id)
    {
        AmLock lock(mutex);

        auto gw_it = gateways.find(gateway_id);
        if (gw_it == gateways.end())
            return { true, true, true };

        const auto &m = gw_it->second.media_settings;
        return { m.ice_mode_id != GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_DISABLED,
                 m.rtcp_mux_mode_id != GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_DISABLED,
                 m.rtcp_feedback_mode_id != GatewaysCacheDataBase::MediaSettings::MEDIA_MODE_DISABLED };
    }
};

struct GatewayDataAleg : public GatewaysCacheDataBase {
    // JWT HS256 auth
    string jwt_auth_secret;

    GatewayDataAleg(GatewayIdType gateway_id, const AmArg &r);
    operator AmArg() const final;
};

struct GatewayDataBleg : public GatewaysCacheDataBase {
    // tel: refer
    struct TelRedirectData {
        string         transfer_tel_uri_host;
        AmSipHeaderMap transfer_append_headers_req;
    } tel_redirect_data;

    // 301/302 from the termination side (bleg_max_30x_redirects > 0)
    struct RedirectSettings {
        enum ModeId {
            REDIRECT_MODE_CORE      = 0, // SEMS core re-sends the same INVITE to the Contact
            REDIRECT_MODE_DIVERSION = 1  // Yeti follows the redirect with a new B leg and a Diversion header
        };
        ModeId mode_id = REDIRECT_MODE_CORE;
        // reason of the Diversion added when the 3xx carries none
        string diversion_reason = DEFAULT_REDIRECT_DIVERSION_REASON;
        // host for a tel: Contact (transfer_tel_uri_host)
        string tel_uri_host;

        static const char *mode2str(ModeId mode_id)
        {
            switch (mode_id) {
            case REDIRECT_MODE_CORE:      return "core";
            case REDIRECT_MODE_DIVERSION: return "diversion";
            default:                      return "unknown";
            }
        }
    } redirect_settings;

    // History-Info towards this gateway (CallForwarding::HistoryInfoSendModeId)
    int history_info_send_mode_id = CallForwarding::HISTORY_INFO_NO_SEND;

    // RFC 5923: ';alias' in bleg Via
    bool enable_via_alias;

    // throttling
    bool          throttling_enabled;
    int           throttling_minimum_calls;
    int           throttling_window;
    double        throttling_threshold_start;
    double        throttling_threshold_end;
    double        failure_rate_multiplier;
    std::set<int> throttling_local_codes;
    std::set<int> throttling_remote_codes;

    string push_token;

    GatewayStats stats;

    GatewayDataBleg(GatewayIdType gateway_id, const AmArg &r);
    operator AmArg() const final;

    double getFailureRate() const;
    double getSkipRate(double failure_rate) const;
};

class GatewaysCacheALeg : public GatewaysCacheBase<GatewayDataAleg> {
    // no any Aleg specific things yet
  protected:
    void merge(GatewayDataAleg &, const GatewayDataAleg &) final {}

  public:
    GatewaysCacheALeg();

    std::optional<string> get_jwt_auth_secret(GatewaysCacheDataBase::GatewayIdType gateway_id);
};

class GatewaysCacheBLeg : public GatewaysCacheBase<GatewayDataBleg> {
  private:
    std::mt19937                    random_generator;
    std::uniform_int_distribution<> random_distribution{ 0, 99 };

  protected:
    void merge(GatewayDataBleg &dst, const GatewayDataBleg &src) final
    {
        if (dst.throttling_enabled && src.throttling_enabled) {
            dst.stats = src.stats;
            dst.stats.set_window_size(src.throttling_window);
        }
    }

  public:
    GatewaysCacheBLeg();

    std::optional<GatewayDataBleg::TelRedirectData>  get_redirect_data(GatewayDataBleg::GatewayIdType gateway_id);
    std::optional<GatewayDataBleg::RedirectSettings> get_redirect_settings(GatewayDataBleg::GatewayIdType gateway_id);
    bool                                             is_via_alias_enabled(GatewayDataBleg::GatewayIdType gateway_id);
    std::optional<string>                            get_push_token(GatewayDataBleg::GatewayIdType gateway_id);

    // CallForwarding::HistoryInfoSendModeId, HISTORY_INFO_NO_SEND for an unknown gateway
    int get_history_info_send_mode(GatewayDataBleg::GatewayIdType gateway_id);

    void update_reply_stats(GatewayDataBleg::GatewayIdType gateway_id, const AmSipReply &reply);
    bool should_skip(GatewayDataBleg::GatewayIdType gateway_id, int now);
};
