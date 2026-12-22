#include "GatewaysCache.h"
#include "HeaderFilter.h"
#include "AmUtils.h"

#define SKIP_RATE_MIN 20.0
#define SKIP_RATE_MAX 100.0

template <typename Iterator> void append_amrg_with_vector(Iterator begin, Iterator end, AmArg &out)
{
    out.assertArray();
    while (begin != end) {
        out.push(*begin++);
    }
}

GatewaysCacheDataBase::GatewaysCacheDataBase(GatewayIdType gateway_id, const AmArg &r)
    : id(gateway_id)
{
    // sip settings
    const auto &suppress_early_media_mode_id_arg = r["suppress_early_media_mode_id"];
    if (suppress_early_media_mode_id_arg.isNumber())
        sip_settings.suppress_early_media_mode_id =
            suppress_early_media_mode_id_arg.asNumber<SipSettings::SuppressEarlyMediaModeId>();

    const auto &allowed_methods_arg = r["allowed_methods"];
    if (isArgArray(allowed_methods_arg)) {
        for (auto i = 0u; i < allowed_methods_arg.size(); i++) {
            sip_settings.allowed_methods.emplace_back(allowed_methods_arg.get(i).asCStr());
        }
    }

    const auto &supported_tags_arg = r["supported_tags"];
    if (isArgArray(supported_tags_arg)) {
        for (auto i = 0u; i < supported_tags_arg.size(); i++) {
            sip_settings.supported_tags.emplace_back(supported_tags_arg.get(i).asCStr());
        }
    }

    const auto &contact_params_arg = r["contact_params"];
    if (isArgArray(contact_params_arg)) {
        for (auto i = 0u; i < contact_params_arg.size(); i++) {
            const auto &a = contact_params_arg.get(i);
            if (!isArgCStr(a))
                continue;
            sip_settings.contact_params.emplace_back(a.asCStr());
        }
        // concat params with ';' as delimiter
        if (auto i = sip_settings.contact_params.begin(), e = sip_settings.contact_params.end(); i != e) {
            sip_settings.contact_params_str.append(*i++);
            for (; i != e; ++i)
                sip_settings.contact_params_str.append(";").append(*i);
        }
    }

    const auto &contact_use_fqdn_arg = r["contact_use_fqdn"];
    if (isArgBool(contact_use_fqdn_arg))
        sip_settings.contact_use_fqdn = contact_use_fqdn_arg.asBool();

    const auto &via_use_fqdn_arg = r["via_use_fqdn"];
    if (isArgBool(via_use_fqdn_arg))
        sip_settings.via_use_fqdn = via_use_fqdn_arg.asBool();

    // media settings
    const auto &ice_mode_id_arg = r["ice_mode_id"];
    if (ice_mode_id_arg.isNumber())
        media_settings.ice_mode_id = ice_mode_id_arg.asNumber<MediaSettings::MediaModeId>();

    const auto &rtcp_mux_mode_id_arg = r["rtcp_mux_mode_id"];
    if (rtcp_mux_mode_id_arg.isNumber())
        media_settings.rtcp_mux_mode_id = rtcp_mux_mode_id_arg.asNumber<MediaSettings::MediaModeId>();

    const auto &rtcp_feedback_mode_id_arg = r["rtcp_feedback_mode_id"];
    if (rtcp_feedback_mode_id_arg.isNumber())
        media_settings.rtcp_feedback_mode_id = rtcp_feedback_mode_id_arg.asNumber<MediaSettings::MediaModeId>();
}

void GatewaysCacheDataBase::GatewaysCacheDataBase::serialize_base(AmArg &ret) const
{
    auto &sip = ret["sip"];
    sip["suppress_early_media_mode_id"] =
        SipSettings::supress_early_media_mode2str(sip_settings.suppress_early_media_mode_id);

    sip["contact_use_fqdn"] = sip_settings.contact_use_fqdn;
    sip["via_use_fqdn"]     = sip_settings.via_use_fqdn;

    append_amrg_with_vector(sip_settings.allowed_methods.begin(), sip_settings.allowed_methods.end(),
                            sip["allowed_methods"]);
    append_amrg_with_vector(sip_settings.supported_tags.begin(), sip_settings.supported_tags.end(),
                            sip["supported_tags"]);
    append_amrg_with_vector(sip_settings.contact_params.begin(), sip_settings.contact_params.end(),
                            sip["contact_params"]);

    auto &media                    = ret["media"];
    media["ice_mode_id"]           = MediaSettings::mode2str(media_settings.ice_mode_id);
    media["rtcp_mux_mode_id"]      = MediaSettings::mode2str(media_settings.rtcp_mux_mode_id);
    media["rtcp_feedback_mode_id"] = MediaSettings::mode2str(media_settings.rtcp_feedback_mode_id);
}

GatewayDataAleg::GatewayDataAleg(GatewayIdType gateway_id, const AmArg &r)
    : GatewaysCacheDataBase(gateway_id, r)
{
    const auto &jwt_auth_secret_arg = r["jwt_auth_secret"];
    if (isArgCStr(jwt_auth_secret_arg))
        jwt_auth_secret = jwt_auth_secret_arg.asCStr();
}

GatewayDataAleg::GatewayDataAleg::operator AmArg() const
{
    AmArg a;

    serialize_base(a);

    if (!jwt_auth_secret.empty())
        a["jwt_auth_secret"] = jwt_auth_secret;

    return a;
}

GatewaysCacheALeg::GatewaysCacheALeg()
    : GatewaysCacheBase()
{
}

std::optional<string> GatewaysCacheALeg::get_jwt_auth_secret(GatewaysCacheDataBase::GatewayIdType gateway_id)
{
    AmLock lock(mutex);

    auto gw_it = gateways.find(gateway_id);
    if (gw_it == gateways.end())
        return std::nullopt;

    const auto &ret = gw_it->second.jwt_auth_secret;
    if (ret.empty())
        return std::nullopt;

    return ret;
}


GatewayDataBleg::GatewayDataBleg(GatewayIdType gateway_id, const AmArg &r)
    : GatewaysCacheDataBase(gateway_id, r)
    , enable_via_alias(false)
    , throttling_enabled(false)
{
    const auto &enable_via_alias_arg = r["enable_via_alias"];
    if (isArgBool(enable_via_alias_arg))
        enable_via_alias = enable_via_alias_arg.asBool();

    // push_token
    const auto &push_token_arg = r["push_token"];
    if (isArgCStr(push_token_arg))
        push_token = push_token_arg.asCStr();

    // tel: refer
    const auto &transfer_tel_uri_host_arg = r["transfer_tel_uri_host"];
    if (!isArgUndef(transfer_tel_uri_host_arg))
        tel_redirect_data.transfer_tel_uri_host = transfer_tel_uri_host_arg.asCStr();

    const auto &transfer_append_headers_req_arg = r["transfer_append_headers_req"];
    if (isArgArray(transfer_append_headers_req_arg)) {
        for (auto i = 0u; i < transfer_append_headers_req_arg.size(); i++) {
            const char *hdr = transfer_append_headers_req_arg.get(i).asCStr();
            if (!parseHeadersString(unescape_line_breaks(hdr), tel_redirect_data.transfer_append_headers_req))
                ERROR("gateway %lu: malformed transfer_append_headers_req entry '%s'", id, hdr);
        }
    }

    // throttling
    auto &throttling_codes = r["throttling_codes"];
    if (!isArgArray(throttling_codes))
        return;
    for (size_t i = 0; i < throttling_codes.size(); ++i) {
        auto &code_arg = throttling_codes[i];
        assertArgCStr(code_arg);
        string code_str = code_arg.asCStr();
        int    code     = 0;
        if (code_str.starts_with("local")) {
            code_str.erase(0, 5);
            if (str2int(code_str, code))
                throttling_local_codes.emplace(code);
        } else {
            if (str2int(code_str, code))
                throttling_remote_codes.emplace(code);
        }
    }

    auto throttling_minimum_calls_arg = r["throttling_minimum_calls"];
    if (isArgUndef(throttling_minimum_calls_arg))
        return;
    throttling_minimum_calls = throttling_minimum_calls_arg.asNumber<int>();

    auto throttling_window_arg = r["throttling_window"];
    if (isArgUndef(throttling_window_arg))
        return;
    throttling_window = throttling_window_arg.asNumber<int>();

    auto throttling_threshold_start_arg = r["throttling_threshold_start"];
    if (!isArgDouble(throttling_threshold_start_arg))
        return;
    throttling_threshold_start = throttling_threshold_start_arg.asDouble();

    auto throttling_threshold_end_arg = r["throttling_threshold_end"];
    if (!isArgDouble(throttling_threshold_end_arg))
        return;
    throttling_threshold_end = throttling_threshold_end_arg.asDouble();

    if (throttling_threshold_start > throttling_threshold_end)
        return;

    failure_rate_multiplier = (SKIP_RATE_MAX - SKIP_RATE_MIN) / (throttling_threshold_end - throttling_threshold_start);

    stats.set_window_size(throttling_window);

    throttling_enabled = true;
}

GatewayDataBleg::GatewayDataBleg::operator AmArg() const
{
    AmArg a;

    serialize_base(a);

    a["enable_via_alias"] = enable_via_alias;

    // tel: refer/redirect

    auto &transfer           = a["transfer"];
    transfer["tel_uri_host"] = tel_redirect_data.transfer_tel_uri_host;
    transfer["append_headers_req"].assertArray();
    for (const auto &[name, value] : tel_redirect_data.transfer_append_headers_req)
        transfer["append_headers_req"].push(name + ": " + value);

    // throttling
    auto &throttling = a["throttling"];

    throttling["enabled"] = throttling_enabled;

    if (!throttling_enabled)
        return a;

    for (auto code : throttling_local_codes)
        throttling["local_codes"].push(code);

    for (auto code : throttling_remote_codes)
        throttling["remote_codes"].push(code);

    throttling["minimum_calls"]   = throttling_minimum_calls;
    throttling["window"]          = throttling_window;
    throttling["threshold_start"] = throttling_threshold_start;
    throttling["threshold_end"]   = throttling_threshold_end;
    throttling["rate_multiplier"] = failure_rate_multiplier;

    // stats
    AmArg &s = throttling["stats"];

    auto &slots           = stats.getTimeSlots();
    auto  it              = slots.begin();
    s["oldest_time_slot"] = (it != slots.end()) ? it->first : AmArg();

    s["failed_replies"]  = stats.global.failed_replies;
    s["success_replies"] = stats.global.success_replies;

    auto failure_rate = getFailureRate();
    s["failure_rate"] = failure_rate;
    s["skip_rate"]    = getSkipRate(failure_rate);

    s["checked_requests"]            = stats.checked_requests;
    s["throttled_requests"]          = stats.throttled_requests;
    s["throttled_requests_randomly"] = stats.throttled_requests_randomly;

    // push_token
    if (!push_token.empty())
        a["push_token"] = push_token;

    return a;
}

double GatewayDataBleg::getFailureRate() const
{
    const auto &s = stats.global;
    int         n = s.failed_replies + s.success_replies;
    if (n < throttling_minimum_calls)
        return 0;

    return static_cast<double>(s.failed_replies) * 100 / n;
}

double GatewayDataBleg::getSkipRate(double failure_rate) const
{
    if (failure_rate < throttling_threshold_start)
        return 0;

    if (failure_rate >= throttling_threshold_end)
        return SKIP_RATE_MAX;

    return SKIP_RATE_MIN + (failure_rate_multiplier * (failure_rate - throttling_threshold_start));
}

GatewaysCacheBLeg::GatewaysCacheBLeg()
    : GatewaysCacheBase()
{
    std::random_device rd;
    random_generator.seed(rd());
}

void GatewaysCacheBLeg::update_reply_stats(GatewayDataBleg::GatewayIdType gateway_id, const AmSipReply &reply)
{
    AmLock lock(mutex);

    auto gw_it = gateways.find(gateway_id);
    if (gw_it == gateways.end())
        return;

    auto &gw = gw_it->second;
    if (!gw.throttling_enabled)
        return;

    if (reply.local_reply) {
        if (gw.throttling_local_codes.contains(reply.code)) {
            gw.stats.add_failed_reply(reply.recv_timestamp.tv_sec);
            return;
        }
    } else if (gw.throttling_remote_codes.contains(reply.code)) {
        gw.stats.add_failed_reply(reply.recv_timestamp.tv_sec);
        return;
    }

    gw.stats.add_success_reply(reply.recv_timestamp.tv_sec);
}

bool GatewaysCacheBLeg::should_skip(GatewayDataBleg::GatewayIdType gateway_id, int now)
{
    AmLock lock(mutex);

    auto gw_it = gateways.find(gateway_id);
    if (gw_it == gateways.end())
        return false;

    auto &gw = gw_it->second;
    if (!gw.throttling_enabled)
        return false;

    auto &s = gw.stats;

    s.checked_requests++;
    s.cleanup_obsolete_time_slots(now);

    auto skip_rate = gw.getSkipRate(gw.getFailureRate());

    if (skip_rate == 0)
        return false;

    if (skip_rate >= 100) {
        s.throttled_requests++;
        return true;
    }

    auto ret = (skip_rate > random_distribution(random_generator));

    if (ret)
        s.throttled_requests_randomly++;

    return ret;
}

std::optional<GatewayDataBleg::TelRedirectData>
GatewaysCacheBLeg::get_redirect_data(GatewayDataBleg::GatewayIdType gateway_id)
{
    AmLock lock(mutex);

    auto gw_it = gateways.find(gateway_id);
    if (gw_it == gateways.end())
        return std::nullopt;

    return gw_it->second.tel_redirect_data;
}

bool GatewaysCacheBLeg::is_via_alias_enabled(GatewayDataBleg::GatewayIdType gateway_id)
{
    AmLock lock(mutex);

    auto gw_it = gateways.find(gateway_id);
    return gw_it != gateways.end() && gw_it->second.enable_via_alias;
}

std::optional<string> GatewaysCacheBLeg::get_push_token(GatewayDataBleg::GatewayIdType gateway_id)
{
    AmLock lock(mutex);

    auto gw_it = gateways.find(gateway_id);
    if (gw_it == gateways.end())
        return std::nullopt;
    return gw_it->second.push_token;
}
