#include "CallForwarding.h"

#include "sip/parse_nameaddr.h"
#include "sip/parse_uri.h"
#include "sip/parse_common.h"

#include <list>
#include <vector>
#include <strings.h>

using std::string;

namespace CallForwarding {

static bool is_sip_scheme(const sip_uri &uri)
{
    return uri.scheme == sip_uri::SIP || uri.scheme == sip_uri::SIPS;
}

std::optional<string> redirect_target(const string &contact, const string &tel_host)
{
    if (contact.empty())
        return std::nullopt;

    // first entry of a possibly comma separated Contact list
    std::list<cstring> na_list;
    if (parse_nameaddr_list(na_list, contact.c_str(), static_cast<int>(contact.length())) < 0 || na_list.empty())
        return std::nullopt;

    const cstring &first = na_list.front();
    sip_nameaddr   na;
    const char    *c = first.s;
    if (parse_nameaddr_uri(&na, &c, first.len) < 0)
        return std::nullopt;

    if (na.uri.scheme == sip_uri::TEL) {
        if (!na.uri.user.len || tel_host.empty())
            return std::nullopt;
        return "sip:" + string(na.uri.user.s, na.uri.user.len) + "@" + tel_host;
    }

    if (!is_sip_scheme(na.uri) || !na.uri.host.len)
        return std::nullopt;

    string target(na.addr.s, na.addr.len);

    // drop URI headers: they are not part of a Request-URI (RFC 3261 19.1.5)
    if (auto pos = target.find('?'); pos != string::npos)
        target.resize(pos);

    return target;
}

std::optional<string> diverting_uri(const string &ruri)
{
    sip_uri uri;
    if (parse_uri(&uri, ruri.c_str(), static_cast<int>(ruri.length())) < 0)
        return std::nullopt;

    if (!is_sip_scheme(uri) || !uri.host.len)
        return std::nullopt;

    string ret = uri.scheme == sip_uri::SIPS ? "sips:" : "sip:";
    if (uri.user.len) {
        ret.append(uri.user.s, uri.user.len);
        ret += '@';
    }
    ret.append(uri.host.s, uri.host.len);
    if (uri.port_str.len) {
        ret += ':';
        ret.append(uri.port_str.s, uri.port_str.len);
    }

    return ret;
}

string build_diversion(const string &diverting_uri, const string &reason)
{
    string ret = "<" + diverting_uri + ">";
    ret += ";reason=";
    ret += reason.empty() ? DEFAULT_REDIRECT_DIVERSION_REASON : reason;
    ret += ";counter=1";
    return ret;
}

string escape_for_replacer(const string &value)
{
    string ret;
    ret.reserve(value.size());
    for (const auto c : value) {
        if (c == '\\' || c == '$')
            ret += '\\';
        ret += c;
    }
    return ret;
}

void add_diversion(AmSipHeaderMap &hdrs, const string &diversion)
{
    // the hint makes it the first of the equal keys
    hdrs.emplace_hint(hdrs.lower_bound(SIP_HDR_DIVERSION), SIP_HDR_DIVERSION, escape_for_replacer(diversion));
}

const char *history_info_send_mode2str(int mode_id)
{
    switch (mode_id) {
    case HISTORY_INFO_NO_SEND:              return "no_send";
    case HISTORY_INFO_WITH_DIVERSION:       return "with_diversion";
    case HISTORY_INFO_INSTEAD_OF_DIVERSION: return "instead_of_diversion";
    default:                                return "unknown";
    }
}

const char *diversion_reason_to_cause(const string &reason)
{
    if (strcasecmp(reason.c_str(), "unconditional") == 0)
        return "302";
    if (strcasecmp(reason.c_str(), "user-busy") == 0)
        return "486";
    if (strcasecmp(reason.c_str(), "no-answer") == 0)
        return "408";
    if (strcasecmp(reason.c_str(), "deflection") == 0)
        return "480";
    return "404";
}

static string unquote(const cstring &s)
{
    if (s.len >= 2 && s.s[0] == '"' && s.s[s.len - 1] == '"')
        return string(s.s + 1, s.len - 2);
    return string(s.s, s.len);
}

std::optional<string> history_info(const std::list<string> &diversions, const string &ruri)
{
    struct Entry {
        string display; // as received, quotes included
        string uri;
        string reason;
        bool   privacy = false;
    };

    string all;
    for (const auto &d : diversions) {
        if (d.empty())
            continue;
        if (!all.empty())
            all += ", ";
        all += d;
    }
    if (all.empty())
        return std::nullopt;

    sip_uri ruri_parsed;
    string  ruri_host;
    if (parse_uri(&ruri_parsed, ruri.c_str(), static_cast<int>(ruri.length())) == 0)
        ruri_host.assign(ruri_parsed.host.s, ruri_parsed.host.len);

    std::list<cstring> na_list;
    if (parse_nameaddr_list(na_list, all.c_str(), static_cast<int>(all.length())) < 0)
        return std::nullopt;

    std::vector<Entry> entries; // newest first
    for (const auto &na_str : na_list) {
        sip_nameaddr na;
        const char  *c = na_str.s;
        if (parse_nameaddr_uri(&na, &c, na_str.len) < 0)
            continue;

        Entry e;
        if (na.name.len)
            e.display.assign(na.name.s, na.name.len);

        if (na.uri.scheme == sip_uri::TEL) {
            if (!na.uri.user.len || ruri_host.empty())
                continue;
            e.uri = "sip:" + string(na.uri.user.s, na.uri.user.len) + "@" + ruri_host + ";user=phone";
        } else if (is_sip_scheme(na.uri) && na.uri.host.len) {
            e.uri.assign(na.addr.s, na.addr.len);
            if (auto pos = e.uri.find('?'); pos != string::npos)
                e.uri.resize(pos);
        } else {
            continue;
        }

        for (const auto *p : na.params) {
            if (strncasecmp(p->name.s, "reason", p->name.len) == 0 && p->name.len == 6) {
                e.reason = unquote(p->value);
            } else if (strncasecmp(p->name.s, "privacy", p->name.len) == 0 && p->name.len == 7) {
                auto v    = unquote(p->value);
                e.privacy = strcasecmp(v.c_str(), "full") == 0 || strcasecmp(v.c_str(), "name") == 0 ||
                            strcasecmp(v.c_str(), "uri") == 0;
            }
        }

        entries.push_back(std::move(e));
    }

    if (entries.empty())
        return std::nullopt;

    string ret;
    string index = "1";
    auto   add   = [&ret, &index](const string &display, string uri, const char *cause, bool privacy) {
        if (cause) {
            uri += ";cause=";
            uri += cause;
        }
        if (privacy)
            uri += "?Privacy=history";
        if (!ret.empty())
            ret += ',';
        if (!display.empty())
            ret += display + " ";
        ret += "<" + uri + ">;index=" + index;
        index += ".1";
    };

    // oldest (bottom) first
    const Entry *below = nullptr;
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
        add(it->display, it->uri, below ? diversion_reason_to_cause(below->reason) : nullptr, it->privacy);
        below = &(*it);
    }

    // the target of the request
    add(string(), ruri, diversion_reason_to_cause(entries.front().reason), entries.front().privacy);

    return ret;
}

bool apply_history_info(int mode_id, AmSipHeaderMap &append_hdrs, AmSipHeaderMap &req_hdrs, const string &ruri)
{
    if (mode_id != HISTORY_INFO_WITH_DIVERSION && mode_id != HISTORY_INFO_INSTEAD_OF_DIVERSION)
        return false;

    if (hasHeader(append_hdrs, SIP_HDR_HISTORY_INFO) || hasHeader(req_hdrs, SIP_HDR_HISTORY_INFO))
        return false;

    std::list<string> diversions;
    if (auto values = getHeaderValues(append_hdrs, SIP_HDR_DIVERSION); values)
        diversions = std::move(values.value());
    else if (auto values = getHeaderValues(req_hdrs, SIP_HDR_DIVERSION); values)
        diversions = std::move(values.value());

    auto hi = history_info(diversions, ruri);
    if (!hi)
        return false;

    append_hdrs.emplace(SIP_HDR_HISTORY_INFO, hi.value());

    if (mode_id == HISTORY_INFO_INSTEAD_OF_DIVERSION) {
        removeHeader(append_hdrs, SIP_HDR_DIVERSION);
        removeHeader(req_hdrs, SIP_HDR_DIVERSION);
    }

    return true;
}

} // namespace CallForwarding
