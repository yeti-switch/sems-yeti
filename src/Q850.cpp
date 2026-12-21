#include "Q850.h"
#include "ReasonParser.h"

#include "db/DbHelpers.h"
#include "log.h"

namespace q850 {

const char *mode2str(int mode)
{
    switch (mode) {
    case MODE_INHERIT:  return "inherit";
    case MODE_DISABLED: return "disabled";
    case MODE_RELAY:    return "relay_or_generate";
    case MODE_GENERATE: return "generate";
    default:            return "unknown";
    }
}

bool valid_cause(int cause)
{
    return cause >= 1 && cause <= 127;
}

bool Cause::valid() const
{
    return valid_cause(cause);
}

// ITU-T Q.850 cause names, as listed by yeti-web (System::Q850::CAUSES), ASCII only.
const char *cause_name(int cause)
{
    switch (cause) {
    case 1:   return "Unallocated (unassigned) number";
    case 2:   return "No route to specified transit network";
    case 3:   return "No route to destination";
    case 4:   return "Send special information tone";
    case 5:   return "Misdialled trunk prefix";
    case 6:   return "Channel unacceptable";
    case 7:   return "Call awarded and being delivered in an established channel";
    case 8:   return "Pre-emption";
    case 9:   return "Pre-emption - circuit reserved for reuse";
    case 13:  return "Call completed elsewhere";
    case 16:  return "Normal call clearing";
    case 17:  return "User busy";
    case 18:  return "No user responding";
    case 19:  return "No answer from user (user alerted)";
    case 20:  return "Subscriber absent";
    case 21:  return "Call rejected";
    case 22:  return "Number changed";
    case 23:  return "Redirection to new destination";
    case 25:  return "Exchange - routing error";
    case 26:  return "Non-selected user clearing";
    case 27:  return "Destination out of order";
    case 28:  return "Invalid number format (address incomplete)";
    case 29:  return "Facility rejected";
    case 30:  return "Response to STATUS ENQUIRY";
    case 31:  return "Normal, unspecified";
    case 34:  return "No circuit/channel available";
    case 38:  return "Network out of order";
    case 39:  return "Permanent frame mode connection out of service";
    case 40:  return "Permanent frame mode connection operational";
    case 41:  return "Temporary failure";
    case 42:  return "Switching equipment congestion";
    case 43:  return "Access information discarded";
    case 44:  return "Requested circuit/channel not available";
    case 46:  return "Precedence call blocked";
    case 47:  return "Resource unavailable, unspecified";
    case 49:  return "Quality of service not available";
    case 50:  return "Requested facility not subscribed";
    case 53:  return "Outgoing calls barred within CUG";
    case 55:  return "Incoming calls barred within CUG";
    case 57:  return "Bearer capability not authorized";
    case 58:  return "Bearer capability not presently available";
    case 62:  return "Inconsistency in designated outgoing access information and subscriber class";
    case 63:  return "Service or option not available, unspecified";
    case 65:  return "Bearer capability not implemented";
    case 66:  return "Channel type not implemented";
    case 69:  return "Requested facility not implemented";
    case 70:  return "Only restricted digital information bearer capability is available";
    case 79:  return "Service or option not implemented, unspecified";
    case 81:  return "Invalid call reference value";
    case 82:  return "Identified channel does not exist";
    case 83:  return "A suspended call exists, but this call identity does not";
    case 84:  return "Call identity in use";
    case 85:  return "No call suspended";
    case 86:  return "Call with the requested call identity has been cleared";
    case 87:  return "User not member of CUG";
    case 88:  return "Incompatible destination";
    case 90:  return "Non-existent CUG";
    case 91:  return "Invalid transit network selection";
    case 95:  return "Invalid message, unspecified";
    case 96:  return "Mandatory information element is missing";
    case 97:  return "Message type non-existent or not implemented";
    case 98:  return "Message not compatible with call state or message type non-existent or not implemented";
    case 99:  return "Information element/parameter non-existent or not implemented";
    case 100: return "Invalid information element contents";
    case 101: return "Message not compatible with call state";
    case 102: return "Recovery on timer expiry";
    case 103: return "Parameter non-existent or not implemented - passed on";
    case 110: return "Message with unrecognized parameter discarded";
    case 111: return "Protocol error, unspecified";
    case 127: return "Interworking, unspecified";
    default:  return nullptr;
    }
}

/* RFC 3398 section 8.2.6.1 (SIP response -> ISUP cause), extended with the
 * codes Yeti itself uses. Codes the RFC maps "by Warning header" or not at
 * all use the closest cause, unknown codes "Normal, unspecified". */
int cause_for_sip_code(int sip_code)
{
    switch (sip_code) {
    case 400: return 41;
    case 401: return 21;
    case 402: return 21;
    case 403: return 21;
    case 404: return 1;
    case 405: return 63;
    case 406: return 79;
    case 407: return 21;
    case 408: return 102;
    case 410: return 22;
    case 413: return 127;
    case 414: return 127;
    case 415: return 79;
    case 416: return 127;
    case 420: return 127;
    case 421: return 127;
    case 423: return 127;
    case 428: return 21; // Use Identity Header (RFC 8224)
    case 433: return 21; // Anonymity Disallowed (RFC 5079)
    case 436: return 21; // Bad Identity Info
    case 437: return 21; // Unsupported Credential
    case 438: return 21; // Invalid Identity Header
    case 480: return 18;
    case 481: return 41;
    case 482: return 25;
    case 483: return 25;
    case 484: return 28;
    case 485: return 1;
    case 486: return 17;
    case 487: return 127; // no mapping in RFC 3398
    case 488: return 88;  // RFC 3398: by Warning header
    case 500: return 41;
    case 501: return 79;
    case 502: return 38;
    case 503: return 41;
    case 504: return 102;
    case 505: return 127;
    case 513: return 127;
    case 600: return 17;
    case 603: return 21;
    case 604: return 1;
    case 606: return 88; // RFC 3398: by Warning header
    default:  break;
    }
    if (sip_code >= 300 && sip_code < 700)
        return 31;
    return 16;
}

std::string reason_value(const Cause &c)
{
    std::string ret = "Q.850;cause=" + std::to_string(c.cause);
    std::string text;
    if (!c.text.empty()) {
        text = c.text;
    } else if (const char *name = cause_name(c.cause)) {
        text = name;
    }
    if (!text.empty()) {
        // quoted-string: escape backslash and double quote, drop control characters
        std::string q;
        q.reserve(text.size() + 2);
        for (char ch : text) {
            if (ch == '"' || ch == '\\')
                q.push_back('\\');
            if (static_cast<unsigned char>(ch) >= 0x20 && ch != 0x7f)
                q.push_back(ch);
        }
        ret += ";text=\"" + q + "\"";
    }
    return ret;
}

bool has_q850_reason(const AmSipHeaderMap &hdrs)
{
    ReasonParser p;
    p.parse_headers(hdrs);
    Cause c;
    return p.get_q850(c.cause, c.text) && c.valid();
}

void add_reason(AmSipHeaderMap &hdrs, const Cause &c)
{
    hdrs.emplace("Reason", reason_value(c));
}

Config::Config()
    : global_mode(MODE_DISABLED)
    , modes_loaded(false)
    , codes_loaded(false)
    , overrides_loaded(false)
{
}

Config &Config::instance()
{
    static Config cfg;
    return cfg;
}

static bool row_cause(const AmArg &row, int &cause, std::string &text)
{
    cause = DbAmArg_hash_get_int(row, "o_q850_cause", 0);
    if (!valid_cause(cause))
        return false;
    text = DbAmArg_hash_get_str(row, "o_q850_text");
    return true;
}

void Config::load_modes(const AmArg &rows)
{
    int                global = MODE_DISABLED;
    std::map<int, int> modes;
    if (isArgArray(rows)) {
        for (size_t i = 0; i < rows.size(); i++) {
            const AmArg &row       = rows[i];
            int          policy_id = DbAmArg_hash_get_int(row, "o_policy_id", 0);
            int          mode      = DbAmArg_hash_get_int(row, "o_q850_mode_id", MODE_INHERIT);
            if (mode < MODE_INHERIT || mode > MODE_GENERATE) {
                WARN("q850: ignore unknown mode %d for policy %d", mode, policy_id);
                continue;
            }
            if (policy_id == 0) {
                global = (mode == MODE_INHERIT) ? MODE_DISABLED : mode;
            } else if (mode != MODE_INHERIT) {
                modes[policy_id] = mode;
            }
        }
    }
    AmLock l(mutex);
    global_mode = global;
    policy_modes.swap(modes);
    modes_loaded = true;
    DBG("q850: global mode %s, %zu policies with own mode", mode2str(global_mode), policy_modes.size());
}

void Config::load_codes(const AmArg &rows)
{
    Code2Cause codes, sip;
    if (isArgArray(rows)) {
        for (size_t i = 0; i < rows.size(); i++) {
            const AmArg &row = rows[i];
            int          cause;
            std::string  text;
            if (!row_cause(row, cause, text))
                continue;
            int ns = DbAmArg_hash_get_int(row, "o_namespace_id", 0);
            if (ns == 2) // SIP: keyed by the SIP code
                sip[static_cast<unsigned int>(DbAmArg_hash_get_int(row, "o_code", 0))] = { cause, text };
            else
                codes[static_cast<unsigned int>(DbAmArg_hash_get_int(row, "o_id", 0))] = { cause, text };
        }
    }
    AmLock l(mutex);
    code_causes.swap(codes);
    sip_causes.swap(sip);
    codes_loaded = true;
    DBG("q850: %zu internal and %zu SIP codes with a cause", code_causes.size(), sip_causes.size());
}

void Config::load_code_overrides(const AmArg &rows)
{
    std::map<int, Code2Cause> codes, sip;
    if (isArgArray(rows)) {
        for (size_t i = 0; i < rows.size(); i++) {
            const AmArg &row = rows[i];
            int          cause;
            std::string  text;
            if (!row_cause(row, cause, text))
                continue;
            int policy_id = DbAmArg_hash_get_int(row, "o_policy_id", 0);
            int ns        = DbAmArg_hash_get_int(row, "o_namespace_id", 0);
            if (ns == 2)
                sip[policy_id][static_cast<unsigned int>(DbAmArg_hash_get_int(row, "o_code", 0))] = { cause, text };
            else
                codes[policy_id][static_cast<unsigned int>(DbAmArg_hash_get_int(row, "o_id", 0))] = { cause, text };
        }
    }
    AmLock l(mutex);
    code_overrides.swap(codes);
    sip_overrides.swap(sip);
    overrides_loaded = true;
}

int Config::mode(int policy_id) const
{
    AmLock l(mutex);
    if (policy_id) {
        auto it = policy_modes.find(policy_id);
        if (it != policy_modes.end())
            return it->second;
    }
    return global_mode;
}

bool Config::lookup(const Code2Cause &m, unsigned int key, Cause &out)
{
    auto it = m.find(key);
    if (it == m.end())
        return false;
    out = Cause(it->second.cause, it->second.text);
    return true;
}

bool Config::code_cause(unsigned int code_id, int policy_id, Cause &out) const
{
    if (!code_id)
        return false;
    AmLock l(mutex);
    if (policy_id) {
        auto it = code_overrides.find(policy_id);
        if (it != code_overrides.end() && lookup(it->second, code_id, out))
            return true;
    }
    return lookup(code_causes, code_id, out);
}

bool Config::sip_cause(int sip_code, int policy_id, Cause &out) const
{
    if (sip_code <= 0)
        return false;
    auto   key = static_cast<unsigned int>(sip_code);
    AmLock l(mutex);
    if (policy_id) {
        auto it = sip_overrides.find(policy_id);
        if (it != sip_overrides.end() && lookup(it->second, key, out))
            return true;
    }
    return lookup(sip_causes, key, out);
}

void Config::getInfo(AmArg &ret) const
{
    AmLock l(mutex);
    ret.assertStruct();
    ret["global_mode"] = mode2str(global_mode);
    ret["loaded"]      = modes_loaded && codes_loaded && overrides_loaded;
    AmArg &policies    = ret["policy_modes"];
    policies.assertStruct();
    for (const auto &[policy_id, mode] : policy_modes)
        policies[std::to_string(policy_id)] = mode2str(mode);

    auto dump = [](const Code2Cause &m, AmArg &a) {
        a.assertStruct();
        for (const auto &[key, e] : m) {
            AmArg &v   = a[std::to_string(key)];
            v["cause"] = e.cause;
            if (!e.text.empty())
                v["text"] = e.text;
        }
    };
    dump(code_causes, ret["code_causes"]);
    dump(sip_causes, ret["sip_causes"]);
    AmArg &co = ret["code_overrides"];
    co.assertStruct();
    for (const auto &[policy_id, m] : code_overrides)
        dump(m, co[std::to_string(policy_id)]);
    AmArg &so = ret["sip_overrides"];
    so.assertStruct();
    for (const auto &[policy_id, m] : sip_overrides)
        dump(m, so[std::to_string(policy_id)]);
}

static bool generated_cause(const Config &cfg, int policy_id, const DisconnectInfo &d, Cause &out)
{
    // Yeti's own decision (routing DB or the switch): the disconnect code id
    if ((d.initiator == DisconnectByDB || d.initiator == DisconnectByTS) &&
        cfg.code_cause(d.internal_code_id, policy_id, out))
        return true;
    // the terminator's SIP code, if the SIP namespace row has a cause
    if (d.initiator == DisconnectByDST && d.bleg_code >= 300 && cfg.sip_cause(d.bleg_code, policy_id, out))
        return true;
    return false;
}

bool cause_for_reply(const Config &cfg, int mode, int policy_id, const DisconnectInfo &d, int reply_code, Cause &out)
{
    if (mode != MODE_RELAY && mode != MODE_GENERATE)
        return false;
    if (reply_code < 300)
        return false;

    if (mode == MODE_RELAY && d.initiator == DisconnectByDST && d.bleg_received.valid()) {
        out = d.bleg_received;
        return true;
    }
    if (generated_cause(cfg, policy_id, d, out))
        return true;

    out = Cause(cause_for_sip_code(reply_code), std::string());
    return true;
}

bool cause_for_bye(const Config &cfg, int mode, int policy_id, const DisconnectInfo &d, bool to_aleg, Cause &out)
{
    if (mode != MODE_RELAY && mode != MODE_GENERATE)
        return false;

    if (mode == MODE_RELAY) {
        // the other side hung up and told us why
        if (to_aleg && d.initiator == DisconnectByDST && d.bleg_received.valid()) {
            out = d.bleg_received;
            return true;
        }
        if (!to_aleg && d.initiator == DisconnectByORG && d.aleg_received.valid()) {
            out = d.aleg_received;
            return true;
        }
    }

    switch (d.initiator) {
    case DisconnectByDB:
    case DisconnectByTS:
        if (cfg.code_cause(d.internal_code_id, policy_id, out))
            return true;
        if (d.internal_code >= 300) {
            out = Cause(cause_for_sip_code(d.internal_code), std::string());
            return true;
        }
        break;
    default: break;
    }

    out = Cause(16, std::string());
    return true;
}

} // namespace q850
