#pragma once

/*
 * Q.850 cause in the Reason header (RFC 3326) of messages sent by Yeti.
 *
 * Yeti adds "Reason: Q.850;cause=N;text=..." to the final error replies it
 * sends to the originator and to the BYE requests it sends on either leg,
 * when the message does not carry a Q.850 Reason already.
 *
 * Configuration comes from the routing database:
 *   - global mode:            sys.guiconfig.q850_mode_id
 *   - per disconnect policy:  class4.disconnect_policy.q850_mode_id
 *                             (the gateway's orig/term disconnect policy)
 *   - cause per code:         class4.disconnect_code.q850_cause/q850_text
 *   - cause per policy+code:  class4.disconnect_policy_code.q850_cause/q850_text
 * Codes without a configured cause fall back to the RFC 3398 mapping of the
 * SIP code that is sent.
 */

#include "AmArg.h"
#include "AmSipMsg.h"
#include "AmThread.h"
#include "cdr/Cdr.h"

#include <map>
#include <string>

namespace q850 {

enum Mode {
    MODE_INHERIT  = 0, // policy only: use the global mode
    MODE_DISABLED = 1, // do not add a Q.850 Reason
    MODE_RELAY    = 2, // relay the other leg's Q.850 cause if it sent one, otherwise generate
    MODE_GENERATE = 3, // always generate the cause from Yeti's own disconnect data
};
const char *mode2str(int mode);

struct Cause {
    int         cause = 0;
    std::string text;

    Cause() = default;
    Cause(int c, std::string t)
        : cause(c)
        , text(std::move(t))
    {
    }
    bool valid() const;
};

bool        valid_cause(int cause);           // 1..127
const char *cause_name(int cause);            // ITU-T Q.850 name or nullptr
int         cause_for_sip_code(int sip_code); // RFC 3398 section 8.2.6.1
std::string reason_value(const Cause &c);     // Q.850;cause=17;text="User busy"

bool has_q850_reason(const AmSipHeaderMap &hdrs);
void add_reason(AmSipHeaderMap &hdrs, const Cause &c);

class Config {
    struct Entry {
        int         cause;
        std::string text;
    };
    using Code2Cause = std::map<unsigned int, Entry>;

    mutable AmMutex           mutex;
    int                       global_mode;
    std::map<int, int>        policy_modes;
    Code2Cause                code_causes; // class4.disconnect_code.id -> cause (TM, TS, Radius)
    Code2Cause                sip_causes;  // SIP code -> cause (SIP namespace rows)
    std::map<int, Code2Cause> code_overrides;
    std::map<int, Code2Cause> sip_overrides;
    bool                      modes_loaded, codes_loaded, overrides_loaded;

    static bool lookup(const Code2Cause &m, unsigned int key, Cause &out);

  public:
    Config();
    static Config &instance();

    /* rows of load_q850_modes():           o_policy_id, o_q850_mode_id (o_policy_id 0 = global)
     * rows of load_q850_codes():           o_id, o_namespace_id, o_code, o_q850_cause, o_q850_text
     * rows of load_q850_code_overrides():  o_policy_id, o_id, o_namespace_id, o_code, o_q850_cause, o_q850_text */
    void load_modes(const AmArg &rows);
    void load_codes(const AmArg &rows);
    void load_code_overrides(const AmArg &rows);

    int  mode(int policy_id) const; // effective mode for a disconnect policy (0 = none)
    bool code_cause(unsigned int code_id, int policy_id, Cause &out) const;
    bool sip_cause(int sip_code, int policy_id, Cause &out) const;

    void getInfo(AmArg &ret) const;
};

/* What the CDR knows about the disconnect when the message is sent. */
struct DisconnectInfo {
    int          initiator        = DisconnectUndefined;
    unsigned int internal_code_id = 0; // class4.disconnect_code.id, 0 if none
    int          internal_code    = 0; // SIP code of the internal reason
    int          bleg_code        = 0; // last final code received from the termination side
    Cause        aleg_received;        // Q.850 Reason received from the originator
    Cause        bleg_received;        // Q.850 Reason received from the terminator
};

/* Cause for a final error reply (>= 300) to the originator's INVITE. */
bool cause_for_reply(const Config &cfg, int mode, int policy_id, const DisconnectInfo &d, int reply_code, Cause &out);

/* Cause for a BYE that Yeti sends to the originator (to_aleg) or to the terminator. */
bool cause_for_bye(const Config &cfg, int mode, int policy_id, const DisconnectInfo &d, bool to_aleg, Cause &out);

} // namespace q850
