#pragma once

#include "AmSipMsg.h"

#include <string>
#include <optional>
#include <list>

/* Helpers for call forwarding done by Yeti itself: following a 3xx redirect
 * from the termination side with a Diversion header (RFC 5806) and telling the
 * originator with 181 Call Is Being Forwarded. */
namespace CallForwarding {

#define SIP_REPLY_CALL_IS_BEING_FORWARDED "Call Is Being Forwarded"
#define SIP_REPLY_REDIRECT_NOT_ALLOWED    "Redirect is not allowed"
#define SIP_HDR_DIVERSION                 "Diversion"
#define DEFAULT_REDIRECT_DIVERSION_REASON "unconditional"
#define SIP_HDR_HISTORY_INFO              "History-Info"

// History-Info towards the termination gateway (RFC 7044, built from Diversion as RFC 6044 section 5 says)
enum HistoryInfoSendModeId {
    HISTORY_INFO_NO_SEND              = 0, // default
    HISTORY_INFO_WITH_DIVERSION       = 1, // History-Info in addition to the Diversion headers
    HISTORY_INFO_INSTEAD_OF_DIVERSION = 2  // History-Info, the Diversion headers are removed
};

const char *history_info_send_mode2str(int mode_id);

/* Redirect target from the Contact of a 3xx reply: the URI of the first
 * contact, without URI headers ('?...'). A tel: contact becomes
 * sip:<number>@<tel_host> (nullopt if tel_host is empty). nullopt also if the
 * Contact cannot be parsed or has another scheme. */
std::optional<std::string> redirect_target(const std::string &contact, const std::string &tel_host);

/* URI of the diverting party for the Diversion header: the R-URI that was
 * redirected, reduced to scheme, user, host and port (no parameters). */
std::optional<std::string> diverting_uri(const std::string &ruri);

/* Diversion header value for a redirect: <uri>;reason=<reason>;counter=1 */
std::string build_diversion(const std::string &diverting_uri, const std::string &reason);

/* Escape a value received from the network ('\\' and '$') before it is put into a
 * routing profile header: profile headers go through parameter replacement. */
std::string escape_for_replacer(const std::string &value);

/* Add a Diversion to routing profile headers (not evaluated yet) above the ones
 * already there: the newest diversion goes first (RFC 5806 section 4). */
void add_diversion(AmSipHeaderMap &hdrs, const std::string &diversion);

/* RFC 4458 cause for a Diversion reason (RFC 6044 section 5): unconditional 302,
 * user-busy 486, no-answer 408, deflection 480, anything else 404 */
const char *diversion_reason_to_cause(const std::string &reason);

/* History-Info value for a request to ruri that carries these Diversion header
 * values (newest first as in the request, each may be a comma separated list),
 * as RFC 6044 section 5 says: the bottom Diversion with index=1, each next one
 * with the cause for the reason of the one below it, the Request-URI last with
 * the cause for the reason of the top one; index grows by ".1" per entry.
 * privacy=full|name|uri gives ?Privacy=history on the entry. A tel: Diversion
 * becomes sip:<number>@<host of ruri>;user=phone. Counters above 1 are not
 * expanded. nullopt when there is no parsable Diversion. */
std::optional<std::string> history_info(const std::list<std::string> &diversions, const std::string &ruri);

/* History-Info send mode for the B leg INVITE. append_hdrs: the evaluated
 * routing profile headers that will be added to the request, req_hdrs: the
 * headers relayed from the A leg. The Diversion headers are taken from
 * append_hdrs, or from req_hdrs if the profile has none. History-Info goes into
 * append_hdrs; mode 2 removes the Diversion headers from both. A request that
 * already has History-Info is left as it is. Returns true if History-Info was added. */
bool apply_history_info(int mode_id, AmSipHeaderMap &append_hdrs, AmSipHeaderMap &req_hdrs, const std::string &ruri);

/* true for the redirect codes Yeti follows (301, 302) */
inline bool is_followed_redirect_code(unsigned int code)
{
    return code == 301 || code == 302;
}

} // namespace CallForwarding
