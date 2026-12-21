#pragma once

/* Codec parameters (fmtp) in Yeti's SDP offers and answers.
 *
 * The rules come from the codec plug-ins through SEMS's codec extension table
 * (amci_codec_ext_t in amci/amci.h): AMR and AMR-WB follow RFC 4867 8.3.1.
 * Codecs without rules keep Yeti's behaviour: the codec group's format
 * parameters in offers, the offer's in answers. Built against a SEMS without
 * the table, the functions change nothing.
 *
 * - drop_unsupported(): an incoming offer loses the payload types whose
 *   parameters SEMS cannot handle (AMR with crc, robust-sorting or
 *   interleaving), so that another payload type of the same codec is
 *   chosen, or none;
 * - offer_fmtp(): the offer toward the other leg gets the codec group's
 *   format parameters merged with the incoming offer's (the group's win),
 *   so that a callee that accepts the same parameters can be relayed;
 * - answer_fmtp(): the answer gets, per payload type, what the codec's rules
 *   make of the offer's parameters (unknown ones dropped, configuration
 *   unchanged, a mode-set only where the offer had none), preferring what
 *   the other leg negotiated for the same codec (relay), else the codec
 *   group's parameters.
 * - finalize(): the SDP SEMS sends, with its own addresses in: b= lines of
 *   the other leg are removed (SEMS terminates the media), b=AS is set from
 *   the codecs (3GPP TS 26.114 6.2.5, Annex K / Q: the codec's highest rate
 *   for the mode-set / bit rates and ptime, with IP/UDP/RTP headers), the
 *   offer's b=RS / b=RR are answered with the same values (TS 26.114 7.3.1:
 *   0 and 0 turn RTCP off on that leg), and a=3gpp_mtsi_app_adapt lists the
 *   RTCP-APP requests SEMS's codecs act on (TS 26.114 10.2.3).
 */

#include "AmSdp.h"

#include <string>
#include <vector>

struct amci_codec_ext_t;

namespace codec_params {

/* where the rules come from (AmPlugIn by default; unit tests set their own) */
using RulesLookup = const amci_codec_ext_t *(*)(const std::string &encoding_name, int clock_rate);
void                    set_rules_lookup(RulesLookup f);
const amci_codec_ext_t *rules(const SdpPayload &p);

/* false: an audio stream is left without any codec (only telephone-event / CN) */
bool drop_unsupported(AmSdp &sdp);

void offer_fmtp(AmSdp &out, const AmSdp &incoming, const std::vector<SdpPayload> &configured);

void answer_fmtp(std::vector<SdpMedia> &answer, const std::vector<SdpMedia> &other_leg,
                 const std::vector<SdpPayload> &configured);

/* offer: the SDP this one answers (nullptr when it is an offer) */
void finalize(AmSdp &sdp, const AmSdp *offer);

/* Yeti's a-line filters (by default a whitelist without entries: every
 * unknown a-line goes) must leave SEMS the attributes it reads itself in a
 * received SDP: a=3gpp_mtsi_app_adapt (RTCP-APP, TS 26.114 10.2.3).
 * finalize() takes them out of what SEMS sends. */
using SavedAttributes = std::vector<std::vector<SdpAttribute>>;
SavedAttributes save_sems_attributes(const AmSdp &sdp);
void            restore_sems_attributes(AmSdp &sdp, const SavedAttributes &saved);

/* b=AS (kbit/s) of an audio stream as SEMS describes it: the highest of its
 * codecs (telephone-event and CN aside), 0 when a codec's rate is not known
 * or no codec has bandwidth rules (then no b=AS is sent, as before) */
unsigned long media_bandwidth(const SdpMedia &m, bool ipv6);

} // namespace codec_params
