#pragma once

#include "AmArg.h"
#include "AmSipMsg.h"
#include "cfg/YetiCfg.h"

#include <string>

class ReasonParser {
    struct Reason {
        bool        parsed;
        int         cause;
        std::string text;
        std::string params;
        Reason()
            : parsed(false)
            , cause(0)
        {
        }
        void serialize(AmArg &ret);
    } sip_reason, q850_reason;

    void parse_reason(const std::string &hdrs, size_t reason_begin, size_t reason_end);

  public:
    /* Q.850 cause and text, with the quoted-pairs of the text resolved.
     * false if no Q.850 Reason was parsed */
    bool get_q850(int &cause, std::string &text) const;

    void parse_headers(const AmSipHeaderMap &hdrs);

    bool has_data(const YetiCfg::headers_processing_config::leg_reasons &cfg);

    void serialize(AmArg &ret, const YetiCfg::headers_processing_config::leg_reasons &cfg);

    void serialize_flat(AmArg &ret, const YetiCfg::headers_processing_config::leg_reasons &cfg,
                        const string &local_tag);
};
