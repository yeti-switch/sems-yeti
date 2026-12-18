#pragma once

#include <list>

#include "sip/sip_parser.h"
#include "AmThread.h"

#include "cdr/Cdr.h"
#include "SBCCallProfile.h"
#include "resources/Resource.h"

class SqlRouter;

class fake_logger : public msg_logger {
    sip_msg msg;
    int     code;

  public:
    int log(const char *buf, int len, sockaddr_storage *src_ip, sockaddr_storage *dst_ip, cstring method,
            int reply_code = 0);
    int relog(msg_logger *logger);
};

enum get_profile_cdr_behavior {
    GET_PROFILE_CDR_NEW,   // write old CDR and replace 'CallCtx::cdr' ptr with new one
    GET_PROFILE_CDR_UPDATE // update CallCtx::cdr ptr with new call_profile
};

enum get_profile_filtering_behavior {
    GET_PROFILE_PROFILES_ALL,        // return next non-skipping profile
    GET_PROFILE_PROFILES_NO_REFUSING // return nullptr instead of tail refusing profile
};

struct CallCtx {
    unsigned int references;

    std::unique_ptr<Cdr>           cdr;
    list<SBCCallProfile>           profiles;
    list<SBCCallProfile>::iterator current_profile;
    AmSipRequest                  *initial_invite;

    vector<SdpMedia> aleg_negotiated_media;
    vector<SdpMedia> bleg_negotiated_media;

    vector<SdpMedia> aleg_last_answer_media;
    vector<SdpMedia> bleg_last_answer_media;

    bool SQLexception;
    bool on_hold;
    bool bleg_early_media_muted;
    bool ringing_timeout;
    bool ringing_sent;

    string referrer_session;
    bool   transfer_intermediate_state;

    // Diversion of the last 301/302 from the termination side, before headers filtering (redirect mode 'diversion')
    string redirect_diversion;

    AmSdp bleg_initial_offer;

    string lega_resource_handler;

    SqlRouter &router;

    CallCtx(SqlRouter &router);
    ~CallCtx();

    /* init cdr to refuse with disconnect_code_id */
    bool setRejectCdr(int disconnect_code_id);

    SBCCallProfile *getFirstProfile();
    SBCCallProfile *getNextProfile(get_profile_cdr_behavior       cdr_behavior,
                                   get_profile_filtering_behavior profiles_filtering_behavior);

    SBCCallProfile *getCurrentProfile();

    void setRingingTimeout() { ringing_timeout = true; }
    bool isRingingTimeout() { return ringing_timeout; }

    vector<SdpMedia> &get_self_negotiated_media(bool a_leg);
    vector<SdpMedia> &get_other_negotiated_media(bool a_leg);
    vector<SdpMedia> &get_self_last_answer_media(bool a_leg);
    vector<SdpMedia> &get_other_last_answer_media(bool a_leg);

    ResourceList &getCurrentResourceList();
    int           getOverrideId(bool aleg = true);

    string &getResourceHandler(SBCCallProfile &profile, bool a_leg = false);
};
