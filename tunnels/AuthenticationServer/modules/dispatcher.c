#include "AuthenticationServer/audit.h"
#include "AuthenticationServer/live.h"
#include "common/policy.h"
#include "structure.h"

#include "loggers/network_logger.h"
#include "modules/add_new_user/add_new_user.h"
#include "modules/authenticate/authenticate.h"
#include "modules/get_all_users/get_all_users.h"
#include "modules/get_user_by_password/get_user_by_password.h"
#include "modules/get_user_by_sha224/get_user_by_sha224.h"
#include "modules/get_user_by_sha224_base64/get_user_by_sha224_base64.h"
#include "modules/get_user_by_sha224_hex/get_user_by_sha224_hex.h"
#include "modules/get_user_by_sha256/get_user_by_sha256.h"
#include "modules/get_user_by_sha256_base64/get_user_by_sha256_base64.h"
#include "modules/get_user_by_sha256_hex/get_user_by_sha256_hex.h"
#include "modules/ping/ping.h"
#include "modules/push_user_stats/push_user_stats.h"
#include "modules/update_user/update_user.h"

#include "modules/dispatcher.h"
#include "wendian.h"

static const authenticationserver_module_t kAuthenticationServerModules[] = {
    {
        .request_type  = kAuthenticationServerRequestTypeAuthenticate,
        .name          = "Authenticate",
        .handler       = authenticationserverAuthenticateHandle,
        .write_lock    = true,
        .public_access = true,
    },
    {
        .request_type = kAuthenticationServerRequestTypePing,
        .name         = "ping",
        .handler      = authenticationserverPingHandle,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUserBySHA256Hex,
        .name              = "GetUserBySHA256Hex",
        .handler           = authenticationserverGetUserBySHA256HexHandle,
        .require_user_pull = true,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUserBySHA256Base64,
        .name              = "GetUserBySHA256Base64",
        .handler           = authenticationserverGetUserBySHA256Base64Handle,
        .require_user_pull = true,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUserBySHA256,
        .name              = "GetUserBySHA256",
        .handler           = authenticationserverGetUserBySHA256Handle,
        .require_user_pull = true,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUserBySHA224Hex,
        .name              = "GetUserBySHA224Hex",
        .handler           = authenticationserverGetUserBySHA224HexHandle,
        .require_user_pull = true,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUserBySHA224Base64,
        .name              = "GetUserBySHA224Base64",
        .handler           = authenticationserverGetUserBySHA224Base64Handle,
        .require_user_pull = true,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUserBySHA224,
        .name              = "GetUserBySHA224",
        .handler           = authenticationserverGetUserBySHA224Handle,
        .require_user_pull = true,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUserByPassword,
        .name              = "GetUserByPassword",
        .handler           = authenticationserverGetUserByPasswordHandle,
        .require_user_pull = true,
    },
    {
        .request_type       = kAuthenticationServerRequestTypeAddNewUser,
        .name               = "AddNewUser",
        .handler            = authenticationserverAddNewUserHandle,
        .mutates_store      = true,
        .write_lock         = true,
        .require_user_write = true,
    },
    {
        .request_type       = kAuthenticationServerRequestTypeUpdateUser,
        .name               = "UpdateUser",
        .handler            = authenticationserverUpdateUserHandle,
        .mutates_store      = true,
        .write_lock         = true,
        .require_user_write = true,
    },
    {
        .request_type      = kAuthenticationServerRequestTypeGetUsersPage,
        .name              = "GetUsersPage",
        .handler           = authenticationserverGetAllUsersHandle,
        .require_user_pull = true,
        .write_lock        = true, /* Snapshot acquisition and session lease. */
    },
    {
        .request_type       = kAuthenticationServerRequestTypePushUserStats,
        .name               = "PushUserStats",
        .handler            = authenticationserverPushUserStatsHandle,
        .mutates_store      = true,
        .write_lock         = true,
        .require_stats_push = true,
    },
    {
        .request_type      = kAuthenticationRequestTypeInstalled,
        .name              = "Installed",
        .handler           = authenticationserverInstalledHandle,
        .write_lock        = true,
        .require_user_pull = true,
    },
    {
        .request_type       = kAuthenticationRequestTypeLive,
        .name               = "Live",
        .handler            = authenticationserverLiveHandle,
        .write_lock         = true,
        .require_stats_push = true,
    },
};

const authenticationserver_module_t *authenticationserverFindModule(uint8_t request_type)
{
    for (uint32_t i = 0; i < sizeof(kAuthenticationServerModules) / sizeof(kAuthenticationServerModules[0]); ++i)
    {
        if (kAuthenticationServerModules[i].request_type == request_type)
        {
            return &kAuthenticationServerModules[i];
        }
    }

    return NULL;
}

sbuf_t *authenticationserverDispatchModule(const authenticationserver_module_t *module,
                                           const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize],
                                           tunnel_t *t, line_t *l, authenticationserver_session_t *session,
                                           const uint8_t *request_data, uint32_t request_data_len)
{
    authenticationserver_tstate_t *ts = tunnelGetState(t);
    if (LIKELY(module != NULL))
    {
        if (LIKELY(! module->public_access))
        {
            if (UNLIKELY(session == NULL))
            {
                return authenticationserverCreateErrorResponseFrame(l, correlation_id, "authentication-required");
            }
            if (UNLIKELY(module->require_stats_push && ! session->allow_stats_push))
            {
                if (ts->verbose)
                {
                    LOGD("AuthenticationServer: denied %s request for auth client \"%s\": stats push is not allowed",
                         module->name,
                         session->client_name != NULL ? session->client_name : "");
                }
                return authenticationserverCreateErrorResponseFrame(l, correlation_id, "stats-push-not-allowed");
            }
            if (UNLIKELY(module->require_user_pull && ! session->allow_user_pull))
            {
                if (ts->verbose)
                {
                    LOGD("AuthenticationServer: denied %s request for auth client \"%s\": user pull is not allowed",
                         module->name,
                         session->client_name != NULL ? session->client_name : "");
                }
                return authenticationserverCreateErrorResponseFrame(l, correlation_id, "user-pull-not-allowed");
            }
            if (UNLIKELY(module->require_user_write && ! session->allow_user_write))
            {
                if (ts->verbose)
                {
                    LOGD("AuthenticationServer: denied %s request for auth client \"%s\": user write is not allowed",
                         module->name,
                         session->client_name != NULL ? session->client_name : "");
                }
                authenticationserverAuditRecordProducer(
                    ts->audit, session->client_name, module->name, 0, 0, 0, "user-write-not-allowed");
                return authenticationserverCreateErrorResponseFrame(l, correlation_id, "user-write-not-allowed");
            }
        }

        if (ts->verbose)
        {
            LOGD("AuthenticationServer: dispatching %s request correlation-id=%u payload=%u session=%s",
                 module->name,
                 (unsigned int) GET_BE32(correlation_id),
                 (unsigned int) request_data_len,
                 session != NULL && session->client_name != NULL ? session->client_name : "none");
        }
        return module->handler(correlation_id, t, l, session, request_data, request_data_len);
    }

    if (ts->verbose)
        LOGD("AuthenticationServer: unknown request type");
    return authenticationserverCreateErrorResponseFrame(l, correlation_id, "unknown-request-type");
}

sbuf_t *authenticationserverDispatchRequest(uint8_t       request_type,
                                            const uint8_t correlation_id[kAuthenticationServerCorrelationIdSize],
                                            tunnel_t *t, line_t *l, authenticationserver_session_t *session,
                                            const uint8_t *request_data, uint32_t request_data_len)
{
    return authenticationserverDispatchModule(
        authenticationserverFindModule(request_type), correlation_id, t, l, session, request_data, request_data_len);
}
