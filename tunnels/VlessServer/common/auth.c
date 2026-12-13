#include "internal.h"

#include "AuthenticationClient/interface.h"
#include "loggers/network_logger.h"

static const vlessserver_user_t *vlessserverFindLocalUser(const vlessserver_tstate_t *ts,
                                                          const uint8_t               uuid[kWwUuidBytesLen])
{
    assert(ts->user_count != 0);
    if (ts->user_count == 1)
        return memoryEqual(ts->users[0].uuid, uuid, kWwUuidBytesLen) ? ts->users : NULL;

    vlessserver_user_t key;
    memoryCopy(key.uuid, uuid, sizeof(key.uuid));
    return bsearch(&key, ts->users, ts->user_count, sizeof(*ts->users), vlessserverCompareUserUuid);
}

vlessserver_auth_result_t vlessserverAuthenticateUuid(tunnel_t *t, line_t *l, vlessserver_lstate_t *ls,
                                                      const uint8_t uuid[kWwUuidBytesLen])
{
    assert(! vlessserverLineAuthenticated(ls) && ls->auth_username == NULL);
    const vlessserver_tstate_t *ts = tunnelGetState(t);

    if (ts->auth_client_tunnel == NULL)
    {
        const vlessserver_user_t *matched = vlessserverFindLocalUser(ts, uuid);
        if (matched == NULL)
        {
            if (ts->verbose)
                LOGW("VlessServer: rejected unknown UUID on worker %u", (unsigned int) lineGetWID(l));
            return kVlessServerAuthRejected;
        }

        /* Acquire the whole local identity before publishing its cache marker. */
        char uuid_password[kWwUuidCanonicalStringLen + 1U];
        wwUuidToCanonicalString(uuid, uuid_password);
        char *name_copy     = stringDuplicate(matched->username);
        char *password_copy = stringDuplicate(uuid_password);
        memoryZero(uuid_password, sizeof(uuid_password));
        ls->auth_username = name_copy;
        ls->auth_password = password_copy;
        return kVlessServerAuthAccepted;
    }

    /* The lookup checks cache availability and copies the profile under the same locks. */
    user_handle_t                                   handle  = userHandleEmpty();
    authenticationclient_user_profile_t             profile = {0};
    const authenticationclient_user_lookup_result_t result =
        authenticationclientGetUserByUUIDWithProfile(ts->auth_client_tunnel, uuid, &handle, &profile);
    if (UNLIKELY(result != kAuthenticationClientUserLookupOk))
    {
        if (ts->verbose)
        {
            LOGW("VlessServer: rejected UUID authentication on worker %u: %s",
                 (unsigned int) lineGetWID(l),
                 authenticationclientUserLookupResultString(result));
        }
        return kVlessServerAuthRejected;
    }

    ls->auth_username = profile.name;
    ls->auth_password = profile.password;
    ls->user_handle   = handle;
    return kVlessServerAuthAccepted;
}

bool vlessserverLineAuthenticated(const vlessserver_lstate_t *ls)
{
    return userHandleIsValid(&ls->user_handle) || ls->auth_password != NULL;
}

void vlessserverRecordLineUser(line_t *l, vlessserver_lstate_t *ls)
{
    assert(vlessserverLineAuthenticated(ls));
    if (userHandleIsValid(&ls->user_handle))
    {
        lineAddUser(l, &ls->user_handle, ls->auth_username, ls->auth_password);
    }
    else
    {
        lineAddAuthenticatedCredentials(l, ls->auth_username, ls->auth_password);
    }
}
