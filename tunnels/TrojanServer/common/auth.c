#include "internal.h"

#include "AuthenticationClient/interface.h"
#include "loggers/network_logger.h"

static const trojanserver_user_t *trojanserverFindLocalUser(const trojanserver_tstate_t *ts,
                                                            const uint8_t                sha224[SHA224_DIGEST_SIZE])
{
    assert(ts->user_count != 0);
    if (ts->user_count == 1)
        return memoryEqual(ts->users[0].sha224, sha224, SHA224_DIGEST_SIZE) ? ts->users : NULL;

    trojanserver_user_t key;
    memoryCopy(key.sha224, sha224, sizeof(key.sha224));
    return bsearch(&key, ts->users, ts->user_count, sizeof(*ts->users), trojanserverCompareUserHash);
}

trojanserver_auth_result_t trojanserverAuthenticateHash(tunnel_t *t, line_t *l,
                                                        const uint8_t  sha224[SHA224_DIGEST_SIZE],
                                                        user_handle_t *user_handle_out)
{
    const trojanserver_tstate_t *ts = tunnelGetState(t);
    trojanserver_lstate_t       *ls = lineGetState(l, t);
    assert(user_handle_out != NULL && ls->auth_username == NULL && ls->auth_password == NULL);

    if (ts->auth_client_tunnel == NULL)
    {
        const trojanserver_user_t *matched = trojanserverFindLocalUser(ts, sha224);
        if (UNLIKELY(matched == NULL))
        {
            if (ts->verbose)
            {
                LOGW("TrojanServer: rejected local password authentication on worker %u", (unsigned int) lineGetWID(l));
            }
            return kTrojanServerAuthRejected;
        }

        ls->auth_username = stringDuplicate(matched->username);
        ls->auth_password = stringDuplicate(matched->password);
        *user_handle_out  = userHandleEmpty();
        return kTrojanServerAuthAccepted;
    }

    if (UNLIKELY(! authenticationclientCanAuthenticate(ts->auth_client_tunnel)))
    {
        if (ts->verbose)
        {
            LOGW("TrojanServer: authentication unavailable on worker %u: %s",
                 (unsigned int) lineGetWID(l),
                 "cached authentication unavailable");
        }
        return kTrojanServerAuthRejected;
    }

    user_handle_t                       handle  = userHandleEmpty();
    authenticationclient_user_profile_t profile = {0};
    if (UNLIKELY(! authenticationclientGetUserBySHA224WithProfile(ts->auth_client_tunnel, sha224, &handle, &profile)))
    {
        if (ts->verbose)
        {
            LOGW("TrojanServer: rejected authentication on worker %u", (unsigned int) lineGetWID(l));
        }
        return kTrojanServerAuthRejected;
    }

    /* The profile transfers the owned strings from the same lookup as the handle. */
    ls->auth_username = profile.name;
    ls->auth_password = profile.password;
    *user_handle_out  = handle;
    return kTrojanServerAuthAccepted;
}

void trojanserverRecordLineUser(line_t *l, trojanserver_lstate_t *ls, const user_handle_t *user_handle)
{
    assert(userHandleIsValid(user_handle) || ls->auth_password != NULL);
    if (userHandleIsValid(user_handle))
    {
        lineAddUser(l, user_handle, ls->auth_username, ls->auth_password);
    }
    else
    {
        lineAddAuthenticatedCredentials(l, ls->auth_username, ls->auth_password);
    }
}
