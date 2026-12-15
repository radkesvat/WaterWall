#include "internal.h"

#include "AuthenticationClient/interface.h"
#include "loggers/network_logger.h"

void socks5serverLogAuthRejected(tunnel_t *t, line_t *l, uint8_t username_len, const char *reason)
{
    assert(l != NULL && reason != NULL);
    socks5server_tstate_t *ts = tunnelGetState(t);
    if (! atomicLogRateLimiterShouldLog(&ts->auth_rejection_log, 1000))
        return;
    LOGW("Socks5Server: rejected SOCKS5 authentication on worker %d: %s (username_bytes=%u)",
         workerWIDForLog(lineGetWID(l)),
         reason,
         (unsigned) username_len);
}

bool socks5serverAuthenticateAndPublish(tunnel_t *t, line_t *l, const uint8_t *username, uint8_t username_len,
                                        const uint8_t *password, uint8_t password_len, user_handle_t *user_handle_out)
{
    socks5server_tstate_t *ts = tunnelGetState(t);
    assert(user_handle_out != NULL);
    if (username_len == 0)
    {
        socks5serverLogAuthRejected(t, l, 0, "empty username");
        return false;
    }
    if (password_len == 0)
    {
        socks5serverLogAuthRejected(t, l, username_len, "empty password");
        return false;
    }
    if (ts->auth_client_tunnel == NULL)
    {
        socks5serverLogAuthRejected(t, l, username_len, "authentication client unavailable");
        return false;
    }
    if (memchr(username, 0, username_len) != NULL)
    {
        socks5serverLogAuthRejected(t, l, username_len, "username contains NUL byte");
        return false;
    }
    if (memchr(password, 0, password_len) != NULL)
    {
        socks5serverLogAuthRejected(t, l, username_len, "password contains NUL byte");
        return false;
    }

    if (! authenticationclientCanAuthenticate(ts->auth_client_tunnel))
    {
        socks5serverLogAuthRejected(t, l, username_len, "cached authentication unavailable");
        return false;
    }

    char key[UINT8_MAX * 2U + 2U] = {0};
    memoryCopy(key, username, username_len);
    key[username_len] = ':';
    char *secret      = key + username_len + 1U;
    memoryCopy(secret, password, password_len);

    const authenticationclient_user_lookup_result_t result =
        authenticationclientGetUserByPasswordWithResult(ts->auth_client_tunnel, key, user_handle_out);
    if (result == kAuthenticationClientUserLookupOk)
    {
        /* Split at the separator we inserted. lineAddUser owns its copies. */
        key[username_len] = '\0';
        lineAddUser(l, user_handle_out, key, secret);
    }
    memorySecureZero(key, sizeof(key));
    if (result != kAuthenticationClientUserLookupOk)
        socks5serverLogAuthRejected(t, l, username_len, authenticationclientUserLookupResultString(result));
    return result == kAuthenticationClientUserLookupOk;
}

void socks5serverAssocEntryFreeCreds(socks5server_assoc_entry_t *entry)
{
    memoryFree(entry->auth_username);
    if (entry->auth_password != NULL)
    {
        memorySecureZero(entry->auth_password, stringLength(entry->auth_password));
        memoryFree(entry->auth_password);
    }
    entry->auth_username = NULL;
    entry->auth_password = NULL;
}
