#include "structure.h"

static bool routerCredentialMatches(const router_string_list_t *values, const char *actual)
{
    if (actual == NULL)
        return false;

    for (uint32_t i = 0; i < values->count; ++i)
    {
        if (stringCompare(values->items[i], actual) == 0)
            return true;
    }
    return false;
}

bool routerAuthenticatedCredentialsMatch(const router_rule_t *rule, const line_t *line)
{
    // Match all requested fields on one marker, starting with the most recent.
    for (uint8_t i = lineGetUserAuthCount(line); i > 0; --i)
    {
        const line_user_auth_t *entry = lineGetUserAuthAt(line, i - 1U);
        if (! entry->has_credentials)
            continue;
        if (rule->username.present && ! routerCredentialMatches(&rule->username.values, entry->credentials.username))
            continue;
        if (rule->password.present && ! routerCredentialMatches(&rule->password.values, entry->credentials.password))
            continue;
        return true;
    }
    return false;
}
