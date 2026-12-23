#include "structure.h"

#include "loggers/network_logger.h"

#include <openssl/err.h>

/* Keys file: {"keys":[{"key-id":N,"key":"<64 hex>","enabled":true,"principal":"name"}]}.
 * Key ids are unique. Disabled entries stay in the table so that a disabled id
 * costs the same work as an unknown one and is never distinguishable on the wire. */
bool rdpserverLoadKeys(rdpserver_tstate_t *ts, const char *node_name)
{
    size_t length = 0;
    char  *text   = readFileWithLength(ts->keys_file, &length);
    if (text == NULL)
    {
        LOGF("RdpServer: node \"%s\": cannot read private-auth.keys-file", node_name);
        return false;
    }
    cJSON *root = configLexicalParseQuiet(text, length, CJSON_NESTING_LIMIT);
    wCryptoZero(text, length);
    memoryFree(text);
    if (root == NULL)
    {
        LOGF("RdpServer: node \"%s\": private-auth.keys-file is not valid JSON", node_name);
        return false;
    }

    bool        ok            = false;
    const char *root_allowed[] = {"keys"};
    const char *item_allowed[] = {"key-id", "key", "enabled", "principal"};
    if (! rdpConfigCheckKeys(root, root_allowed, 1, node_name, "keys-file"))
        goto done;
    const cJSON *keys = cJSON_GetObjectItemCaseSensitive(root, "keys");
    if (! cJSON_IsArray(keys))
    {
        LOGF("RdpServer: node \"%s\": keys-file requires a \"keys\" array", node_name);
        goto done;
    }
    const int count = cJSON_GetArraySize(keys);
    if (count < 1 || count > kRdpServerMaxKeys)
    {
        LOGF("RdpServer: node \"%s\": keys-file must hold 1..%d keys", node_name, (int) kRdpServerMaxKeys);
        goto done;
    }
    ts->keys      = memoryAllocateZero((size_t) count * sizeof(*ts->keys));
    ts->key_count = 0;

    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, keys)
    {
        if (! rdpConfigCheckKeys(item, item_allowed, ARRAY_SIZE(item_allowed), node_name, "keys-file entry"))
            goto done;
        int64_t     id        = 0;
        const char *hex       = NULL;
        const char *principal = NULL;
        bool        enabled   = true;
        if (jsonGetObjectIntegerInRange(item, "key-id", 0, UINT32_MAX, &id) != kJsonValuePresent ||
            jsonGetObjectNonEmptyString(item, "key", &hex) != kJsonValuePresent ||
            jsonGetObjectBoolean(item, "enabled", &enabled) == kJsonValueInvalid ||
            jsonGetObjectNonEmptyString(item, "principal", &principal) == kJsonValueInvalid)
        {
            LOGF("RdpServer: node \"%s\": keys-file entry needs key-id (uint32), key (64 hex), optional enabled/principal",
                 node_name);
            goto done;
        }
        rdpserver_key_t *k = &ts->keys[ts->key_count];
        if (! rdpConfigParseHex32(hex, k->psk))
        {
            LOGF("RdpServer: node \"%s\": keys-file key must be exactly 64 hex characters", node_name);
            goto done;
        }
        for (size_t i = 0; i < ts->key_count; ++i)
        {
            if (ts->keys[i].key_id == (uint32_t) id)
            {
                LOGF("RdpServer: node \"%s\": duplicate key-id %u", node_name, (unsigned int) id);
                goto done;
            }
        }
        if (principal != NULL && stringLength(principal) > kRdpServerMaxPrincipal)
        {
            LOGF("RdpServer: node \"%s\": principal is too long", node_name);
            goto done;
        }
        k->key_id  = (uint32_t) id;
        k->enabled = enabled;
        if (principal != NULL)
            memoryCopy(k->principal, principal, stringLength(principal));
        ++ts->key_count;
    }
    ok = ts->key_count > 0;

done:
    cJSON_Delete(root);
    return ok;
}

void rdpserverTunnelstateDestroy(rdpserver_tstate_t *ts)
{
    if (ts->ssl_contexts != NULL)
    {
        const int workers = getWorkersCount();
        for (int i = 0; i < workers; ++i)
        {
            if (ts->ssl_contexts[i] != NULL)
                SSL_CTX_free(ts->ssl_contexts[i]);
        }
        memoryFree(ts->ssl_contexts);
        ts->ssl_contexts = NULL;
    }
    if (ts->client_contexts != NULL)
    {
        const int workers = getWorkersCount();
        for (int i = 0; i < workers; ++i)
        {
            if (ts->client_contexts[i] != NULL)
                SSL_CTX_free(ts->client_contexts[i]);
        }
        memoryFree(ts->client_contexts);
        ts->client_contexts = NULL;
    }
    memoryFree(ts->leaf_der);
    ts->leaf_der = NULL;
    if (ts->keys != NULL)
    {
        wCryptoZero(ts->keys, ts->key_count * sizeof(*ts->keys));
        memoryFree(ts->keys);
        ts->keys = NULL;
    }
    if (ts->workers != NULL)
    {
        for (unsigned i = 0; i < ts->worker_count; ++i)
            assert(ts->workers[i].children == NULL);
        memoryFree(ts->workers);
        ts->workers = NULL;
    }
    wCryptoZero(ts->dummy_psk, sizeof(ts->dummy_psk));
    memoryFree(ts->cert_file);
    memoryFree(ts->key_file);
    memoryFree(ts->keys_file);
    ts->cert_file = ts->key_file = ts->keys_file = NULL;
}
