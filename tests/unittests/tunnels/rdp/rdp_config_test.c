/*
 * Covers: strict settings validation of RdpServer/RdpClient for the node selected at
 * compile time (RDP_CONFIG_TEST_CLIENT). Every mutation of a valid base config must be rejected
 * (NULL tunnel) except the explicitly positive cases. Fallback forms null/false/{}/incomplete/unknown
 * keys, limits and shaping ranges, duplicate keys, wrong types and missing files are all covered.
 * Not covered here: fallback.node resolution against a node manager (exercised by the probe).
 */
#include "wwapi.h"

#include "fixtures/user_runtime.h"
#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

#ifdef RDP_CONFIG_TEST_CLIENT
#include "RdpClient/structure.h"
#define CREATE(n)  rdpclientTunnelCreate(n)
#define DESTROY(t) rdpclientTunnelDestroy(t, NULL)
#define NODE_TYPE  "RdpClient"
#define BASE                                                                                                   \
    "{\"wire-profile\":\"dev-unvalidated-v1\",\"server\":{\"pin-sha256\":"                                       \
    "\"15c46099f3cbfb98c71bb4257e423cfdcf181fb7edb4d65b1ec20b38642adaa5\",\"sni\":\"rdp.integration.test\"},"     \
    "\"private-auth\":{\"key-id\":7,\"key-file\":\"" RDP_TEST_CASE_DIR "/client.key\"}}"
#else
#include "RdpServer/structure.h"
#define CREATE(n)  rdpserverTunnelCreate(n)
#define DESTROY(t) rdpserverTunnelDestroy(t, NULL)
#define NODE_TYPE  "RdpServer"
#define BASE                                                                                                   \
    "{\"wire-profile\":\"dev-unvalidated-v1\",\"tls\":{\"certificate-file\":\"" RDP_TEST_CASE_DIR              \
    "/server.crt\",\"private-key-file\":\"" RDP_TEST_CASE_DIR "/server.key\"},"                                \
    "\"private-auth\":{\"keys-file\":\"" RDP_TEST_CASE_DIR "/keys.json\"}}"
#endif

typedef struct
{
    const char *name;
    const char *path1; /* "a.b" nested; value NULL deletes */
    const char *value1;
    const char *path2;
    const char *value2;
    bool        accept;
} cfg_case_t;

#define FB_OK "\"same-leaf-as-frontend\""
static const cfg_case_t kCases[] = {
    {"base is valid", NULL, NULL, NULL, NULL, true},
    {"unknown top-level key", "bogus", "1", NULL, NULL, false},
    {"wire-profile missing", "wire-profile", NULL, NULL, NULL, false},
    {"wire-profile unknown", "wire-profile", "\"nope\"", NULL, NULL, false},
    {"wire-profile wrong type", "wire-profile", "5", NULL, NULL, false},
    {"verbose wrong type", "verbose", "\"yes\"", NULL, NULL, false},
    {"limits null", "limits", "null", NULL, NULL, false},
    {"limits false", "limits", "false", NULL, NULL, false},
    {"limits empty object", "limits", "{}", NULL, NULL, false},
    {"limits unknown key", "limits", "{\"bogus\":1}", NULL, NULL, false},
    {"limits wrong type", "limits", "{\"opening-deadline-ms\":\"5\"}", NULL, NULL, false},
    {"limits zero sessions", "limits", "{\"max-opening-sessions\":0}", NULL, NULL, false},
    {"limits too many precommit entries", "limits", "{\"precommit-entries\":129}", NULL, NULL, false},
    {"limits connect deadline too small", "limits", "{\"backend-connect-deadline-ms\":50}", NULL, NULL, false},
    {"limits preauth charge too large", "limits", "{\"session-preauth-charge\":99999999}", NULL, NULL, false},
    {"limits valid override", "limits", "{\"backend-connect-deadline-ms\":200,\"process-opening-sessions\":8}", NULL,
     NULL, true},
    {"shaping null", "shaping", "null", NULL, NULL, false},
    {"shaping false", "shaping", "false", NULL, NULL, false},
    {"shaping empty object", "shaping", "{}", NULL, NULL, false},
    {"shaping unknown key", "shaping", "{\"bogus\":1}", NULL, NULL, false},
    {"shaping enables nothing", "shaping", "{\"pad-percent\":50}", NULL, NULL, false},
    {"shaping pad too large", "shaping", "{\"pad-frame-max-bytes\":5000}", NULL, NULL, false},
    {"shaping handshake padding too large", "shaping", "{\"handshake-padding-max\":4096}", NULL, NULL, false},
    {"shaping percent zero", "shaping", "{\"pad-frame-max-bytes\":10,\"pad-percent\":0}", NULL, NULL, false},
    {"shaping conflicts with limits padding", "shaping", "{\"handshake-padding-max\":100}", "limits",
     "{\"handshake-padding\":50}", false},
    {"shaping valid", "shaping", "{\"pad-frame-max-bytes\":100,\"pad-percent\":10,\"max-added-bytes\":65536}", NULL,
     NULL, true},
#ifdef RDP_CONFIG_TEST_CLIENT
    {"server missing", "server", NULL, NULL, NULL, false},
    {"pin too short", "server.pin-sha256", "\"abcd\"", NULL, NULL, false},
    {"pin not hex", "server.pin-sha256", "\"zz46099f3cbfb98c71bb4257e423cfdcf181fb7edb4d65b1ec20b38642adaa5\"", NULL,
     NULL, false},
    {"pin and hostname", "server.hostname", "\"rdp.example\"", NULL, NULL, false},
    {"server unknown key", "server.bogus", "1", NULL, NULL, false},
    {"server sni wrong type", "server.sni", "5", NULL, NULL, false},
    {"hostname without ca-file", "server.pin-sha256", NULL, "server.hostname", "\"rdp.example\"", false},
    {"private-auth missing", "private-auth", NULL, NULL, NULL, false},
    {"key-id negative", "private-auth.key-id", "-1", NULL, NULL, false},
    {"key-id too large", "private-auth.key-id", "5000000000", NULL, NULL, false},
    {"key-id wrong type", "private-auth.key-id", "\"7\"", NULL, NULL, false},
    {"key-file missing file", "private-auth.key-file", "\"/nonexistent/key\"", NULL, NULL, false},
    {"private-auth unknown key", "private-auth.bogus", "1", NULL, NULL, false},
#else
    {"fallback null", "fallback", "null", NULL, NULL, false},
    {"fallback false", "fallback", "false", NULL, NULL, false},
    {"fallback empty object", "fallback", "{}", NULL, NULL, false},
    {"fallback string", "fallback", "\"x\"", NULL, NULL, false},
    {"fallback array", "fallback", "[]", NULL, NULL, false},
    {"fallback node only", "fallback", "{\"node\":\"x\"}", NULL, NULL, false},
    {"fallback identity only", "fallback", "{\"backend-identity\":" FB_OK "}", NULL, NULL, false},
    {"fallback wrong identity", "fallback", "{\"node\":\"x\",\"backend-identity\":\"any\"}", NULL, NULL, false},
    {"fallback unknown key", "fallback", "{\"node\":\"x\",\"backend-identity\":" FB_OK ",\"extra\":1}", NULL, NULL,
     false},
    {"fallback node wrong type", "fallback", "{\"node\":5,\"backend-identity\":" FB_OK "}", NULL, NULL, false},
    {"fallback node empty string", "fallback", "{\"node\":\"\",\"backend-identity\":" FB_OK "}", NULL, NULL, false},
    {"tls missing", "tls", NULL, NULL, NULL, false},
    {"tls certificate missing", "tls.certificate-file", NULL, NULL, NULL, false},
    {"tls key file missing", "tls.private-key-file", "\"/nonexistent/key.pem\"", NULL, NULL, false},
    {"tls unknown key", "tls.bogus", "1", NULL, NULL, false},
    {"private-auth missing", "private-auth", NULL, NULL, NULL, false},
    {"keys-file missing file", "private-auth.keys-file", "\"/nonexistent/keys.json\"", NULL, NULL, false},
    {"private-auth unknown key", "private-auth.bogus", "1", NULL, NULL, false},
#endif
};

static void applyMutation(cJSON *root, const char *path, const char *value)
{
    if (path == NULL)
        return;
    cJSON *parent = root;
    char   buf[96];
    snprintf(buf, sizeof(buf), "%s", path);
    char *dot = strchr(buf, '.');
    if (dot != NULL)
    {
        *dot   = '\0';
        parent = cJSON_GetObjectItemCaseSensitive(root, buf);
        require(parent != NULL, "mutation parent");
        memmove(buf, dot + 1, strlen(dot + 1) + 1);
    }
    cJSON_DeleteItemFromObjectCaseSensitive(parent, buf);
    if (value != NULL)
    {
        cJSON *v = cJSON_Parse(value);
        require(v != NULL, "mutation value json");
        cJSON_AddItemToObject(parent, buf, v);
    }
}

static tunnel_t *createFrom(cJSON *settings, node_t *node)
{
    *node = (node_t) {.type = (char *) NODE_TYPE, .next = (char *) "out", .hash_next = 1, .node_settings_json = settings};
    return CREATE(node);
}

int main(void)
{
    require(userTestRuntimeInitialize(), "user runtime initialization");
    testCaseSet("rdp_config_test");
    GSTATE.flag_initialized = true;
    GSTATE.workers_count    = 1;

    for (size_t i = 0; i < ARRAY_SIZE(kCases); ++i)
    {
        const cfg_case_t *c    = &kCases[i];
        cJSON            *root = cJSON_Parse(BASE);
        require(root != NULL, "base parses");
        applyMutation(root, c->path1, c->value1);
        applyMutation(root, c->path2, c->value2);
        node_t    node;
        tunnel_t *t = createFrom(root, &node);
        if ((t != NULL) != c->accept)
        {
            fprintf(stderr, "config case failed: %s (expected %s)\n", c->name, c->accept ? "accept" : "reject");
            require(false, "config case outcome");
        }
        if (t != NULL)
            DESTROY(t);
        cJSON_Delete(root);
    }

    /* Duplicate member names (cJSON keeps both) must be rejected. */
    {
        cJSON *root = cJSON_Parse(BASE);
        require(root != NULL, "base parses");
        cJSON_AddItemToObject(root, "wire-profile", cJSON_CreateString("dev-unvalidated-v1"));
        node_t    node;
        tunnel_t *t = createFrom(root, &node);
        require(t == NULL, "duplicate wire-profile must be rejected");
        cJSON_Delete(root);
    }
    printf("rdp_config_test passed (%zu cases)\n", ARRAY_SIZE(kCases));
    return 0;
}
