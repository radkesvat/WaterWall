/*
 * Exercise HttpCommon limits once and the enabled HTTP constructors and rollback paths.
 * Cover response methods, split roles, status codes and client port bounds.
 * Wire and handshake bytes are covered by the separate transport fixtures.
 * CTest: waterwall.http_settings_unit
 */
#include "wwapi.h"

#include "HttpCommon/h2_config.h"
#include "HttpCommon/settings.h"
#ifdef WW_TEST_HTTP_CLIENT
#include "HttpClient/interface.h"
#endif
#ifdef WW_TEST_HTTP_SERVER
#include "HttpServer/interface.h"
#endif

#include "test_assert.h"

/* Keep the grammar and boundary matrix here. The production probes exercise
 * the JSON loader, both nodes' wiring and their setting-specific rejections. */
static void checkCommonLimits(void)
{
    /* Different defaults expose a swapped or ignored window argument. */
    enum
    {
        kStream     = 1048576,
        kConnection = 4194304
    };
    static const struct
    {
        const char *json;
        uint32_t    drain, data, stream;
        int32_t     connection;
    } accepted[] = {
        {"{}", 30000, 16777216, kStream, kConnection},
        {"{\"close-drain-timeout-ms\":1,\"http2-data-limit\":2097152,\"http2-stream-window\":65535,"
         "\"http2-connection-window\":65535}",
         1,
         2097152,
         65535,
         65535},
        {"{\"close-drain-timeout-ms\":86400000,\"http2-data-limit\":2147483647,\"http2-stream-window\":2147483647,"
         "\"http2-connection-window\":2147483647}",
         86400000,
         INT32_MAX,
         INT32_MAX,
         INT32_MAX},
    };
    for (size_t i = 0; i < ARRAY_SIZE(accepted); ++i)
    {
        testCaseSet(accepted[i].json);
        cJSON *settings = cJSON_Parse(accepted[i].json);
        TEST_REQUIRE(TEST_FAILURE_EXIT, settings != NULL, "invalid fixture JSON");
        uint32_t    drain;
        h2_limits_t h2;
        TEST_REQUIRE(TEST_FAILURE_EXIT, httpParseDrainTimeout(settings, "HTTP", &drain), "invalid drain timeout");
        TEST_REQUIRE(
            TEST_FAILURE_EXIT, h2ParseLimits(settings, "HTTP", &h2, kStream, kConnection), "invalid HTTP/2 limits");
        TEST_EQUAL_UINT(TEST_FAILURE_EXIT, drain, accepted[i].drain, "drain timeout");
        TEST_EQUAL_UINT(TEST_FAILURE_EXIT, h2.data_limit, accepted[i].data, "data limit");
        TEST_EQUAL_UINT(TEST_FAILURE_EXIT, h2.stream_window, accepted[i].stream, "stream window");
        TEST_EQUAL_INT(TEST_FAILURE_EXIT, h2.connection_window, accepted[i].connection, "connection window");
        cJSON_Delete(settings);
    }

    static const char *const rejected[] = {
        "{\"close-drain-timeout-ms\":null}",
        "{\"close-drain-timeout-ms\":false}",
        "{\"close-drain-timeout-ms\":true}",
        "{\"close-drain-timeout-ms\":\"1000\"}",
        "{\"close-drain-timeout-ms\":[]}",
        "{\"close-drain-timeout-ms\":{}}",
        "{\"close-drain-timeout-ms\":0}",
        "{\"close-drain-timeout-ms\":-1}",
        "{\"close-drain-timeout-ms\":1.5}",
        "{\"close-drain-timeout-ms\":86400001}",
        "{\"close-drain-timeout-ms\":1e20}",
        "{\"http2-data-limit\":null}",
        "{\"http2-data-limit\":true}",
        "{\"http2-data-limit\":\"16777216\"}",
        "{\"http2-data-limit\":2097151}",
        "{\"http2-data-limit\":2097152.5}",
        "{\"http2-data-limit\":2147483648}",
        "{\"http2-stream-window\":null}",
        "{\"http2-stream-window\":true}",
        "{\"http2-stream-window\":\"65535\"}",
        "{\"http2-stream-window\":65534}",
        "{\"http2-stream-window\":65535.5}",
        "{\"http2-stream-window\":2147483648}",
        "{\"http2-connection-window\":null}",
        "{\"http2-connection-window\":true}",
        "{\"http2-connection-window\":\"65535\"}",
        "{\"http2-connection-window\":65534}",
        "{\"http2-connection-window\":65535.5}",
        "{\"http2-connection-window\":2147483648}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(rejected); ++i)
    {
        testCaseSet(rejected[i]);
        cJSON *settings = cJSON_Parse(rejected[i]);
        TEST_REQUIRE(TEST_FAILURE_EXIT, settings != NULL, "invalid fixture JSON");
        uint32_t    drain;
        h2_limits_t h2;
        if (cJSON_HasObjectItem(settings, "close-drain-timeout-ms"))
            TEST_REQUIRE(TEST_FAILURE_EXIT,
                         ! httpParseDrainTimeout(settings, "HTTP", &drain),
                         "accepted malformed drain timeout");
        else
            TEST_REQUIRE(TEST_FAILURE_EXIT,
                         ! h2ParseLimits(settings, "HTTP", &h2, kStream, kConnection),
                         "accepted malformed HTTP/2 limit");
        cJSON_Delete(settings);
    }
}

static void checkVersions(void)
{
    static const struct
    {
        const char         *json;
        http_version_mode_t mode;
    } accepted[] = {
        {"{}", kHttpVersionModeBoth},
        {"{\"http-version\":1}", kHttpVersionModeHttp1},
        {"{\"http-version\":1.1}", kHttpVersionModeHttp1},
        {"{\"http-version\":2}", kHttpVersionModeHttp2},
        {"{\"http-version\":2.0}", kHttpVersionModeHttp2},
        {"{\"http-version\":\"http1.1\"}", kHttpVersionModeHttp1},
        {"{\"http-version\":\"h2\"}", kHttpVersionModeHttp2},
        {"{\"http-version\":\"auto\"}", kHttpVersionModeBoth},
    };
    for (size_t i = 0; i < ARRAY_SIZE(accepted); ++i)
    {
        testCaseSet(accepted[i].json);
        cJSON *settings = cJSON_Parse(accepted[i].json);
        TEST_REQUIRE(TEST_FAILURE_EXIT, settings != NULL, "invalid fixture JSON");
        http_version_mode_t mode;
        TEST_REQUIRE(TEST_FAILURE_EXIT,
                     httpParseVersion(settings, "HTTP", kHttpVersionModeBoth, &mode) && mode == accepted[i].mode,
                     "wrong HTTP version");
        cJSON_Delete(settings);
    }

    static const char *const rejected[] = {
        "{\"http-version\":1.5}",
        "{\"http-version\":2.5}",
        "{\"http-version\":3}",
        "{\"http-version\":true}",
        "{\"http-version\":null}",
        "{\"http-version\":[]}",
        "{\"http-version\":{}}",
    };
    for (size_t i = 0; i < ARRAY_SIZE(rejected); ++i)
    {
        testCaseSet(rejected[i]);
        cJSON *settings = cJSON_Parse(rejected[i]);
        TEST_REQUIRE(TEST_FAILURE_EXIT, settings != NULL, "invalid fixture JSON");
        http_version_mode_t mode;
        TEST_REQUIRE(TEST_FAILURE_EXIT,
                     ! httpParseVersion(settings, "HTTP", kHttpVersionModeBoth, &mode),
                     "accepted unsupported HTTP version");
        cJSON_Delete(settings);
    }
}

static void checkSettings(node_t *node, const char *json, bool valid)
{
    testCaseSet(json);
    node->node_settings_json = cJSON_Parse(json);
    TEST_REQUIRE(TEST_FAILURE_EXIT, node->node_settings_json != NULL, "invalid fixture JSON");
    tunnel_t *t = node->createHandle(node);
    TEST_REQUIRE(TEST_FAILURE_EXIT, (t != NULL) == valid, node->type);
    if (t != NULL)
        t->onDestroy(t, wwLifecycleStartupRollback());
    cJSON_Delete(node->node_settings_json);
    node->node_settings_json = NULL;
}

static void checkMethods(node_t *node)
{
    checkSettings(node, "{\"host\":\"example.test\",\"method\":\"POST\"}", true);
    checkSettings(node, "{\"host\":\"example.test\",\"http-version\":1,\"method\":\"CONNECT\"}", true);
    checkSettings(node, "{\"host\":\"example.test\",\"http-version\":2,\"method\":\"CONNECT\"}", false);
    checkSettings(node, "{\"host\":\"example.test\",\"http-version\":\"both\",\"method\":\"CONNECT\"}", false);
    checkSettings(node,
                  "{\"host\":\"example.test\",\"http-version\":\"both\",\"upgrade\":false,"
                  "\"upgrade-protocol\":\"raw\",\"method\":\"CONNECT\"}",
                  false);
    checkSettings(
        node, "{\"host\":\"example.test\",\"http-version\":2,\"websocket\":true,\"method\":\"CONNECT\"}", true);

    checkSettings(node, "{\"host\":\"example.test\",\"http-version\":1,\"method\":\"HEAD\"}", false);
    checkSettings(node, "{\"host\":\"example.test\",\"http-version\":2,\"method\":\"HEAD\"}", false);
    checkSettings(node, "{\"host\":\"example.test\",\"http-version\":\"both\",\"method\":\"HEAD\"}", false);
    checkSettings(node,
                  "{\"host\":\"example.test\",\"http-version\":\"both\",\"upgrade-protocol\":\"raw\","
                  "\"method\":\"HEAD\"}",
                  false);
    checkSettings(node, "{\"host\":\"example.test\",\"websocket\":true,\"method\":\"HEAD\"}", true);

    checkSettings(node,
                  "{\"host\":\"example.test\",\"http-version\":1,\"http1-mode\":\"split\","
                  "\"split\":{\"upload-method\":\"HEAD\",\"download-method\":\"GET\"}}",
                  true);
    checkSettings(node,
                  "{\"host\":\"example.test\",\"http-version\":1,\"http1-mode\":\"split\","
                  "\"split\":{\"download-method\":\"HEAD\"}}",
                  false);
    checkSettings(node,
                  "{\"host\":\"example.test\",\"http-version\":1,\"http1-mode\":\"split\","
                  "\"split\":{\"download\":{\"method\":\"HEAD\"}}}",
                  false);
}

int main(void)
{
    checkCommonLimits();
    checkVersions();
    /* A custom upgrade keeps the client on HTTP/1. The server still accepts direct HTTP/2. */
    const char *raw_connect = "{\"host\":\"example.test\",\"http-version\":\"both\",\"upgrade-protocol\":\"raw\","
                              "\"method\":\"CONNECT\"}";
#ifdef WW_TEST_HTTP_SERVER
    node_t server = nodeHttpServerGet();
    checkMethods(&server);
    checkSettings(&server, raw_connect, false);

    checkSettings(&server, "{\"status\":100}", false);
    checkSettings(&server, "{\"status\":101}", false);
    checkSettings(&server, "{\"status\":199}", false);
    checkSettings(&server, "{\"status\":200}", true);
    checkSettings(&server, "{\"http-version\":1,\"status\":204}", false);
    checkSettings(&server, "{\"http-version\":2,\"status\":205}", false);
    checkSettings(&server, "{\"http-version\":1,\"http1-mode\":\"split\",\"status\":304}", false);
    checkSettings(&server, "{\"status\":599}", true);
    checkSettings(&server, "{\"status\":600}", false);
    checkSettings(&server, "{\"status\":200.5}", false);
    checkSettings(&server, "{\"status\":\"200\"}", false);
    checkSettings(&server, "{\"status\":200,\"status\\u0000extra\":204}", false);
    checkSettings(&server, "{\"websocket\":true,\"status\":101}", true);

    memoryFree(server.type);
#endif
#ifdef WW_TEST_HTTP_CLIENT
    node_t client = nodeHttpClientGet();
    checkMethods(&client);
    checkSettings(&client, raw_connect, true);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":0}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":1}", true);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":65535}", true);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":65536}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":443.5}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":\"443\"}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":443,\"port\\u0000extra\":0}", false);

    memoryFree(client.type);
#endif
    return 0;
}
