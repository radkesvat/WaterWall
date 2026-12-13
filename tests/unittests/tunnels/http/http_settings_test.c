/*
 * Exercise the real HttpClient and HttpServer constructors and rollback paths.
 * Cover response methods, split roles, status codes and client port bounds.
 * Wire and handshake bytes are covered by the separate transport fixtures.
 * CTest: waterwall.http_settings_unit
 */
#include "HttpClient/interface.h"
#include "HttpServer/interface.h"

#include "test_assert.h"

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
    node_t client = nodeHttpClientGet();
    node_t server = nodeHttpServerGet();
    checkMethods(&client);
    checkMethods(&server);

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

    checkSettings(&client, "{\"host\":\"example.test\",\"port\":0}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":1}", true);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":65535}", true);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":65536}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":443.5}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":\"443\"}", false);
    checkSettings(&client, "{\"host\":\"example.test\",\"port\":443,\"port\\u0000extra\":0}", false);

    memoryFree(client.type);
    memoryFree(server.type);
    return 0;
}
