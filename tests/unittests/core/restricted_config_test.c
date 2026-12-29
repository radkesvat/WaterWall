/*
 * Covers: restricted config and node-file byte boundaries in both input modes.
 * Cases: testReads, testNodeFileBytes, testVariableNumbers
 * CTest: waterwall.restricted_config_unit
 */
#include "node_builder/config_policy.h"

#include "test_assert.h"

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)
#include "node_builder/node_library.h"
/* Exercise the checked arithmetic without attempting a SIZE_MAX allocation. */
#include "node_builder/config_file.c"

static char diagnostic[2048];

static void captureDiagnostic(int level, const char *bytes, int length)
{
    discard      level;
    const size_t count = length > 0 ? min((size_t) length, sizeof(diagnostic) - 1) : 0;
    memoryCopy(diagnostic, bytes, count);
    diagnostic[count] = '\0';
}

#ifdef WW_TEST_WRAP_DLOPEN
static unsigned int loader_calls;
void               *__wrap_dlopen(const char *path, int flags);
void               *__wrap_dlopen(const char *path, int flags)
{
    discard path;
    discard flags;
    ++loader_calls;
    return NULL;
}
#endif


static void expectParse(const char *text, bool valid)
{
    cJSON *json = configPolicyParse(text, strlen(text));
    require((json != NULL) == valid, text);
    cJSON_Delete(json);
}

static void testReads(size_t limit)
{
    for (int delta = -1; delta <= 1; ++delta)
    {
        size_t size  = (size_t) ((int64_t) limit + delta);
        FILE  *input = tmpfile();
        require(input != NULL, "temporary read fixture");
        char block[4096];
        memset(block, ' ', sizeof(block));
        size_t remaining = size;
        while (remaining != 0)
        {
            size_t count = min(remaining, sizeof(block));
            require(fwrite(block, 1, count, input) == count, "write read fixture");
            remaining -= count;
        }
        rewind(input);
        size_t length = 0;
        char  *data   = configPolicyRead(input, limit, &length);
        require((data != NULL) == (delta <= 0), "read limit boundary");
        if (data != NULL)
            require(length == size && data[length] == '\0', "read length");
        memoryFree(data);
        fclose(input);
    }
}

static void testNodeFileBytes(void)
{
    const char path[] = "node-file-bytes.json";
    // A C-string reader would accept the prefix and silently discard the rest of the file.
    const char input[] = "{\"name\":\"fixture\",\"nodes\":[{}]} //comment\0tail\n";
    require(writeFile(path, input, strlen(input)), "write valid node file");
    config_file_t *config = configfileParse(path);
    require(config != NULL, "valid node file with a trailing comment");
    configfileDestroy(config);

    require(writeFile(path, input, sizeof(input) - 1), "write node file with embedded NUL");
    require(configfileParse(path) == NULL, "raw NUL in a node file comment must reject the file");
    require(remove(path) == 0, "remove node file");
}

static void testVariableNumbers(void)
{
    const char path[] = "node-variable-numbers.json";
    const char input[] =
        "{\"name\":\"fixture\",\"variables\":{"
        "\"port\" : 443.0, \"weight\" : 1e2, \"settings\" : {\"label\":\"a\\\" } \\u0024p$\", \"addresses\":["
        "{\"address\":\"example.test\",\"port\":1e2,\"weight\":1.0}, // keep both floating tokens\n"
        "{\"address\":\"example.test\",\"port\":65535,\"weight\":4294967295}]}},"
        "\"nodes\":[{\"port\":$port$,\"weight\":$weight$,\"settings\":$settings$}]}";
    require(writeFile(path, input, sizeof(input) - 1), "write numeric variables");
    config_file_t *config = configfileParse(path);
    require(remove(path) == 0, "remove numeric variables file");
    require(config != NULL, "load numeric variables");

    const cJSON *node      = cJSON_GetArrayItem(config->nodes, 0);
    const cJSON *settings  = cJSON_GetObjectItemCaseSensitive(node, "settings");
    const cJSON *addresses = cJSON_GetObjectItemCaseSensitive(settings, "addresses");
    const cJSON *first     = cJSON_GetArrayItem(addresses, 0);
    const cJSON *last      = cJSON_GetArrayItem(addresses, 1);
    const cJSON *label     = cJSON_GetObjectItemCaseSensitive(settings, "label");
    require(cJSON_IsString(label) && strcmp(label->valuestring, "a\" } $p$") == 0,
            "substitution changed escapes or expanded a quoted placeholder");
    require(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(node, "port")) == 443.0 &&
                cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(first, "weight")) == 1.0,
            "substitution changed numeric values");
    int64_t value;
    require(jsonGetObjectIntegerInRange(node, "port", 1, UINT16_MAX, &value) == kJsonValueInvalid &&
                jsonGetObjectIntegerInRange(node, "weight", 1, UINT32_MAX, &value) == kJsonValueInvalid,
            "scalar substitution turned a decimal or exponent into an integer");
    require(jsonGetObjectIntegerInRange(first, "port", 1, UINT16_MAX, &value) == kJsonValueInvalid &&
                jsonGetObjectIntegerInRange(first, "weight", 1, UINT32_MAX, &value) == kJsonValueInvalid,
            "nested substitution turned a decimal or exponent into an integer");
    require(jsonGetObjectIntegerInRange(last, "port", 1, UINT16_MAX, &value) == kJsonValuePresent &&
                value == UINT16_MAX &&
                jsonGetObjectIntegerInRange(last, "weight", 1, UINT32_MAX, &value) == kJsonValuePresent &&
                value == UINT32_MAX,
            "nested substitution changed a valid integer");
    configfileDestroy(config);
}

int main(int argc, char **argv)
{
    testCaseSet("restricted_config_test");
    initWLibc();
    logger_t *logger = createInternalLogger(NULL, true);
    require(logger != NULL, "create configuration diagnostic logger");
    if (argc == 2 && strcmp(argv[1], "--parse-json") == 0)
    {
        size_t size   = 0;
        char  *input  = configPolicyRead(stdin, WW_HOST_NODE_JSON_LIMIT, &size);
        cJSON *parsed = input != NULL ? configPolicyParse(input, size) : NULL;
        bool   valid  = parsed != NULL;
        cJSON_Delete(parsed);
        memoryFree(input);
        internaloggerDestroy();
        return valid ? 0 : 1;
    }
    char  *buffer = memoryAllocate(1);
    size_t length = SIZE_MAX - 2, capacity = 1;
    logger_handler original_handler = loggerGetHandle(logger);
    loggerSetHandler(logger, captureDiagnostic);
    require(! appendJsonChunk(&buffer, &length, &capacity, "ab", 2), "overflow rejected before copy");
    require(length == SIZE_MAX - 2 && capacity == 1, "overflow preserves caller state");
    require(strstr(diagnostic, "refusing resolved output") && strstr(diagnostic, "current_bytes=") &&
                strstr(diagnostic, "incoming_bytes=2") && strstr(diagnostic, "limit_bytes="),
            "resolved output diagnostic omitted its action, attempted bytes or bound");
    loggerSetHandler(logger, original_handler);
    memoryFree(buffer);

#ifdef WW_TEST_WRAP_DLOPEN
    nodelibrarySetSearchPath("configured-untrusted-path");
    require(setenv("WW_LIBS_PATH", "environment-untrusted-path", 1) == 0, "library environment");
    require(nodelibraryLoadByTypeHash(43).hash_type == 0 && loader_calls != 0, "ordinary CLI reaches loader");
    loader_calls = 0;
#endif
    testNodeFileBytes();
    testVariableNumbers();
    configPolicyRestrict();
    require(configPolicyIsRestricted(), "restricted policy enabled");
    testNodeFileBytes();
    testVariableNumbers();
    buffer   = memoryAllocate(1);
    length   = WW_HOST_NODE_JSON_LIMIT;
    capacity = 1;
    loggerSetHandler(logger, captureDiagnostic);
    require(! appendJsonChunk(&buffer, &length, &capacity, "x", 1), "restricted resolved output rejected");
    require(strstr(diagnostic, "current_bytes=8388608") && strstr(diagnostic, "incoming_bytes=1") &&
                strstr(diagnostic, "limit_bytes=8388608"),
            "restricted resolved output did not identify the effective byte limit");
    loggerSetHandler(logger, original_handler);
    memoryFree(buffer);
    const char *valid[] = {"{}",
                           "[]",
                           "0",
                           "-1.25e+2",
                           "true",
                           "null",
                           "\"\\\\u0000\"",
                           "{\"a\":1,\"A\":2}",
                           "{\"\\u0061\":1}",
                           "\"\\ud83d\\ude00\"",
                           "\"\xc3\xa9\"",
                           " {\"x\":[false,0.1]} \r\n"};
    for (size_t i = 0; i < ARRAY_SIZE(valid); ++i)
        expectParse(valid[i], true);
    const char *invalid[] = {"",
                             "{}secret",
                             "{\"a\":1,\"\\u0061\":2}",
                             "\"\\u0000\"",
                             "{\"\\u0000\":1}",
                             "\"\\uZZZZ\"",
                             "\"\\ud800\"",
                             "\"\\udc00\"",
                             "\"\xc0\xaf\"",
                             "\"\xed\xa0\x80\"",
                             "\"\xf4\x90\x80\x80\"",
                             "\"\xe2\x82\"",
                             "\"\x80\"",
                             "[01]",
                             "1.",
                             "1e+",
                             "[1+2]",
                             "1e9999",
                             "\v{}",
                             "\"line\nfeed\"",
                             "\xef\xbb\xbf{}",
                             "[true,]",
                             "{\"a\":0,}"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i)
        expectParse(invalid[i], false);
    const char embedded[] = "{}\0secret";
    require(! configPolicyCheckEncoding(embedded, sizeof(embedded) - 1), "embedded NUL");

    char nested[2 * (WW_HOST_JSON_DEPTH_LIMIT + 1) + 1];
    for (size_t depth = WW_HOST_JSON_DEPTH_LIMIT; depth <= WW_HOST_JSON_DEPTH_LIMIT + 1; ++depth)
    {
        memset(nested, '[', depth);
        memset(nested + depth, ']', depth);
        nested[2 * depth] = '\0';
        expectParse(nested, depth == WW_HOST_JSON_DEPTH_LIMIT);
    }
    testReads(WW_HOST_CORE_JSON_LIMIT);
    testReads(WW_HOST_NODE_JSON_LIMIT);

    const char commented[] = "{\"url\":\"https://x\",//comment\n\"x\":1}";
    char      *comments    = stripJsonLineComments(commented, sizeof(commented) - 1);
    require(comments != NULL, "comments accepted");
    expectParse(comments, true);
    memoryFree(comments);
    const char *source = "{\"variab\\u006ces\":{\"a\":\"resolved\"},\"x\":$a$,\"quoted\":\"$a$\"}";
    bool        ok;
    cJSON      *vars = parseVariablesObject(source, "fixture", &ok);
    require(ok && vars != NULL, "escaped variables key");
    char *resolved = substituteVariables(source, vars, "fixture");
    require(resolved != NULL, "substitution succeeds");
    cJSON *json = configPolicyParse(resolved, strlen(resolved));
    require(json != NULL, "resolved strict parse");
    require(strcmp(cJSON_GetObjectItemCaseSensitive(json, "x")->valuestring, "resolved") == 0, "resolved value");
    require(strcmp(cJSON_GetObjectItemCaseSensitive(json, "quoted")->valuestring, "$a$") == 0, "quoted placeholder");
    memoryFree(resolved);
    cJSON_Delete(json);
    cJSON_Delete(vars);

    char *large = memoryAllocate(WW_HOST_NODE_JSON_LIMIT + 1);
    memset(large, 'x', WW_HOST_NODE_JSON_LIMIT);
    large[WW_HOST_NODE_JSON_LIMIT] = '\0';
    buffer                         = memoryAllocate(1);
    buffer[0]                      = '\0';
    length                         = 0;
    capacity                       = 1;
    require(appendJsonChunk(&buffer, &length, &capacity, large, WW_HOST_NODE_JSON_LIMIT), "exact expansion limit");
    require(! appendJsonChunk(&buffer, &length, &capacity, "x", 1), "expansion limit plus one");
    memoryFree(buffer);
    // The original string and one copy fit. The second copy exceeds the resolved limit.
    const char prefix[] = "{\"variables\":{\"large\":\"";
    const char suffix[] = "\"},\"items\":[$large$,$large$]}";
    memoryCopy(large, prefix, sizeof(prefix) - 1);
    memoryCopy(large + sizeof(prefix) - 1 + 3 * 1024 * 1024, suffix, sizeof(suffix));
    vars = parseVariablesObject(large, "fixture", &ok);
    require(ok && vars != NULL, "large replacement");
    loggerSetHandler(logger, captureDiagnostic);
    diagnostic[0] = '\0';
    resolved      = substituteVariables(large, vars, "fixture");
    loggerSetHandler(logger, original_handler);
    require(resolved == NULL, "repeated replacement quota");
    require(strstr(diagnostic, "refusing resolved output"), "expansion failed before the quota check");
    cJSON_Delete(vars);
    memoryFree(large);

    node_t builtin = {.type = stringDuplicate("RestrictedBuiltin"), .hash_type = 42};
    nodelibraryRegister(builtin);
    require(nodelibraryLoadByTypeHash(42).hash_type == 42, "built-in preserved");
    require(nodelibraryLoadByTypeHash(43).hash_type == 0, "external node rejected");
#ifdef WW_TEST_WRAP_DLOPEN
    require(loader_calls == 0, "restricted lookup never calls dlopen across any search path");
#endif
    nodelibraryCleanup();
    internaloggerDestroy();
    puts("restricted config tests passed");
    return 0;
}
