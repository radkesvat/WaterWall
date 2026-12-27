#pragma once

#include "MuxCommon/mux_settings.h"

/* Both constructor suites parse the original JSON so duplicate keys, numeric
 * spellings and decoded NUL markers reach the real configuration readers.
 * A zero expected flow-control value means that construction must fail. */
typedef struct mux_selector_case_s
{
    const char *json;
    uint8_t     flow_control;
    uint8_t     source;
    bool        adaptive;
} mux_selector_case_t;

static const mux_selector_case_t muxSelectorCases[] = {
    {"{}", kMuxReactive, kMuxSelectorDefault, false},
    {"{\"parent-buffer-limit\":0}", kMuxReactive, kMuxSelectorDefault, false},
    {"{\"child-buffer-resume-threshold\":0}", kMuxReactive, kMuxSelectorDefault, false},
    {"{\"child-buffer-resume-threshold\":2147483647}", kMuxReactive, kMuxSelectorDefault, false},
    {.json = "{\"child-buffer-resume-threshold\":-1}"},
    {.json = "{\"child-buffer-resume-threshold\":0.5}"},
    {.json = "{\"child-buffer-resume-threshold\":2147483648}"},
    {.json = "{\"child-buffer-resume-threshold\":null}"},
    {.json = "{\"child-buffer-resume-threshold\":false}"},
    {.json = "{\"flow-control\":\"credit\",\"child-buffer-resume-threshold\":0}"},
    {"{\"flow-control\":\"reactive\"}", kMuxReactive, kMuxSelectorFlow, false},
    {"{\"flow-control\":\"reactive\",\"parent-buffer-limit\":0}", kMuxReactive, kMuxSelectorFlow, false},
    {"{\"flow-control\":\"credit\"}", kMuxCredit, kMuxSelectorFlow, false},
    {"{\"flow-control\":\"\\u0063redit\"}", kMuxCredit, kMuxSelectorFlow, false},
    {"{\"flow-control\":\"credit\",\"adaptive-window\":true}", kMuxCredit, kMuxSelectorFlow, true},
    {"{\"wire-version\":1}", kMuxReactive, kMuxSelectorWire, false},
    {"{\"wire-version\":1,\"parent-buffer-limit\":0}", kMuxReactive, kMuxSelectorWire, false},
    {"{\"wire-version\":1,\"adaptive-window\":false}", kMuxReactive, kMuxSelectorWire, false},
    {"{\"wire-version\":2}", kMuxCredit, kMuxSelectorWire, false},
    {"{\"wire-version\":2,\"adaptive-window\":false}", kMuxCredit, kMuxSelectorWire, false},
    {"{\"wire-version\":2,\"adaptive-window\":true}", kMuxCredit, kMuxSelectorWire, true},
    {"{\"flow-control\":\"reactive\",\"wire-version\":1}", kMuxReactive, kMuxSelectorBoth, false},
    {"{\"wire-version\":2,\"flow-control\":\"credit\"}", kMuxCredit, kMuxSelectorBoth, false},
    {"{\"flow-control\":\"credit\",\"wire-version\":2,\"adaptive-window\":true}", kMuxCredit, kMuxSelectorBoth, true},

    {"{\"memory-budget\":9223372036854775807}", kMuxReactive, kMuxSelectorDefault, false},
    {.json = "{\"memory-budget\":0}"},
    {.json = "{\"memory-budget\":-1}"},
    {.json = "{\"memory-budget\":null}"},
    {.json = "{\"memory-budget\":true}"},
    {.json = "{\"memory-budget\":\"4294967296\"}"},
    {.json = "{\"memory-budget\":4294967296.0}"},
    {.json = "{\"memory-budget\":9223372036854775808}"},
    {.json = "{\"memory-budget\":4294967296,\"memory-budget\":4294967296}"},
    {.json = "{\"memory-budget\\u0000other\":4294967296}"},
    {.json = "{\"memory-budget\":4294967296,\"parent-buffer-limit\":0}"},

    // A valid selector cannot mask a conflicting or malformed companion.
    {.json = "{\"flow-control\":\"credit\",\"wire-version\":1}"},
    {.json = "{\"wire-version\":2,\"flow-control\":\"reactive\"}"},
    {.json = "{\"flow-control\":null,\"wire-version\":1}"},
    {.json = "{\"flow-control\":\"credit\",\"wire-version\":null}"},
    {.json = "{\"flow-control\":\"credit\",\"wire-version\":2.0}"},
    {.json = "{\"wire-version\":2,\"flow-control\":\"adaptive\"}"},
    {.json = "{\"flow-control\":null}"},
    {.json = "{\"flow-control\":2}"},
    {.json = "{\"flow-control\":true}"},
    {.json = "{\"flow-control\":{}}"},
    {.json = "{\"flow-control\":[\"credit\"]}"},
    {.json = "{\"flow-control\":\"\"}"},
    {.json = "{\"flow-control\":\"Credit\"}"},
    {.json = "{\"flow-control\":\"reactive \"}"},
    {.json = "{\"flow-control\":\"credit\\u0000reactive\"}"},
    {.json = "{\"flow-control\":\"reactive\\u0000\"}"},
    {.json = "{\"flow-control\":\"credit\xff\"}"},
    {.json = "{\"flow-control\\u0000other\":\"credit\"}"},
    {.json = "{\"wire-version\\u0000other\":2}"},
    {.json = "{\"wire-version\":null}"},
    {.json = "{\"wire-version\":0}"},
    {.json = "{\"wire-version\":3}"},
    {.json = "{\"wire-version\":2.0}"},
    {.json = "{\"wire-version\":2e0}"},
    {.json = "{\"wire-version\":true}"},
    {.json = "{\"wire-version\":\"2\"}"},

    // The configuration must have one unambiguous value for each key.
    {.json = "{\"flow-control\":\"reactive\",\"flow-control\":\"credit\"}"},
    {.json = "{\"flow-control\":\"credit\",\"flow\\u002dcontrol\":\"credit\"}"},
    {.json = "{\"wire-version\":1,\"wire-version\":2}"},
    {.json = "{\"wire-version\":2,\"wire-version\":2}"},

    {.json = "{\"flow-control\":\"credit\",\"adaptive-window\":true,\"adaptive-window\":false}"},
    {.json = "{\"flow-control\":\"credit\",\"adaptive-window\\u0000other\":true}"},

    // Selecting Credit Mux activates its existing limits and window policy.
    {.json = "{\"flow-control\":\"credit\",\"parent-buffer-limit\":0}"},
    {.json = "{\"flow-control\":\"credit\",\"child-buffer-limit\":1048576}"},
    {.json = "{\"wire-version\":2,\"child-buffer-limit\":\"large\"}"},
    {.json = "{\"wire-version\":2,\"child-buffer-limit\":1048576}"},
    {.json = "{\"wire-version\":2,\"parent-buffer-limit\":0}"},
    {.json = "{\"wire-version\":2,\"parent-buffer-limit\":\"512\"}"},
    {.json = "{\"wire-version\":2,\"max-children\":2147483647}"},
    {.json = "{\"adaptive-window\":true}"},
    {.json = "{\"flow-control\":\"reactive\",\"adaptive-window\":true}"},
    {.json = "{\"wire-version\":2,\"adaptive-window\":\"true\"}"},
    {.json = "{\"wire-version\":2,\"adaptive-window\":1}"},
    {.json = "{\"wire-version\":2,\"adaptive-window\":null}"},
};
