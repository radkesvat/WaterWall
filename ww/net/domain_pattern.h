#pragma once

#include "wlibc.h"

typedef enum domain_pattern_kind_e
{
    kDomainPatternExact,
    kDomainPatternSuffix,
    kDomainPatternAny
} domain_pattern_kind_t;

typedef struct domain_pattern_s
{
    char                 *value;
    uint32_t              length;
    domain_pattern_kind_t kind;
} domain_pattern_t;

// Each router validates its own syntax and decides whether to trim trailing dots.
// The compiled value owns its lowercase copy and is immutable during matching.
static inline domain_pattern_t domainPatternCompile(const char *text, uint32_t length)
{
    if (length == 1 && text[0] == '*')
        return (domain_pattern_t) {.kind = kDomainPatternAny};

    const bool suffix = length > 2 && text[0] == '*' && text[1] == '.';
    if (suffix)
    {
        // Keep the dot so that "*.example.com" cannot match "myexample.com".
        ++text;
        --length;
    }

    char *value = memoryAllocate((size_t) length + 1U);
    for (uint32_t i = 0; i < length; ++i)
        value[i] = (char) asciiLower((uint8_t) text[i]);
    value[length] = '\0';
    return (domain_pattern_t) {
        .value  = value,
        .length = length,
        .kind   = suffix ? kDomainPatternSuffix : kDomainPatternExact,
    };
}

static inline bool domainPatternMatches(const domain_pattern_t *pattern, const uint8_t *host, uint32_t host_len)
{
    switch (pattern->kind)
    {
    case kDomainPatternAny:
        return host_len != 0;
    case kDomainPatternExact:
        if (host_len != pattern->length)
            return false;
        break;
    case kDomainPatternSuffix:
        if (host_len <= pattern->length)
            return false;
        host += host_len - pattern->length;
        break;
    }

    for (uint32_t i = 0; i < pattern->length; ++i)
    {
        if (asciiLower(host[i]) != (uint8_t) pattern->value[i])
            return false;
    }
    return true;
}

static inline void domainPatternsDestroy(domain_pattern_t *patterns, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i)
        memoryFree(patterns[i].value);
    memoryFree(patterns);
}
