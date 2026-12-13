#pragma once

#include "domain_pattern.h"
#include "geosite.h"

typedef enum router_field_parse_e
{
    kRouterFieldAbsent  = 0,
    kRouterFieldPresent = 1,
    kRouterFieldError   = 2
} router_field_parse_t;

typedef struct router_string_list_s
{
    char   **items;
    uint32_t count;
} router_string_list_t;

typedef struct router_geoip_code_s
{
    char code[3];
    bool negated;
} router_geoip_code_t;

typedef struct router_port_range_s
{
    uint16_t low;
    uint16_t high;
} router_port_range_t;

enum
{
    kRouterNetworkTcp    = kAddressContextTransportTcp,
    kRouterNetworkUdp    = kAddressContextTransportUdp,
    kRouterNetworkIcmp   = 1U << 2U,
    kRouterNetworkPacket = 1U << 3U
};

typedef struct router_match_ip_s
{
    ipmask_t            *ranges;
    router_geoip_code_t *geoip_codes;
    uint32_t             ranges_count;
    uint32_t             geoip_codes_count;
    bool                 present;
} router_match_ip_t;

typedef struct router_match_port_s
{
    router_port_range_t *ranges;
    uint32_t             ranges_count;
    bool                 present;
} router_match_port_t;

typedef struct router_match_network_s
{
    bool    present;
    uint8_t wanted;
} router_match_network_t;

typedef struct router_match_line_mark_s
{
    bool        present;
    line_mark_t value;
} router_match_line_mark_t;

typedef struct router_match_protocol_s
{
    bool     present;
    uint32_t wanted_flags;
} router_match_protocol_t;

typedef struct router_match_resolver_dns_s
{
    bool present;
    bool wanted;
} router_match_resolver_dns_t;

typedef struct router_match_attributes_s
{
    bool     present;
    uint32_t required_flags;
} router_match_attributes_t;

typedef struct router_match_destination_domain_s
{
    domain_pattern_t                *patterns;
    uint32_t                         patterns_count;
    router_string_list_t             geosite_names;
    router_geosite_compiled_list_t **geosite_lists;
    uint32_t                         geosite_lists_count;
    bool                             present;
} router_match_destination_domain_t;

typedef struct router_match_credential_s
{
    router_string_list_t values;
    bool                 present;
} router_match_credential_t;

enum
{
    kRouterMaxMatchers = 12
};

typedef struct router_rule_s
{
    node_t   *target_node;
    tunnel_t *target_tunnel;

    // Indices into kRouterMatchers in evaluation order. A credential pair runs once.
    uint8_t matcher_indices[kRouterMaxMatchers];
    uint8_t matcher_count;

    router_match_ip_t                 source_ips;
    router_match_port_t               source_port;
    router_match_network_t            network;
    router_match_line_mark_t          line_mark;
    router_match_protocol_t           protocol;
    router_match_resolver_dns_t       resolver_dns;
    router_match_attributes_t         attributes;
    router_match_ip_t                 destination_ip;
    router_match_destination_domain_t destination_domain;
    router_match_credential_t         username;
    router_match_credential_t         password;
    router_match_port_t               destination_port;
} router_rule_t;

bool routerStringListParse(router_string_list_t *list, const cJSON *value_json, const char *json_path);
void routerStringListDestroy(router_string_list_t *list);

router_field_parse_t routerIpConditionParse(router_match_ip_t *field, const cJSON *rule_json, const char *key,
                                            uint32_t rule_index);
void                 routerIpConditionDestroy(router_match_ip_t *field);
bool                 routerGeoipTokenHasPrefix(const char *pattern);
bool                 routerGeoipCodeParse(const char *pattern, router_geoip_code_t *out, const char *json_path);
bool                 routerAuthenticatedCredentialsMatch(const router_rule_t *rule, const line_t *line);

router_field_parse_t routerPortConditionParse(router_match_port_t *field, const cJSON *rule_json, const char *ports_key,
                                              const char *range_key, uint32_t rule_index);
bool                 routerPortConditionMatch(const router_match_port_t *field, uint16_t port);
void                 routerPortConditionDestroy(router_match_port_t *field);
