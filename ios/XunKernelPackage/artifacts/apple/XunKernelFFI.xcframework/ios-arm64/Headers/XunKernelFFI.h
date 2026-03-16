#ifndef XUN_KERNEL_FFI_H
#define XUN_KERNEL_FFI_H

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#define XUN_KERNEL_OK 0

#define XUN_KERNEL_ERROR_INVALID_ARGUMENT -1

#define XUN_KERNEL_ERROR_INVALID_STATE -2

#define XUN_KERNEL_ERROR_CONFIG -3

#define XUN_KERNEL_ERROR_INTERNAL -4

#define XUN_KERNEL_ERROR_UNSUPPORTED -5

typedef struct xun_kernel_handle_t xun_kernel_handle_t;

typedef struct xun_listener_config_t {
  const char *socks_addr;
  const char *metrics_addr;
  const char *dns_addr;
  const char *packet_addr;
} xun_listener_config_t;

typedef struct xun_tun_config_t {
  bool enabled;
  const char *name;
  const char *host_mode;
} xun_tun_config_t;

typedef struct xun_proxy_node_config_t {
  const char *protocol_name;
  const char *server;
  uint16_t port;
  const char *password;
  const char *cipher;
  const char *sni;
  bool skip_cert_verify;
} xun_proxy_node_config_t;

typedef struct xun_upstream_config_t {
  const char *mode;
  const char *address;
  const struct xun_proxy_node_config_t *node;
} xun_upstream_config_t;

typedef struct xun_optional_bool_t {
  bool is_some;
  bool value;
} xun_optional_bool_t;

typedef struct xun_dns_server_config_t {
  const char *tag;
  const char *kind;
  const char *address;
  const char *connect_address;
  const char *detour;
  struct xun_optional_bool_t ipv6;
  struct xun_optional_bool_t skip_cert_verify;
  const char *sni;
} xun_dns_server_config_t;

typedef struct xun_optional_u64_t {
  bool is_some;
  uint64_t value;
} xun_optional_u64_t;

typedef struct xun_dns_policy_config_t {
  bool cache;
  struct xun_optional_u64_t cache_ttl_seconds;
  bool prefer_ipv6;
  bool prefer_system_resolvers;
  bool skip_private_resolvers_when_proxying;
  bool fallback_enabled;
  const char *const *fallback_servers;
  size_t fallback_servers_len;
} xun_dns_policy_config_t;

typedef struct xun_dns_rule_config_t {
  const char *matcher;
  const char *query_type;
  const char *server;
  const char *detour;
  struct xun_optional_bool_t disable_ipv6;
} xun_dns_rule_config_t;

typedef struct xun_dns_fake_ip_config_t {
  bool enabled;
  const char *range;
  const char *range_v6;
} xun_dns_fake_ip_config_t;

typedef struct xun_dns_config_t {
  bool enabled;
  const char *strategy;
  const char *const *bootstrap;
  size_t bootstrap_len;
  const struct xun_dns_server_config_t *servers;
  size_t servers_len;
  struct xun_dns_policy_config_t policy;
  const struct xun_dns_rule_config_t *rules;
  size_t rules_len;
  struct xun_dns_fake_ip_config_t fake_ip;
  const char *mode;
  const char *upstream;
  bool cache;
  struct xun_optional_u64_t ttl_seconds;
  const char *const *fallback_upstreams;
  size_t fallback_upstreams_len;
  bool prefer_system_resolvers;
  bool ipv6;
} xun_dns_config_t;

typedef struct xun_route_rule_t {
  const char *action;
  const char *matcher;
} xun_route_rule_t;

typedef struct xun_experiment_tags_t {
  const char *parameter_set;
  const char *workload;
  const char *execution_mode;
} xun_experiment_tags_t;

typedef struct xun_core_config_t {
  const char *service_name;
  const char *scenario_id;
  const char *target_label;
  const char *log_level;
  struct xun_listener_config_t listeners;
  struct xun_tun_config_t tun;
  struct xun_upstream_config_t upstream;
  struct xun_dns_config_t dns;
  const struct xun_route_rule_t *routes;
  size_t routes_len;
  struct xun_experiment_tags_t experiment;
} xun_core_config_t;

typedef struct xun_kernel_packet_t {
  const uint8_t *bytes;
  size_t length;
  uint32_t protocol_number;
} xun_kernel_packet_t;

typedef void (*xun_kernel_packet_callback_t)(const struct xun_kernel_packet_t*, size_t, void*);

typedef void (*xun_kernel_event_callback_t)(int32_t, const char*, void*);

struct xun_kernel_handle_t *xun_kernel_create(const struct xun_core_config_t *config);

int32_t xun_kernel_start(struct xun_kernel_handle_t *handle);

int32_t xun_kernel_stop(struct xun_kernel_handle_t *handle);

void xun_kernel_destroy(struct xun_kernel_handle_t *handle);

const char *xun_kernel_last_error_message(const struct xun_kernel_handle_t *handle);

int32_t xun_kernel_set_packet_callback(struct xun_kernel_handle_t *handle,
                                       xun_kernel_packet_callback_t _callback,
                                       void *_context);

int32_t xun_kernel_set_event_callback(struct xun_kernel_handle_t *handle,
                                      xun_kernel_event_callback_t _callback,
                                      void *_context);

int32_t xun_kernel_write_packets(struct xun_kernel_handle_t *handle,
                                 const struct xun_kernel_packet_t *_packets,
                                 size_t _count);

int32_t xun_kernel_read_packets(struct xun_kernel_handle_t *handle,
                                struct xun_kernel_packet_t *_packets,
                                size_t _capacity,
                                size_t *written_count);

#endif  /* XUN_KERNEL_FFI_H */
