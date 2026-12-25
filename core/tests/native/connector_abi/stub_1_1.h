/* A made-up version 1.1 of connector.h, for the tests only. It grows the way section 1 says a minor
 * version grows, and what it adds is a second entry: a few functions at the end of the host's table, a
 * few callbacks at the end of the plugin's, two structs of its own, one more member in wh_info and in a
 * struct of the plugin's, one more flag. The names are made up; nothing here is a plan. */
#ifndef WH_CONNECTOR_ABI_STUB_1_1_H
#define WH_CONNECTOR_ABI_STUB_1_1_H

#include "wirehawk/connector.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef uint64_t stub_http; /* a third kind of handle */

typedef struct stub_http_request { /* a struct the plugin makes, new in "1.1" */
  uint32_t size;
  uint32_t flags; /* 0 */
  uint64_t user;
  wh_span target;
} stub_http_request;
typedef struct stub_http_response { /* a struct the host makes, new in "1.1" */
  uint32_t size;
  int32_t status;
} stub_http_response;

typedef struct stub_plugin_1_1 {
  wh_connector_plugin v1_0;
  void (*on_http_response)(void* ctx, stub_http ex, uint64_t user, const stub_http_response* head) WH_NOEXCEPT;
  void (*on_http_reset)(void* ctx, stub_http ex, uint64_t user, int why) WH_NOEXCEPT;
} stub_plugin_1_1;
typedef struct stub_host_1_1 {
  wh_connector_host v1_0;
  int (*http_open)(wh_att* att, const stub_http_request* head, stub_http* out) WH_NOEXCEPT;
  int (*http_close)(wh_att* att, stub_http ex) WH_NOEXCEPT;
} stub_host_1_1;
typedef struct stub_tcp_connect_1_1 { /* a 1.0 struct of the plugin's, grown */
  wh_tcp_connect v1_0;
  uint64_t tls; /* 0 is the default: plain TCP */
} stub_tcp_connect_1_1;
typedef struct stub_info_1_1 { /* the struct the host fills, grown */
  wh_info v1_0;
  uint64_t http_body_window;
} stub_info_1_1;
#define STUB_CONN_FLAG_1_1 0x1u /* wh_conn_open.flags */

#ifdef __cplusplus
}
#endif
#endif
