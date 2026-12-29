/* The stub plugin (stub_api.h). STUB_MINOR is 0 (built against the frozen 1.0 header) or 1 (stub_1_1.h).
 * Its state is one object per attachment, as a real plugin's is. Compiles as C and as C++. */
#include <stdlib.h>
#include <string.h>

#ifndef STUB_MINOR
#error "define STUB_MINOR"
#endif
#if STUB_MINOR >= 1
#include "stub_1_1.h"
#else
#include "wirehawk/connector.h"
#endif
#include "stub_api.h"

typedef struct plugin {
  const wh_connector_host* host;
  wh_att* att;
  int released;
  int seen[16];
} plugin;

/* Every callback counts what comes after on_end(): nothing may. */
static plugin* enter(void* ctx) {
  plugin* p = (plugin*)ctx;
  if (p->seen[STUB_PLUGIN_ENDED]) ++p->seen[STUB_PLUGIN_AFTER_END];
  return p;
}

static void on_start(void* ctx, wh_att* att) WH_NOEXCEPT {
  plugin* p = enter(ctx);
  if (att == p->att) ++p->seen[STUB_PLUGIN_STARTED];
}
static void on_end(void* ctx, int reason) WH_NOEXCEPT {
  plugin* p = enter(ctx);
  ++p->seen[STUB_PLUGIN_ENDED];
  p->seen[STUB_PLUGIN_END_REASON] = reason;
}
static void on_tcp_connected(void* ctx, wh_sock sock, uint64_t user, int error, int detail) WH_NOEXCEPT {
  (void)enter(ctx), (void)sock, (void)user, (void)error, (void)detail;
}
static void on_tcp_read(void* ctx, wh_sock sock, uint64_t user, uint8_t* data, size_t size) WH_NOEXCEPT {
  (void)enter(ctx), (void)sock, (void)user, (void)data, (void)size;
}
static void on_tcp_written(void* ctx, wh_sock sock, uint64_t user, int error) WH_NOEXCEPT {
  (void)enter(ctx), (void)sock, (void)user, (void)error;
}
static void on_tcp_closed(void* ctx, wh_sock sock, uint64_t user, int error, int detail) WH_NOEXCEPT {
  (void)enter(ctx), (void)sock, (void)user, (void)error, (void)detail;
}
static void on_conn_output(void* ctx, wh_conn conn, uint64_t user, const uint8_t* data, size_t size) WH_NOEXCEPT {
  (void)enter(ctx), (void)conn, (void)user, (void)data, (void)size;
}
static void on_conn_input_wanted(void* ctx, wh_conn conn, uint64_t user, int wanted) WH_NOEXCEPT {
  (void)enter(ctx), (void)conn, (void)user, (void)wanted;
}
static void on_conn_closed(void* ctx, wh_conn conn, uint64_t user, int reset) WH_NOEXCEPT {
  (void)enter(ctx), (void)conn, (void)user, (void)reset;
}
#if STUB_MINOR >= 1
static void on_http_response(void* ctx, stub_http ex, uint64_t user, const stub_http_response* head) WH_NOEXCEPT {
  plugin* p = enter(ctx);
  if (user == 42 && head->size >= sizeof(*head)) p->seen[STUB_PLUGIN_HTTP_STATUS] = head->status;
  /* The plugin owes the close, as for a connection. */
  ((const stub_host_1_1*)p->host)->http_close(p->att, ex);
}
static void on_http_reset(void* ctx, stub_http ex, uint64_t user, int why) WH_NOEXCEPT {
  plugin* p = enter(ctx);
  (void)ex, (void)user, (void)why;
  ++p->seen[STUB_PLUGIN_HTTP_RESETS];
}
#endif

void* stub_plugin_new(void) { return calloc(1, sizeof(plugin)); }
void stub_plugin_free(void* handle) { free(handle); }
void* stub_plugin_att(void* handle) { return ((plugin*)handle)->att; }
int stub_plugin_get(void* handle, int which) { return ((plugin*)handle)->seen[which]; }

int stub_plugin_attach(void* handle, const void* capsule_pointer, int min_host_minor) {
  plugin* p = (plugin*)handle;
  const wh_connector_ref* ref = (const wh_connector_ref*)capsule_pointer;
#if STUB_MINOR >= 1
  stub_plugin_1_1 table;
  wh_connector_plugin* t = &table.v1_0;
#else
  wh_connector_plugin table;
  wh_connector_plugin* t = &table;
#endif
  wh_attach args;

  /* The checks every plugin makes before it calls anything. */
  if (!ref || ref->size < WH_CONNECTOR_REF_SIZE_1_0 || !ref->host) return WH_E_VERSION;
  if (ref->host->size < WH_CONNECTOR_HOST_SIZE_1_0 || ref->host->major != WH_CONNECTOR_MAJOR) return WH_E_VERSION;
  p->host = ref->host;

  memset(&table, 0, sizeof(table)); /* on the stack: the host copies it during attach() */
  t->size = (uint32_t)sizeof(table);
  t->major = WH_CONNECTOR_MAJOR;
  t->minor = STUB_MINOR;
  t->on_start = on_start;
  t->on_end = on_end;
  t->on_tcp_connected = on_tcp_connected;
  t->on_tcp_read = on_tcp_read;
  t->on_tcp_written = on_tcp_written;
  t->on_tcp_closed = on_tcp_closed;
  t->on_conn_output = on_conn_output;
  t->on_conn_input_wanted = on_conn_input_wanted;
  t->on_conn_closed = on_conn_closed;
#if STUB_MINOR >= 1
  table.on_http_response = on_http_response;
  table.on_http_reset = on_http_reset;
#endif

  memset(&args, 0, sizeof(args));
  args.size = (uint32_t)sizeof(args);
  args.min_host_minor = (uint16_t)min_host_minor;
  args.plugin = t;
  args.ctx = p;
  args.name.data = "stub";
  args.name.size = 4;
  return p->host->attach(ref->listener, &args, &p->att); /* `out` points into the context */
}

int stub_plugin_http(void* handle) {
  plugin* p = (plugin*)handle;
#if STUB_MINOR >= 1
  const stub_host_1_1* host11 = (const stub_host_1_1*)p->host;
  stub_http_request head;
  stub_http ex = 0;
  /* How a plugin sees that an entry of a later version is missing: the host's version, and whether its
   * table holds the functions. Then it goes without, as here, or it asked for the version in attach(). */
  if (p->host->minor < 1 || !WH_HAS(stub_host_1_1, p->host, http_close) || !host11->http_open) return -1;
  memset(&head, 0, sizeof(head));
  head.size = (uint32_t)sizeof(head);
  head.user = 42;
  head.target.data = "/";
  head.target.size = 1;
  return host11->http_open(p->att, &head, &ex);
#else
  (void)p;
  return -1;
#endif
}

int stub_plugin_connect(void* handle, int want_tls) {
  plugin* p = (plugin*)handle;
#if STUB_MINOR >= 1
  stub_tcp_connect_1_1 c;
  wh_tcp_connect* c10 = &c.v1_0;
#else
  wh_tcp_connect c;
  wh_tcp_connect* c10 = &c;
#endif
  wh_sock sock = 0;
  memset(&c, 0, sizeof(c));
  c10->size = (uint32_t)sizeof(c);
  c10->timeout_ms = 1000;
  c10->host.data = "127.0.0.1"; /* no lookup; whether something listens there is all the same here */
  c10->host.size = 9;
  c10->port = 443;
#if STUB_MINOR >= 1
  if (want_tls) c.tls = 1;
#else
  (void)want_tls;
#endif
  return p->host->tcp_connect(p->att, c10, &sock);
}

int stub_plugin_conn_open(void* handle, int want_flag) {
  plugin* p = (plugin*)handle;
  wh_conn_open c;
  wh_conn conn = 0;
  memset(&c, 0, sizeof(c));
  c.size = (uint32_t)sizeof(c);
  c.remote.family = WH_IPV4;
  c.remote.bytes[0] = 192;
  c.remote.bytes[3] = 7;
#if STUB_MINOR >= 1
  if (want_flag) c.flags |= STUB_CONN_FLAG_1_1;
#else
  (void)want_flag;
#endif
  return p->host->conn_open(p->att, &c, &conn);
}

int stub_plugin_info(void* handle) {
  plugin* p = (plugin*)handle;
#if STUB_MINOR >= 1
  stub_info_1_1 info;
  wh_info* i = &info.v1_0;
#else
  wh_info info;
  wh_info* i = &info;
#endif
  int rc;
  memset(&info, 0xff, sizeof(info));
  i->size = (uint32_t)sizeof(info);
  rc = p->host->info(p->att, i);
  if (rc != WH_OK) return rc;
  p->seen[STUB_PLUGIN_INFO_SIZE] = (int)i->size;
  p->seen[STUB_PLUGIN_INFO_IOV] = (int)i->iov_max;
  p->seen[STUB_PLUGIN_INFO_EXTRA] = -2;
#if STUB_MINOR >= 1
  p->seen[STUB_PLUGIN_INFO_EXTRA] =
      WH_HAS(stub_info_1_1, i, http_body_window) ? (int)(info.http_body_window / 1024) : -1;
#endif
  return WH_OK;
}

int stub_plugin_detach(void* handle) {
  plugin* p = (plugin*)handle;
  return p->host->detach(p->att);
}

void stub_plugin_release(void* handle) {
  plugin* p = (plugin*)handle;
  if (!p->att || p->released) return;
  p->released = 1;
  p->host->release(p->att);
}
