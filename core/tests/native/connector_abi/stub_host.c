/* The stub host (stub_api.h). STUB_MINOR is 0 (built against the frozen 1.0 header) or 1 (stub_1_1.h).
 * It follows section 1 of connector.h to the letter; the real host has to pass the same driver. */
#include <stdlib.h>
#include <string.h>

#ifndef STUB_MINOR
#error "define STUB_MINOR"
#endif
#if STUB_MINOR >= 1
#include "stub_1_1.h"
typedef stub_plugin_1_1 plugin_table;
typedef stub_host_1_1 host_table;
#define V10(table) (&(table)->v1_0)
#else
#include "wirehawk/connector.h"
typedef wh_connector_plugin plugin_table;
typedef wh_connector_host host_table;
#define V10(table) (table)
#endif
#include "stub_api.h"

/* The length of each table and struct in each version this host knows. */
#define KNOWN (STUB_MINOR + 1)
static const int own_minor = STUB_MINOR;
#if STUB_MINOR >= 1
#define LENGTHS(v0, v1) {v0, v1}
#else
#define LENGTHS(v0, v1) {v0}
#endif
static const uint32_t len_plugin[KNOWN] = LENGTHS(WH_CONNECTOR_PLUGIN_SIZE_1_0, sizeof(stub_plugin_1_1));
static const uint32_t len_attach[KNOWN] = LENGTHS(WH_ATTACH_SIZE_1_0, WH_ATTACH_SIZE_1_0);
static const uint32_t len_info[KNOWN] = LENGTHS(WH_INFO_SIZE_1_0, sizeof(stub_info_1_1));
static const uint32_t len_tcp_connect[KNOWN] = LENGTHS(WH_TCP_CONNECT_SIZE_1_0, sizeof(stub_tcp_connect_1_1));
static const uint32_t len_conn_open[KNOWN] = LENGTHS(WH_CONN_OPEN_SIZE_1_0, WH_CONN_OPEN_SIZE_1_0);
#if STUB_MINOR >= 1
/* New in 1.1: only an attachment of that version gets as far as its length. */
static const uint32_t len_http_request[KNOWN] = {sizeof(stub_http_request), sizeof(stub_http_request)};
#endif

struct wh_att {
  plugin_table plugin; /* the host's copy; what the plugin's table did not hold is null */
  void* ctx;
  int minor;          /* the version that applies: the lower of the two */
  int started;        /* on_start() was called */
  int ending;         /* 0, or the WH_END_* reason */
  int ended;          /* on_end() has returned */
  int released;       /* release() was called */
  uint64_t http;      /* the open exchange of the 1.1 entry, 0: none */
  uint64_t http_user; /* its `user` */
  int http_answered;
  wh_att* next;
};

static wh_att* all;
static int counts[8];
int stub_host_get(int which) { return counts[which]; }

/* Rule (a): `size` first, and nothing else if it is wrong. */
static int check_size(const void* theirs, const uint32_t* lengths, uint32_t* size) {
  int i;
  if (!theirs) return WH_E_INVALID;
  memcpy(size, theirs, sizeof(*size));
  if (*size < lengths[0] || *size % 8 || *size > 4096) return WH_E_INVALID; /* no length is above 4096 */
  if (*size > lengths[KNOWN - 1]) return WH_OK;                             /* of a later version */
  for (i = 0; i < KNOWN; ++i)
    if (*size == lengths[i]) return WH_OK;
  return WH_E_INVALID; /* between two lengths this host knows */
}

/* Rules (b) and (c) for a struct the plugin made, under the version `minor` that applies: copies the
 * members of that version into `own` (zeroed by the caller) and refuses a non-zero byte beyond them. */
static int take_struct(void* own, const void* theirs, const uint32_t* lengths, int minor) {
  uint32_t size, i, known = lengths[minor];
  int rc = check_size(theirs, lengths, &size);
  if (rc != WH_OK) return rc;
  for (i = known; i < size; ++i)
    if (((const unsigned char*)theirs)[i]) return WH_E_UNSUPPORTED;
  memcpy(own, theirs, size < known ? size : known);
  return WH_OK;
}

static int usable(const wh_att* att) { return att && !att->ending && !att->ended; }

static int host_attach(void* listener, const wh_attach* args, wh_att** out) WH_NOEXCEPT {
  wh_attach a;
  uint32_t size, psize;
  uint16_t major;
  int pminor;
  wh_att* att;
  int rc, minor;
  if (!listener || !out) return WH_E_INVALID;
  rc = check_size(args, len_attach, &size);
  if (rc != WH_OK) return rc;
  memcpy(&a, args, sizeof(a)); /* the 1.0 members: every version has them */
  rc = check_size(a.plugin, len_plugin, &psize);
  if (rc != WH_OK) return rc;
  major = a.plugin->major;
  pminor = a.plugin->minor;
  if (major != WH_CONNECTOR_MAJOR) return WH_E_VERSION;
  if (pminor < KNOWN && psize != len_plugin[pminor]) return WH_E_INVALID; /* not the length of its version */
  if (pminor >= KNOWN && psize < len_plugin[KNOWN - 1]) return WH_E_INVALID;
  if (a.min_host_minor > own_minor) return WH_E_VERSION;
  minor = pminor < own_minor ? pminor : own_minor;
  memset(&a, 0, sizeof(a));
  rc = take_struct(&a, args, len_attach, minor);
  if (rc != WH_OK) return rc;
  if (a.zero || a.plugin->zero || a.plugin->zero2) return WH_E_UNSUPPORTED;
  if (!a.plugin->on_start || !a.plugin->on_end) return WH_E_INVALID;
  if (a.name.size < 1 || a.name.size > 64 || !a.name.data) return WH_E_INVALID;
  att = (wh_att*)calloc(1, sizeof(*att));
  if (!att) return WH_E_NOMEM;
  /* The copy holds the members of the version that applies, and nothing a later one added. */
  memcpy(&att->plugin, a.plugin, len_plugin[minor]);
  att->ctx = a.ctx;
  att->minor = minor;
  att->next = all;
  all = att;
  *out = att; /* before anything of the plugin is called */
  ++counts[STUB_HOST_ATTACHED];
  ++counts[STUB_HOST_LIVE];
  counts[STUB_HOST_LAST_MINOR] = minor;
  return WH_OK;
}

static int host_detach(wh_att* att) WH_NOEXCEPT {
  if (!usable(att)) return WH_E_STOPPED;
  att->ending = WH_END_DETACHED;
  return WH_OK;
}

static void unlink_and_free(wh_att* att) {
  wh_att** p = &all;
  while (*p && *p != att) p = &(*p)->next;
  if (*p) *p = att->next;
  free(att);
  --counts[STUB_HOST_LIVE];
}

/* wh_att lives until release() AND on_end(). */
static void host_release(wh_att* att) WH_NOEXCEPT {
  att->released = 1;
  if (!att->ending) att->ending = WH_END_DETACHED;
  if (att->ended) unlink_and_free(att);
}

static void deliver_http(wh_att* att);

void stub_host_run(void) {
  wh_att* att = all;
  while (att) {
    wh_att* next = att->next;
    if (!att->ending && !att->started) {
      att->started = 1;
      V10(&att->plugin)->on_start(att->ctx, att);
    } else if (!att->ending && att->http && !att->http_answered) {
      deliver_http(att);
    } else if (att->ending && !att->ended) {
      V10(&att->plugin)->on_end(att->ctx, att->ending); /* without on_start() if it never started */
      att->ended = 1;
      if (att->released) unlink_and_free(att);
    }
    att = next;
  }
}

/* Rule (d). */
static int host_info(wh_att* att, wh_info* out) WH_NOEXCEPT {
#if STUB_MINOR >= 1
  stub_info_1_1 mine;
  wh_info* m = &mine.v1_0;
#else
  wh_info mine;
  wh_info* m = &mine;
#endif
  uint32_t size, n;
  int rc;
  if (!usable(att)) return WH_E_STOPPED;
  rc = check_size(out, len_info, &size);
  if (rc != WH_OK) return rc;
  memset(&mine, 0, sizeof(mine));
  m->listener_flags = WH_LISTENER_TLS;
  m->conn_input_high = 256 * 1024;
  m->conn_input_low = 64 * 1024;
  m->conn_output_max = 64 * 1024;
  m->tcp_read_max = 64 * 1024;
  m->iov_max = 64;
  m->write_timeout_ms = 30000;
#if STUB_MINOR >= 1
  mine.http_body_window = 1024 * 1024;
#endif
  n = len_info[att->minor]; /* no member of a later version than the attachment's */
  if (size < n) n = size;
  m->size = n;
  memcpy(out, &mine, n);
  return WH_OK;
}

static int host_tcp_connect(wh_att* att, const wh_tcp_connect* args, wh_sock* out) WH_NOEXCEPT {
#if STUB_MINOR >= 1
  stub_tcp_connect_1_1 a;
  const wh_tcp_connect* a10 = &a.v1_0;
#else
  wh_tcp_connect a;
  const wh_tcp_connect* a10 = &a;
#endif
  const wh_connector_plugin* p;
  int rc, tls = 0;
  if (!usable(att)) return WH_E_STOPPED;
  if (!out) return WH_E_INVALID;
  memset(&a, 0, sizeof(a));
  rc = take_struct(&a, args, len_tcp_connect, att->minor);
  if (rc != WH_OK) return rc;
  p = V10(&att->plugin);
  if (!a10->timeout_ms || !a10->host.size) return WH_E_INVALID;
  if (a10->zero[0] || a10->zero[1] || a10->zero[2]) return WH_E_UNSUPPORTED;
  if (!p->on_tcp_connected || !p->on_tcp_read || !p->on_tcp_written || !p->on_tcp_closed) return WH_E_INVALID;
#if STUB_MINOR >= 1
  tls = a.tls != 0;
#endif
  ++counts[tls ? STUB_HOST_TLS_CONNECTS : STUB_HOST_PLAIN_CONNECTS];
  *out = 1;
  return WH_OK;
}

static int host_conn_open(wh_att* att, const wh_conn_open* args, wh_conn* out) WH_NOEXCEPT {
  wh_conn_open a;
  const wh_connector_plugin* p;
  uint32_t allowed = 0;
  int rc;
  if (!usable(att)) return WH_E_STOPPED;
  if (!out) return WH_E_INVALID;
  memset(&a, 0, sizeof(a));
  rc = take_struct(&a, args, len_conn_open, att->minor);
  if (rc != WH_OK) return rc;
#if STUB_MINOR >= 1
  if (att->minor >= 1) allowed |= STUB_CONN_FLAG_1_1; /* the version that applies, not what the host knows */
#endif
  if ((a.flags & ~allowed) || a.zero || a.remote.zero) return WH_E_UNSUPPORTED;
  if (a.remote.family != WH_IPV4 && a.remote.family != WH_IPV6) return WH_E_INVALID;
  p = V10(&att->plugin);
  if (!p->on_conn_output || !p->on_conn_input_wanted || !p->on_conn_closed) return WH_E_INVALID;
  ++counts[STUB_HOST_CONN_OPENS];
  *out = 2;
  return WH_OK;
}

/* The 1.1 entry. Each function is there only for an attachment whose version has it, also if this
 * host knows more than the plugin said it does. */
#if STUB_MINOR >= 1
static uint64_t next_handle = 100;

static int host_http_open(wh_att* att, const stub_http_request* head, stub_http* out) WH_NOEXCEPT {
  stub_http_request a;
  int rc;
  if (!usable(att)) return WH_E_STOPPED;
  if (att->minor < 1) return WH_E_UNSUPPORTED;
  if (!out) return WH_E_INVALID;
  memset(&a, 0, sizeof(a));
  rc = take_struct(&a, head, len_http_request, att->minor);
  if (rc != WH_OK) return rc;
  if (a.flags) return WH_E_UNSUPPORTED;
  if (!att->plugin.on_http_response || !att->plugin.on_http_reset) return WH_E_INVALID; /* the whole group */
  if (att->http) return WH_E_LIMIT;
  att->http = ++next_handle;
  att->http_user = a.user;
  att->http_answered = 0;
  *out = att->http;
  return WH_OK; /* the response comes from the loop, never from inside this call */
}

static int host_http_close(wh_att* att, stub_http ex) WH_NOEXCEPT {
  if (!usable(att)) return WH_E_STOPPED;
  if (att->minor < 1) return WH_E_UNSUPPORTED;
  if (!ex || att->http != ex) return WH_E_STALE;
  att->http = 0;
  return WH_OK;
}

static void deliver_http(wh_att* att) {
  stub_http_response head;
  head.size = (uint32_t)sizeof(head);
  head.status = 204;
  att->http_answered = 1;
  ++counts[STUB_HOST_HTTP_CALLS];
  att->plugin.on_http_response(att->ctx, att->http, att->http_user, &head);
}
#else
static void deliver_http(wh_att* att) { (void)att; }
#endif

static host_table table;
static wh_connector_ref ref;
static int a_listener;

const void* stub_host_ref(void) {
  wh_connector_host* t = V10(&table);
  memset(&table, 0, sizeof(table));
  t->size = (uint32_t)sizeof(table);
  t->major = WH_CONNECTOR_MAJOR;
  t->minor = STUB_MINOR;
  t->attach = host_attach;
  t->detach = host_detach;
  t->release = host_release;
  t->info = host_info;
  t->tcp_connect = host_tcp_connect;
  t->conn_open = host_conn_open;
#if STUB_MINOR >= 1
  table.http_open = host_http_open;
  table.http_close = host_http_close;
#endif
  ref.size = (uint32_t)sizeof(ref);
  ref.host = t;
  ref.listener = &a_listener;
  return &ref;
}
