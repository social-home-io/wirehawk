/* The version and lifetime cases of connector.h (sections 1 and 8) with the stubs of stub_api.h. The
 * driver loads the separately built shared libraries in every combination:
 *
 *   negotiate <host_1_0.so> <host_1_1.so> <plugin_1_0.so> <plugin_1_1.so>
 *
 * The 1.0 host is the stub (check.sh) or wirehawk itself (real_host.cpp, built by CMake, which also
 * gives the four paths as NEGOTIATE_* so that the program runs without arguments).
 * Prints one line per case; the exit status is the number of failures. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include "stub_1_1.h"
#include "stub_api.h"

static int failures;
#define CHECK(cond)                                              \
  do {                                                           \
    if (!(cond)) {                                               \
      ++failures;                                                \
      printf("  FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                            \
  } while (0)

typedef struct host_lib {
  const void* (*ref)(void);
  int (*get)(int which);
  void (*run)(void);
  int minor;
  int entries; /* 0: tcp_connect() and conn_open() end in WH_E_UNSUPPORTED (STUB_HOST_WITHOUT_ENTRIES) */
  int begun;   /* what they return when nothing is wrong with the call */
} host_lib;
typedef struct plugin_lib {
  void* (*make)(void);
  int (*attach)(void* plugin, const void* ref, int min_host_minor);
  void* (*att)(void* plugin);
  int (*connect)(void* plugin, int want_tls);
  int (*conn_open)(void* plugin, int want_flag);
  int (*info)(void* plugin);
  int (*http)(void* plugin);
  int (*detach)(void* plugin);
  void (*release)(void* plugin);
  int (*get)(void* plugin, int which);
  void (*destroy)(void* plugin);
  int minor;
} plugin_lib;

/* ISO C has no conversion from void* to a function pointer; POSIX promises that this works. */
static void sym(void* lib, const char* name, void* fn) {
  void* p = dlsym(lib, name);
  if (!p) {
    printf("missing %s\n", name);
    ++failures;
  }
  memcpy(fn, &p, sizeof(p));
}
static void* open_lib(const char* path) {
  void* lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!lib) {
    printf("%s\n", dlerror());
    ++failures;
  }
  return lib;
}
static int load_host(host_lib* h, const char* path, int minor) {
  void* lib = open_lib(path);
  if (!lib) return 0;
  sym(lib, "stub_host_ref", &h->ref);
  sym(lib, "stub_host_get", &h->get);
  sym(lib, "stub_host_run", &h->run);
  h->minor = minor;
  if (failures) return 0;
  h->entries = !h->get(STUB_HOST_WITHOUT_ENTRIES);
  h->begun = h->entries ? WH_OK : WH_E_UNSUPPORTED;
  return 1;
}
static int load_plugin(plugin_lib* p, const char* path, int minor) {
  void* lib = open_lib(path);
  if (!lib) return 0;
  sym(lib, "stub_plugin_new", &p->make);
  sym(lib, "stub_plugin_attach", &p->attach);
  sym(lib, "stub_plugin_att", &p->att);
  sym(lib, "stub_plugin_connect", &p->connect);
  sym(lib, "stub_plugin_conn_open", &p->conn_open);
  sym(lib, "stub_plugin_info", &p->info);
  sym(lib, "stub_plugin_http", &p->http);
  sym(lib, "stub_plugin_detach", &p->detach);
  sym(lib, "stub_plugin_release", &p->release);
  sym(lib, "stub_plugin_get", &p->get);
  sym(lib, "stub_plugin_free", &p->destroy);
  p->minor = minor;
  return 1;
}

/* One plugin on one host: what each side does and holds back. */
static void pair(const host_lib* h, const plugin_lib* p) {
  int both = h->minor < p->minor ? h->minor : p->minor; /* the version that applies */
  int before = h->get(STUB_HOST_ATTACHED), live = h->get(STUB_HOST_LIVE);
  int calls = h->get(STUB_HOST_HTTP_CALLS), tls = h->get(STUB_HOST_TLS_CONNECTS);
  int plain = h->get(STUB_HOST_PLAIN_CONNECTS), opens = h->get(STUB_HOST_CONN_OPENS);
  void* x = p->make();
  printf("plugin 1.%d on host 1.%d: version 1.%d applies in both directions\n", p->minor, h->minor, both);

  CHECK(p->attach(x, h->ref(), 0) == WH_OK);
  CHECK(h->get(STUB_HOST_ATTACHED) == before + 1 && h->get(STUB_HOST_LAST_MINOR) == both);
  CHECK(p->get(x, STUB_PLUGIN_STARTED) == 0); /* never from inside attach() */
  h->run();
  h->run();
  CHECK(p->get(x, STUB_PLUGIN_STARTED) == 1); /* at most once */

  /* The entry that 1.1 added: used only if both sides have it. A 1.1 plugin on a 1.0 host sees that it
   * is missing and goes without; a 1.0 plugin on a 1.1 host is never called for it. */
  CHECK(p->http(x) == (both >= 1 ? WH_OK : -1));
  CHECK(h->get(STUB_HOST_HTTP_CALLS) == calls); /* never from inside the call that opens */
  h->run();
  h->run();
  CHECK(h->get(STUB_HOST_HTTP_CALLS) == calls + (both >= 1));
  CHECK(p->get(x, STUB_PLUGIN_HTTP_STATUS) == (both >= 1 ? 204 : 0) && p->get(x, STUB_PLUGIN_HTTP_RESETS) == 0);
  if (both >= 1) CHECK(p->http(x) == WH_OK); /* the plugin closed the first one; this one stays open */

  /* A struct from the plugin. A 1.1 plugin passes the larger struct also to a 1.0 host: with the new
   * member at zero it is the 1.0 request; with the member set it is refused, not done differently. */
  CHECK(p->connect(x, 0) == h->begun && h->get(STUB_HOST_PLAIN_CONNECTS) == plain + h->entries);
  if (p->minor >= 1) {
    CHECK(p->connect(x, 1) == (both >= 1 ? WH_OK : WH_E_UNSUPPORTED));
    CHECK(h->get(STUB_HOST_TLS_CONNECTS) == tls + (both >= 1) && h->get(STUB_HOST_PLAIN_CONNECTS) == plain + h->entries);
    CHECK(p->conn_open(x, 1) == (both >= 1 ? WH_OK : WH_E_UNSUPPORTED)); /* a flag of 1.1 */
  }
  CHECK(p->conn_open(x, 0) == h->begun);
  CHECK(h->get(STUB_HOST_CONN_OPENS) == opens + h->entries * (1 + (both >= 1)));

  /* The struct the host fills: as much as the version that applies has, the rest untouched. */
  CHECK(p->info(x) == WH_OK && p->get(x, STUB_PLUGIN_INFO_IOV) == 64);
  CHECK(p->get(x, STUB_PLUGIN_INFO_SIZE) == (both >= 1 ? (int)sizeof(stub_info_1_1) : (int)WH_INFO_SIZE_1_0));
  CHECK(p->get(x, STUB_PLUGIN_INFO_EXTRA) == (p->minor < 1 ? -2 : both >= 1 ? 1024 : -1));

  /* The end: on_end() exactly once, nothing after it (also not for the exchange that is still open),
   * and the attachment lives until both. */
  CHECK(p->detach(x) == WH_OK && p->detach(x) == WH_E_STOPPED);
  CHECK(p->connect(x, 0) == WH_E_STOPPED);
  CHECK(p->get(x, STUB_PLUGIN_ENDED) == 0);
  h->run();
  h->run();
  CHECK(p->get(x, STUB_PLUGIN_ENDED) == 1 && p->get(x, STUB_PLUGIN_END_REASON) == WH_END_DETACHED);
  CHECK(p->info(x) == WH_E_STOPPED && h->get(STUB_HOST_LIVE) == live + 1); /* `att` still valid */
  CHECK(p->http(x) == (both >= 1 ? WH_E_STOPPED : -1));
  p->release(x);
  CHECK(h->get(STUB_HOST_LIVE) == live && p->get(x, STUB_PLUGIN_AFTER_END) == 0);
  p->destroy(x);

  if (p->minor > h->minor) {
    printf("plugin 1.%d that needs host 1.%d on host 1.%d: WH_E_VERSION, and nothing is called\n", p->minor, p->minor, h->minor);
    x = p->make();
    CHECK(p->attach(x, h->ref(), p->minor) == WH_E_VERSION);
    h->run();
    CHECK(p->get(x, STUB_PLUGIN_STARTED) == 0 && p->get(x, STUB_PLUGIN_ENDED) == 0 && h->get(STUB_HOST_LIVE) == live);
    p->destroy(x);
  }
}

/* Three attachments on one listener at once: two of one plugin library, one of another version. */
static void several(const host_lib* h, const plugin_lib* p0, const plugin_lib* p1) {
  int live = h->get(STUB_HOST_LIVE), calls = h->get(STUB_HOST_HTTP_CALLS);
  int v0 = h->minor < p0->minor ? h->minor : p0->minor; /* the version that applies to a and d */
  int v1 = h->minor < p1->minor ? h->minor : p1->minor; /* to b and c */
  void* a = p0->make();
  void* b = p1->make();
  void* c = p1->make();
  void* d = p0->make();
  printf("plugins 1.%d, 1.%d and 1.%d attached at once on host 1.%d: each has its own version, state and end\n", p0->minor,
         p1->minor, p1->minor, h->minor);
  CHECK(p0->attach(a, h->ref(), 0) == WH_OK && p1->attach(b, h->ref(), 0) == WH_OK && p1->attach(c, h->ref(), 0) == WH_OK);
  CHECK(p0->att(a) != p1->att(b) && p1->att(b) != p1->att(c) && h->get(STUB_HOST_LIVE) == live + 3);
  h->run();
  CHECK(p0->get(a, STUB_PLUGIN_STARTED) == 1 && p1->get(b, STUB_PLUGIN_STARTED) == 1 && p1->get(c, STUB_PLUGIN_STARTED) == 1);
  CHECK(p0->http(a) == (v0 >= 1 ? WH_OK : -1) && p1->http(b) == (v1 >= 1 ? WH_OK : -1));
  h->run();
  CHECK(h->get(STUB_HOST_HTTP_CALLS) == calls + (v0 >= 1) + (v1 >= 1));
  CHECK(p0->get(a, STUB_PLUGIN_HTTP_STATUS) == (v0 >= 1 ? 204 : 0) && p1->get(b, STUB_PLUGIN_HTTP_STATUS) == (v1 >= 1 ? 204 : 0));
  CHECK(p1->get(c, STUB_PLUGIN_HTTP_STATUS) == 0); /* the same library, another attachment */

  /* b ends; a and c go on. */
  CHECK(p1->detach(b) == WH_OK);
  h->run();
  CHECK(p1->get(b, STUB_PLUGIN_ENDED) == 1 && p0->get(a, STUB_PLUGIN_ENDED) == 0 && p1->get(c, STUB_PLUGIN_ENDED) == 0);
  CHECK(p1->connect(b, 0) == WH_E_STOPPED && p0->connect(a, 0) == h->begun && p1->connect(c, 0) == h->begun);
  p1->release(b);
  CHECK(h->get(STUB_HOST_LIVE) == live + 2);

  /* a: release() on a live attachment detaches it. on_end() still comes, and `att` lives until then. */
  p0->release(a);
  CHECK(h->get(STUB_HOST_LIVE) == live + 2 && p0->get(a, STUB_PLUGIN_ENDED) == 0);
  h->run();
  CHECK(p0->get(a, STUB_PLUGIN_ENDED) == 1 && p0->get(a, STUB_PLUGIN_END_REASON) == WH_END_DETACHED);
  CHECK(h->get(STUB_HOST_LIVE) == live + 1 && p1->get(c, STUB_PLUGIN_ENDED) == 0);

  /* d: ended before it started. No on_start(): on_end() is the first and only call. */
  CHECK(p0->attach(d, h->ref(), 0) == WH_OK);
  p0->release(d);
  h->run();
  h->run();
  CHECK(p0->get(d, STUB_PLUGIN_STARTED) == 0 && p0->get(d, STUB_PLUGIN_ENDED) == 1);

  CHECK(p1->detach(c) == WH_OK);
  h->run();
  p1->release(c);
  CHECK(h->get(STUB_HOST_LIVE) == live && p1->get(c, STUB_PLUGIN_ENDED) == 1);
  CHECK(p0->get(a, STUB_PLUGIN_AFTER_END) + p1->get(b, STUB_PLUGIN_AFTER_END) + p1->get(c, STUB_PLUGIN_AFTER_END) == 0);
  p0->destroy(a);
  p1->destroy(b);
  p1->destroy(c);
  p0->destroy(d);
}

/* ---- tables and structs that a host has to refuse, or to take, made by hand */
static int ends;
static void on_start(void* ctx, wh_att* att) WH_NOEXCEPT { (void)ctx, (void)att; }
static void on_end(void* ctx, int reason) WH_NOEXCEPT {
  (void)ctx, (void)reason;
  ++ends;
}
static void on_tcp_connected(void* ctx, wh_sock sock, uint64_t user, int error, int detail) WH_NOEXCEPT {
  (void)ctx, (void)sock, (void)user, (void)error, (void)detail;
}
static void on_tcp_read(void* ctx, wh_sock sock, uint64_t user, uint8_t* data, size_t size) WH_NOEXCEPT {
  (void)ctx, (void)sock, (void)user, (void)data, (void)size;
}
static void on_tcp_written(void* ctx, wh_sock sock, uint64_t user, int error) WH_NOEXCEPT {
  (void)ctx, (void)sock, (void)user, (void)error;
}
static void on_tcp_closed(void* ctx, wh_sock sock, uint64_t user, int error, int detail) WH_NOEXCEPT {
  (void)ctx, (void)sock, (void)user, (void)error, (void)detail;
}

typedef struct plugin_1_2 { /* a plugin of a version that neither stub host knows */
  stub_plugin_1_1 v1_1;
  void (*later)(void);
} plugin_1_2;
typedef union any_attach {
  wh_attach a;
  unsigned char bytes[sizeof(wh_attach) + 16];
} any_attach;
typedef union any_connect {
  stub_tcp_connect_1_1 c;
  unsigned char bytes[sizeof(stub_tcp_connect_1_1) + 16];
} any_connect;
typedef union any_info {
  wh_info i;
  unsigned char bytes[sizeof(stub_info_1_1) + 16];
} any_info;

static void refusals(const host_lib* h) {
  const wh_connector_ref* ref = (const wh_connector_ref*)h->ref();
  const wh_connector_host* host = ref->host;
  int live = h->get(STUB_HOST_LIVE), attached = h->get(STUB_HOST_ATTACHED);
  plugin_1_2 table;
  wh_connector_plugin* t = &table.v1_1.v1_0;
  any_attach args;
  any_connect c;
  any_info info;
  wh_att* att = NULL;
  wh_att* old = NULL; /* an attachment whose plugin says it is 1.0 */
  wh_sock sock = 0;
  uint32_t n;
  printf("host 1.%d: sizes, partial members and tails\n", h->minor);
  ends = 0;

  CHECK(ref->size >= WH_CONNECTOR_REF_SIZE_1_0 && host->major == WH_CONNECTOR_MAJOR && host->minor == h->minor);
  CHECK(host->size == (h->minor ? sizeof(stub_host_1_1) : WH_CONNECTOR_HOST_SIZE_1_0));

  memset(&table, 0, sizeof(table));
  t->size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
  t->major = WH_CONNECTOR_MAJOR;
  t->on_start = on_start;
  t->on_end = on_end;
  t->on_tcp_connected = on_tcp_connected;
  t->on_tcp_read = on_tcp_read;
  t->on_tcp_written = on_tcp_written;
  t->on_tcp_closed = on_tcp_closed;
  memset(&args, 0, sizeof(args));
  args.a.size = WH_ATTACH_SIZE_1_0;
  args.a.plugin = t;
  args.a.name.data = "stub";
  args.a.name.size = 4;

  /* The plugin's table. */
  for (n = 0; n < WH_CONNECTOR_PLUGIN_SIZE_1_0; n += 4) { /* smaller than 1.0 made it */
    t->size = n;
    CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  }
  for (n = WH_CONNECTOR_PLUGIN_SIZE_1_0 + 1; n < WH_CONNECTOR_PLUGIN_SIZE_1_0 + 8; ++n) { /* ends inside a member */
    t->size = n;
    t->minor = 1;
    CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  }
  t->size = (uint32_t)sizeof(stub_plugin_1_1); /* the 1.1 length in a table that says 1.0 */
  t->minor = 0;
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID); /* every host knows the 1.0 length */
  t->size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
  t->major = 2; /* `size` is checked first, then the major version */
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_VERSION);
  t->size = 8;
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  t->size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
  t->major = WH_CONNECTOR_MAJOR;
  t->on_end = NULL; /* a required member */
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  t->on_end = on_end;
  t->zero2 = 1; /* a reserved member */
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_UNSUPPORTED);
  t->zero2 = 0;

  /* wh_attach. */
  args.a.size = WH_ATTACH_SIZE_1_0 - 8; /* smaller than 1.0 made it: nothing else is read */
  args.a.plugin = (const wh_connector_plugin*)(uintptr_t)8;
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  args.a.size = WH_ATTACH_SIZE_1_0 + 4; /* ends inside a member */
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  args.a.size = 4096 + 8; /* longer than any length of this major version: nothing is read that far */
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  args.a.size = 0xfffffff8u;
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_INVALID);
  args.a.plugin = t;
  args.a.size = WH_ATTACH_SIZE_1_0 + 8; /* a later version's, with a member this host does not know */
  args.bytes[WH_ATTACH_SIZE_1_0 + 3] = 1;
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_E_UNSUPPORTED);
  CHECK(att == NULL && h->get(STUB_HOST_ATTACHED) == attached && h->get(STUB_HOST_LIVE) == live);
  args.bytes[WH_ATTACH_SIZE_1_0 + 3] = 0; /* the same member at its default */
  CHECK(host->attach(ref->listener, &args.a, &old) == WH_OK && old != NULL);
  CHECK(h->get(STUB_HOST_LAST_MINOR) == 0);

  memset(&c, 0, sizeof(c));
  c.c.v1_0.timeout_ms = 1000;
  c.c.v1_0.host.data = "example.invalid";
  c.c.v1_0.host.size = 15;
  c.c.v1_0.size = WH_TCP_CONNECT_SIZE_1_0;

  /* The host copied the table during attach(): changing it afterwards changes nothing. An attachment
   * made without a whole group of functions cannot use what needs the group. */
  t->on_tcp_closed = NULL;
  CHECK(host->tcp_connect(old, &c.c.v1_0, &sock) == h->begun);
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_OK);
  t->on_tcp_closed = on_tcp_closed;
  CHECK(host->tcp_connect(att, &c.c.v1_0, &sock) == WH_E_INVALID);
  host->release(att);
  att = NULL;

  /* A plugin of version 1.2 with its longer table: the host uses what it knows. */
  args.a.size = WH_ATTACH_SIZE_1_0;
  t->size = (uint32_t)sizeof(plugin_1_2);
  t->minor = 2;
  CHECK(host->attach(ref->listener, &args.a, &att) == WH_OK && att != NULL);
  CHECK(h->get(STUB_HOST_LAST_MINOR) == h->minor);
  h->run();

  /* wh_tcp_connect, on the attachment of the 1.2 plugin. */
  c.c.v1_0.size = WH_TCP_CONNECT_SIZE_1_0 - 8;
  CHECK(host->tcp_connect(att, &c.c.v1_0, &sock) == WH_E_INVALID);
  for (n = WH_TCP_CONNECT_SIZE_1_0 + 1; n < WH_TCP_CONNECT_SIZE_1_0 + 8; ++n) { /* a part of the 1.1 member */
    c.c.v1_0.size = n;
    CHECK(host->tcp_connect(att, &c.c.v1_0, &sock) == WH_E_INVALID);
  }
  c.c.v1_0.size = (uint32_t)sizeof(c.bytes) - 4; /* a part of a member beyond every known version */
  CHECK(host->tcp_connect(att, &c.c.v1_0, &sock) == WH_E_INVALID);
  c.c.v1_0.size = (uint32_t)sizeof(c.bytes); /* two members more than 1.0, all at their defaults */
  CHECK(host->tcp_connect(att, &c.c.v1_0, &sock) == h->begun);
  c.bytes[sizeof(c.bytes) - 1] = 1; /* the last one set: no host here knows it */
  CHECK(host->tcp_connect(att, &c.c.v1_0, &sock) == WH_E_UNSUPPORTED);
  c.bytes[sizeof(c.bytes) - 1] = 0;
  c.c.tls = 1; /* the 1.1 member set */
  CHECK(host->tcp_connect(att, &c.c.v1_0, &sock) == (h->minor >= 1 ? WH_OK : WH_E_UNSUPPORTED));
  /* The same from the plugin that said it is 1.0: the lower version applies, also for a host that knows
   * the member. */
  c.c.v1_0.size = (uint32_t)sizeof(stub_tcp_connect_1_1);
  CHECK(host->tcp_connect(old, &c.c.v1_0, &sock) == WH_E_UNSUPPORTED);
  c.c.tls = 0;
  CHECK(host->tcp_connect(old, &c.c.v1_0, &sock) == h->begun);
  c.c.v1_0.zero[1] = 1; /* a reserved member */
  CHECK(host->tcp_connect(old, &c.c.v1_0, &sock) == WH_E_UNSUPPORTED);

  /* The entry that 1.1 added, by hand. */
  if (h->minor >= 1) {
    const stub_host_1_1* host11 = (const stub_host_1_1*)host;
    stub_http_request head;
    stub_http ex = 0;
    memset(&head, 0, sizeof(head));
    head.size = (uint32_t)sizeof(head);
    CHECK(WH_HAS(stub_host_1_1, host, http_close));
    /* From the plugin that said it is 1.0: the lower version applies, and it has no such function. */
    CHECK(host11->http_open(old, &head, &ex) == WH_E_UNSUPPORTED && ex == 0);
    /* From the 1.2 plugin, whose table has the callbacks of that entry at null: the group is not whole. */
    CHECK(host11->http_open(att, &head, &ex) == WH_E_INVALID && ex == 0);
    CHECK(host11->http_close(att, 7) == WH_E_STALE);
  } else {
    CHECK(!WH_HAS(stub_host_1_1, host, http_open)); /* a 1.0 table ends before it */
  }

  /* wh_info. */
  memset(&info, 0xee, sizeof(info));
  info.i.size = WH_INFO_SIZE_1_0 - 8; /* smaller than 1.0 made it */
  CHECK(host->info(att, &info.i) == WH_E_INVALID);
  info.i.size = WH_INFO_SIZE_1_0 + 4; /* ends inside a member */
  CHECK(host->info(att, &info.i) == WH_E_INVALID);
  CHECK(info.i.iov_max == 0xeeeeeeeeu); /* a failed call has done nothing */
  info.i.size = (uint32_t)sizeof(info.bytes); /* longer than any host here knows: rule (c) does not apply */
  CHECK(host->info(att, &info.i) == WH_OK);
  n = h->minor >= 1 ? (uint32_t)sizeof(stub_info_1_1) : WH_INFO_SIZE_1_0;
  CHECK(info.i.size == n && info.i.iov_max >= 64 && info.bytes[n] == 0xee && info.bytes[sizeof(info.bytes) - 1] == 0xee);
  memset(&info, 0xee, sizeof(info));
  info.i.size = (uint32_t)sizeof(info.bytes);
  CHECK(host->info(old, &info.i) == WH_OK && info.i.size == WH_INFO_SIZE_1_0 && info.bytes[WH_INFO_SIZE_1_0] == 0xee);

  host->release(att);
  host->release(old);
  h->run();
  CHECK(ends == 3 && h->get(STUB_HOST_LIVE) == live);
}

int main(int argc, char** argv) {
  host_lib host[2];
  plugin_lib plugin[2];
  int hi, pi;
#ifdef NEGOTIATE_HOST_1_0
  static char* built[5] = {NULL, NEGOTIATE_HOST_1_0, NEGOTIATE_HOST_1_1, NEGOTIATE_PLUGIN_1_0, NEGOTIATE_PLUGIN_1_1};
  if (argc == 1) {
    built[0] = argv[0];
    argv = built;
    argc = 5;
  }
#endif
  if (argc != 5) {
    printf("usage: negotiate host_1_0.so host_1_1.so plugin_1_0.so plugin_1_1.so\n");
    return 2;
  }
  if (!load_host(&host[0], argv[1], 0) || !load_host(&host[1], argv[2], 1) || !load_plugin(&plugin[0], argv[3], 0) ||
      !load_plugin(&plugin[1], argv[4], 1) || failures)
    return 2;
  for (hi = 0; hi < 2; ++hi)
    for (pi = 0; pi < 2; ++pi) pair(&host[hi], &plugin[pi]);
  for (hi = 0; hi < 2; ++hi) {
    several(&host[hi], &plugin[0], &plugin[1]);
    several(&host[hi], &plugin[1], &plugin[0]);
    refusals(&host[hi]);
  }
  printf(failures ? "%d FAILED\n" : "all cases hold\n", failures);
  return failures;
}
