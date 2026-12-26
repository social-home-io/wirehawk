/* The byte test connector: the byte entry of wirehawk/connector.h with one stream per socket. For each
 * client the connector connects to a TCP peer (a socket the test itself listens on and plays the client
 * through) and relays between that socket and one connection of the listener. With one stream per
 * socket, TCP is the flow control in both directions: tcp_pause_read() holds the peer back when the
 * server has enough input, conn_pause_output() holds the server back while a write is in flight.
 *
 * It is in no wheel. tests/test_connector_bytes.py builds it as a shared library and drives it through
 * the byte_test_* functions at the end; check.sh compiles it against the header alone. C11. A comment
 * that begins with "Rule:" names the sentence of the header that the code relies on. */
#include <wirehawk/connector.h>

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define BYTE_TEST_EXPORT __declspec(dllexport)
#else
#define BYTE_TEST_EXPORT __attribute__((visibility("default")))
#endif

enum { MAX_STREAMS = 16 };

typedef struct stream {
  wh_sock sock; /* 0: free, or the socket has ended */
  wh_conn conn; /* 0: not open (yet), or closed by this side */
  uint8_t* out; /* the write in flight, then what came while it was */
  size_t flight, queued;
  int used, server_closed;
  wh_address client;
} stream;

/* What the test asks for (byte_test_get). The driver's handle and the context each hold it: the
 * context is freed in on_end(), which may come before or after byte_test_release(). */
enum { BYTE_TEST_OPENED, BYTE_TEST_LAST_OPEN, BYTE_TEST_ENDED, BYTE_TEST_END_REASON, BYTE_TEST_COUNTERS };
typedef struct counters {
  atomic_int refs;
  atomic_int value[BYTE_TEST_COUNTERS];
} counters;
static void counters_drop(counters* n) {
  if (atomic_fetch_sub(&n->refs, 1) == 1) free(n);
}

typedef struct connector {
  const wh_connector_host* host;
  wh_att* att;
  wh_info info;
  counters* seen;
  stream streams[MAX_STREAMS];
} connector;

/* What the driver holds; it outlives the context, which on_end() frees. */
typedef struct byte_test {
  const wh_connector_host* host;
  wh_att* att;
  connector* c;
  counters* seen;
} byte_test;

/* Any thread. `capsule_pointer`: what PyCapsule_GetPointer() gives for Listener.connector_host(). */
BYTE_TEST_EXPORT int byte_test_attach(const void* capsule_pointer, byte_test** out);
/* Connects to host:port and opens a connection of the listener for it, with the client address `ip`
 * (4 or 16 bytes) and `client_port`. */
BYTE_TEST_EXPORT int byte_test_open(byte_test* t, const char* host, uint16_t port, const uint8_t* ip, size_t ip_size,
                                    uint16_t client_port);
BYTE_TEST_EXPORT int byte_test_get(const byte_test* t, int which);
BYTE_TEST_EXPORT int byte_test_detach(byte_test* t);
BYTE_TEST_EXPORT void byte_test_release(byte_test* t);

static stream* by_sock(connector* c, wh_sock sock, uint64_t user) {
  return user < MAX_STREAMS && c->streams[user].used && c->streams[user].sock == sock ? &c->streams[user] : NULL;
}
static stream* by_conn(connector* c, wh_conn conn, uint64_t user) {
  return user < MAX_STREAMS && c->streams[user].used && c->streams[user].conn == conn ? &c->streams[user] : NULL;
}

/* Ends a stream from this side. Rule: tcp_close() and conn_close() end their handles at once and nothing
 * is called for either afterwards, so the slot and its buffer can go here. `reset` is what becomes of
 * the input of an open connection that the server has not read: 0, it is still read (the client sent a
 * request and closed); 1, it is dropped (the stream broke, or holds more than this side allows). */
static void drop(connector* c, stream* s, int reset) {
  if (s->sock != 0) c->host->tcp_close(c->att, s->sock);
  if (s->conn != 0) c->host->conn_close(c->att, s->conn, reset);
  free(s->out);
  memset(s, 0, sizeof *s);
}

static void write_out(connector* c, stream* s) {
  wh_iovec iov;
  iov.data = s->out;
  iov.size = s->flight;
  /* Rule: the bytes stay valid and unchanged until on_tcp_written() or this side's tcp_close(). */
  if (c->host->tcp_writev(c->att, s->sock, &iov, 1) != WH_OK) drop(c, s, 1);
}

static void on_start(void* ctx, wh_att* att) {
  connector* c = (connector*)ctx;
  c->att = att;
  c->info.size = WH_INFO_SIZE_1_0;
  if (c->host->info(att, &c->info) != WH_OK) c->host->detach(att);
}

static void on_end(void* ctx, int reason) {
  connector* c = (connector*)ctx;
  size_t i;
  /* Rule: every socket and connection ended in the same step; only this side's memory is left. */
  for (i = 0; i < MAX_STREAMS; ++i) free(c->streams[i].out);
  atomic_store(&c->seen->value[BYTE_TEST_END_REASON], reason);
  atomic_store(&c->seen->value[BYTE_TEST_ENDED], 1);
  counters_drop(c->seen);
  free(c);
}

static void on_tcp_connected(void* ctx, wh_sock sock, uint64_t user, int error, int detail) {
  connector* c = (connector*)ctx;
  stream* s = by_sock(c, sock, user);
  wh_conn_open args;
  int rc;
  (void)detail;
  if (s == NULL) return;
  if (error != WH_OK) { /* Rule: the handle has ended already */
    s->sock = 0;
    drop(c, s, 0);
    return;
  }
  memset(&args, 0, sizeof args);
  args.size = WH_CONN_OPEN_SIZE_1_0;
  args.user = user;
  args.remote = s->client;
  /* WH_E_LIMIT, WH_E_ADDRESS, WH_E_LISTENER_CLOSED: no connection; the peer sees its socket close. */
  rc = c->host->conn_open(c->att, &args, &s->conn);
  atomic_store(&c->seen->value[BYTE_TEST_LAST_OPEN], rc);
  if (rc != WH_OK) {
    drop(c, s, 0);
    return;
  }
  atomic_fetch_add(&c->seen->value[BYTE_TEST_OPENED], 1);
}

static void on_tcp_read(void* ctx, wh_sock sock, uint64_t user, uint8_t* data, size_t size) {
  connector* c = (connector*)ctx;
  stream* s = by_sock(c, sock, user);
  /* Rule: always taken, and copied. It may call on_conn_input_wanted(0) before it returns, which pauses
   * this very socket from inside on_tcp_read(): no further call comes until it is resumed. */
  if (s != NULL && s->conn != 0 && !s->server_closed) c->host->conn_feed(c->att, s->conn, data, size);
}

static void on_conn_input_wanted(void* ctx, wh_conn conn, uint64_t user, int wanted) {
  connector* c = (connector*)ctx;
  stream* s = by_conn(c, conn, user);
  /* Rule: paused 1, and the host reads no more: the kernel's buffer fills and the peer's TCP stops. No
   * timer bounds it: this socket carries nothing but the one stream, and the server's timeouts apply to
   * the connection as on a socket. */
  if (s != NULL && s->sock != 0) c->host->tcp_pause_read(c->att, s->sock, wanted ? 0 : 1);
}

static void on_conn_output(void* ctx, wh_conn conn, uint64_t user, const uint8_t* data, size_t size) {
  connector* c = (connector*)ctx;
  stream* s = by_conn(c, conn, user);
  if (s == NULL) return;
  /* Rule: valid during the call only, so this copies; one call hands over at most conn_output_max, and
   * while paused at most conn_output_max more comes in all. The buffer holds twice that. */
  if (s->flight + s->queued + size > 2u * (size_t)c->info.conn_output_max) {
    drop(c, s, 1);
    return;
  }
  memcpy(s->out + s->flight + s->queued, data, size);
  if (s->flight != 0) {
    s->queued += size;
    return;
  }
  s->flight = size;
  /* Rule: paused 1 from inside on_conn_output() is how a plugin says it has enough. */
  c->host->conn_pause_output(c->att, conn, 1);
  write_out(c, s);
}

static void on_tcp_written(void* ctx, wh_sock sock, uint64_t user, int error) {
  connector* c = (connector*)ctx;
  stream* s = by_sock(c, sock, user);
  if (s == NULL || error != WH_OK) return; /* Rule: after WH_E_IO, on_tcp_closed() follows */
  memmove(s->out, s->out + s->flight, s->queued);
  s->flight = s->queued;
  s->queued = 0;
  if (s->flight != 0) {
    write_out(c, s);
  } else if (s->server_closed) {
    drop(c, s, 0); /* Rule: conn_close() after on_conn_closed() says the output is on the wire */
  } else {
    /* Rule: paused 0 may call on_conn_output() before it returns; this function is no on_conn_* one. */
    c->host->conn_pause_output(c->att, s->conn, 0);
  }
}

static void on_tcp_closed(void* ctx, wh_sock sock, uint64_t user, int error, int detail) {
  connector* c = (connector*)ctx;
  stream* s = by_sock(c, sock, user);
  (void)detail;
  if (s == NULL) return;
  s->sock = 0; /* Rule: the handle has ended */
  /* Rule: conn_close() before on_conn_closed() says the client is gone, and how: one that closed
   * (WH_E_EOF) has sent all it meant to, and the server reads it; after a reset or another failure
   * (WH_E_IO) what waits unread is of no use, and reset 1 frees it at once. */
  drop(c, s, error == WH_E_EOF ? 0 : 1);
}

static void on_conn_closed(void* ctx, wh_conn conn, uint64_t user, int reset) {
  connector* c = (connector*)ctx;
  stream* s = by_conn(c, conn, user);
  if (s == NULL) return;
  s->server_closed = 1;
  /* reset 1: drop what is held. Otherwise the socket closes when the last write is done. */
  if (reset || s->flight == 0) drop(c, s, 0); /* Rule: after on_conn_closed() `reset` has no effect */
}

static const wh_connector_plugin plugin_table = {
    .size = WH_CONNECTOR_PLUGIN_SIZE_1_0,
    .major = WH_CONNECTOR_MAJOR,
    .minor = WH_CONNECTOR_MINOR,
    .on_start = on_start,
    .on_end = on_end,
    .on_tcp_connected = on_tcp_connected,
    .on_tcp_read = on_tcp_read,
    .on_tcp_written = on_tcp_written,
    .on_tcp_closed = on_tcp_closed,
    .on_conn_output = on_conn_output,
    .on_conn_input_wanted = on_conn_input_wanted,
    .on_conn_closed = on_conn_closed,
};

/* ---- the driver's side: any thread */

typedef struct open_cmd {
  connector* c;
  uint16_t port;
  wh_address client;
  char host[256];
} open_cmd;

static void run_open(void* arg, int run) {
  open_cmd* cmd = (open_cmd*)arg;
  connector* c = cmd->c;
  uint64_t slot = 0;
  if (run == WH_POST_RUN) {
    while (slot < MAX_STREAMS && c->streams[slot].used) ++slot;
  } else {
    slot = MAX_STREAMS; /* dropped: free the argument and nothing else */
  }
  if (slot < MAX_STREAMS) {
    stream* s = &c->streams[slot];
    wh_tcp_connect args;
    memset(&args, 0, sizeof args);
    args.size = WH_TCP_CONNECT_SIZE_1_0;
    args.timeout_ms = 10000;
    args.host.data = cmd->host;
    args.host.size = strlen(cmd->host);
    args.port = cmd->port;
    args.user = slot;
    s->out = (uint8_t*)malloc(2u * (size_t)c->info.conn_output_max);
    s->client = cmd->client;
    /* Rule: `*out` is a handle at once. */
    if (s->out != NULL && c->host->tcp_connect(c->att, &args, &s->sock) == WH_OK) {
      s->used = 1;
    } else {
      free(s->out);
      memset(s, 0, sizeof *s);
    }
  }
  free(cmd);
}

int byte_test_attach(const void* capsule_pointer, byte_test** out) {
  const wh_connector_ref* ref = (const wh_connector_ref*)capsule_pointer;
  byte_test* t;
  connector* c;
  counters* seen;
  wh_attach args;
  int rc;
  if (ref == NULL || ref->size < WH_CONNECTOR_REF_SIZE_1_0 || ref->host == NULL) return WH_E_VERSION;
  if (ref->host->size < WH_CONNECTOR_HOST_SIZE_1_0 || ref->host->major != WH_CONNECTOR_MAJOR) return WH_E_VERSION;
  t = (byte_test*)calloc(1, sizeof *t);
  c = (connector*)calloc(1, sizeof *c);
  seen = (counters*)calloc(1, sizeof *seen);
  if (t == NULL || c == NULL || seen == NULL) {
    free(t);
    free(c);
    free(seen);
    return WH_E_NOMEM;
  }
  atomic_init(&seen->refs, 2);
  atomic_store(&seen->value[BYTE_TEST_LAST_OPEN], -1);
  c->host = t->host = ref->host;
  c->seen = t->seen = seen;
  t->c = c;
  memset(&args, 0, sizeof args);
  args.size = WH_ATTACH_SIZE_1_0;
  args.plugin = &plugin_table;
  args.ctx = c;
  args.name.data = "byte-test";
  args.name.size = 9;
  rc = t->host->attach(ref->listener, &args, &t->att);
  if (rc != WH_OK) {
    free(t);
    free(c);
    free(seen);
    return rc;
  }
  *out = t;
  return WH_OK;
}

int byte_test_open(byte_test* t, const char* host, uint16_t port, const uint8_t* ip, size_t ip_size,
                   uint16_t client_port) {
  open_cmd* cmd;
  int rc;
  if (strlen(host) >= sizeof cmd->host || (ip_size != 4 && ip_size != 16)) return WH_E_INVALID;
  cmd = (open_cmd*)calloc(1, sizeof *cmd);
  if (cmd == NULL) return WH_E_NOMEM;
  cmd->c = t->c;
  cmd->port = port;
  cmd->client.family = ip_size == 4 ? WH_IPV4 : WH_IPV6;
  cmd->client.port = client_port;
  memcpy(cmd->client.bytes, ip, ip_size);
  memcpy(cmd->host, host, strlen(host));
  rc = t->host->post(t->att, run_open, cmd);
  if (rc != WH_OK) free(cmd);
  return rc;
}

int byte_test_get(const byte_test* t, int which) {
  return which >= 0 && which < BYTE_TEST_COUNTERS ? atomic_load(&t->seen->value[which]) : -1;
}

int byte_test_detach(byte_test* t) { return t->host->detach(t->att); }

void byte_test_release(byte_test* t) {
  t->host->release(t->att); /* on_end() follows, if it has not come, and frees the context */
  counters_drop(t->seen);
  free(t);
}
