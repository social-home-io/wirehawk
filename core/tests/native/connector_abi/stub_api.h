/* What the test driver (negotiate.c) calls in the stub host and the stub plugin. Both are shared
 * libraries that are built on their own, each in two versions:
 *
 *   *_1_0  against frozen_1_0/wirehawk/connector.h, the header as version 1.0 fixed it. It knows nothing
 *          of any later version, like a plugin or a wirehawk that was built and shipped then.
 *   *_1_1  against the current header plus stub_1_1.h, a made-up version 1.1 that adds a second entry
 *          the way section 1 of connector.h says a minor version grows.
 *
 * Nothing here does any I/O. This file names no type of connector.h, so that the driver can load every
 * combination. */
#ifndef WH_CONNECTOR_ABI_STUB_API_H
#define WH_CONNECTOR_ABI_STUB_API_H

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__)
#define STUB_EXPORT __attribute__((visibility("default")))
#else
#define STUB_EXPORT
#endif

/* ---- the stub host: one listener, any number of attachments, and a loop that the driver turns.
 * real_host.cpp puts wirehawk's own host behind the same three functions. */
enum {
  STUB_HOST_ATTACHED,       /* attach() calls that succeeded */
  STUB_HOST_LIVE,           /* wh_att objects not yet freed */
  STUB_HOST_LAST_MINOR,     /* the version that applies to the last attachment */
  STUB_HOST_HTTP_CALLS,     /* callbacks of the 1.1 entry that the host made */
  STUB_HOST_TLS_CONNECTS,   /* tcp_connect() calls that used the 1.1 member */
  STUB_HOST_PLAIN_CONNECTS, /* tcp_connect() calls that did not */
  STUB_HOST_CONN_OPENS,     /* conn_open() calls that succeeded */
  /* 1: a host that checks the arguments of tcp_connect() and conn_open() and then answers
   * WH_E_UNSUPPORTED, because its build has neither yet. The stubs: 0. */
  STUB_HOST_WITHOUT_ENTRIES
};
STUB_EXPORT const void* stub_host_ref(void); /* a const wh_connector_ref* */
STUB_EXPORT int stub_host_get(int which);
/* One turn of the loop: on_start() for what was attached, the response of an exchange that was opened,
 * on_end() for what is ending. */
STUB_EXPORT void stub_host_run(void);
/* ---- the stub plugin: one object per attachment */
enum {
  STUB_PLUGIN_STARTED,     /* on_start() calls */
  STUB_PLUGIN_ENDED,       /* on_end() calls */
  STUB_PLUGIN_END_REASON,
  STUB_PLUGIN_AFTER_END,   /* calls it got after on_end(): always 0 */
  STUB_PLUGIN_HTTP_STATUS, /* of the last on_http_response(); 0: there was none */
  STUB_PLUGIN_HTTP_RESETS, /* on_http_reset() calls */
  STUB_PLUGIN_INFO_SIZE,   /* wh_info.size as info() left it */
  STUB_PLUGIN_INFO_EXTRA,  /* its 1.1 member, -1 if info() did not write it, -2 if the plugin has none */
  STUB_PLUGIN_INFO_IOV     /* iov_max */
};
STUB_EXPORT void* stub_plugin_new(void);
/* The checks every plugin makes, then attach(). Returns its result. */
STUB_EXPORT int stub_plugin_attach(void* plugin, const void* ref, int min_host_minor);
STUB_EXPORT void* stub_plugin_att(void* plugin);
STUB_EXPORT int stub_plugin_connect(void* plugin, int want_tls);    /* tcp_connect(); the 1.1 member if asked */
STUB_EXPORT int stub_plugin_conn_open(void* plugin, int want_flag); /* conn_open(); the 1.1 flag if asked */
STUB_EXPORT int stub_plugin_info(void* plugin);                     /* info() */
/* Opens an exchange through the 1.1 entry. -1: the plugin has no such entry, or sees that the host has
 * none and goes without. Otherwise the result of http_open(). */
STUB_EXPORT int stub_plugin_http(void* plugin);
STUB_EXPORT int stub_plugin_detach(void* plugin);
STUB_EXPORT void stub_plugin_release(void* plugin);
STUB_EXPORT int stub_plugin_get(void* plugin, int which);
/* A real plugin frees its context in on_end(). This one keeps it for the driver to look at. */
STUB_EXPORT void stub_plugin_free(void* plugin);

#ifdef __cplusplus
}
#endif
#endif
