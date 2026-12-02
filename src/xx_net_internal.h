/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/*
 * Private interface between the HTTP core (xx_net_http.c) and the transport
 * backends (src/platforms). A backend performs exactly ONE exchange - no
 * redirects, no retries - and reports what it sees through the transfer
 * callbacks below. The core owns everything that must behave identically on
 * every backend: redirect policy, credential stripping, body limits, sinks,
 * progress levels and cancellation.
 */

#ifndef XXNETLIB_XX_NET_INTERNAL_H
#define XXNETLIB_XX_NET_INTERNAL_H

#include "xxnetlib/xxnetlib.h"
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/rt/xx_rt.h"
#include "xxfclib/strings/xx_string.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bytes moved per read or write call by every backend. */
#define XX_NET_IO_CHUNK 65536u

/* Maximum time native socket I/O waits between cancellation checks. */
#define XX_NET_CANCEL_POLL_MS 100u

xx_net_status_t xx_net_socket_send_all_cancellable(xx_net_socket_t *socket, const void *data, size_t size, uint32_t timeout_ms, const xx_pd_struct *pd);

/* Longest response header block any backend accepts. */
#define XX_NET_MAX_HEADER_BLOCK (256u * 1024u)

/* ------------------------------------------------------------ strings --- */

/* Copy @p size bytes of @p text into a new NUL-terminated string. */
char *xx_net_strndup(const char *text, size_t size);

/* ASCII-only case folding, independent of the C locale. */
int xx_net_ascii_lower(int c);
bool xx_net_ascii_iequals_n(const char *a, size_t a_size, const char *b);

/* printf into a fixed buffer; always NUL-terminates. */
void xx_net_format(char *buffer, size_t size, const char *format, ...) XX_RT_PRINTF_LIKE(3, 4);

/* Trim RFC 9110 optional whitespace (SP, HTAB) from both ends of a view. */
void xx_net_trim_ows(const char **text, size_t *size);

/* Parse a non-negative decimal integer occupying the whole view. */
bool xx_net_parse_u64(const char *text, size_t size, uint64_t *value);

/* ----------------------------------------------------------- exchange --- */

/* Whether a final HTTP response can carry message content. */
static inline bool xx_net_response_has_body(bool is_head, int status_code)
{
    return !is_head && status_code >= 200 && status_code != 204 && status_code != 304;
}

/* Everything a backend needs to send one request. */
typedef struct xx_net_exchange_s {
    const char *method;
    bool is_head;
    const xx_net_url_t *url;
    const char *url_text;            /* Absolute URL without fragment. */
    const char *request_target;      /* "path[?query]". */
    const char *authority;           /* Host header value. */
    const xx_net_headers_t *headers; /* Final fields; no Host / Content-Length / Transfer-Encoding / Connection. */
    bool has_body;                   /* Send a body section, possibly empty (POST with no data). */
    uint64_t body_size;
    uint32_t connect_timeout_ms;
    uint32_t timeout_ms;
    bool verify_tls;
    xx_net_proxy_mode_t proxy_mode;
    const xx_net_url_t *proxy; /* Parsed proxy URL for XX_NET_PROXY_URL, else NULL. */
    const char *proxy_text;
} xx_net_exchange_t;

typedef struct xx_net_transfer_s xx_net_transfer_t;

/*
 * Callbacks for backends. Every bool-returning callback returns false to stop
 * the exchange; the backend then returns xx_net_transfer_abort_status().
 */

/* A status line arrived. Interim (1xx) blocks may be reported or skipped. */
bool xx_net_transfer_status(xx_net_transfer_t *transfer, int status_code, const char *reason, size_t reason_size);
/* One header field of the current block. */
bool xx_net_transfer_header(xx_net_transfer_t *transfer, const char *name, size_t name_size, const char *value, size_t value_size);
/* The final (non-1xx) header block is complete; body bytes follow. */
bool xx_net_transfer_headers_done(xx_net_transfer_t *transfer);
/* Body bytes of the final response. */
bool xx_net_transfer_body(xx_net_transfer_t *transfer, const void *data, size_t size);
/* Produce the next request body bytes; *read is 0 at the end. */
bool xx_net_transfer_read_body(xx_net_transfer_t *transfer, void *buffer, size_t size, size_t *read);
/* @p sent request body bytes have been handed to the network. */
bool xx_net_transfer_upload_progress(xx_net_transfer_t *transfer, uint64_t sent);
/* True once the caller asked to stop. Backends poll this while waiting. */
bool xx_net_transfer_cancelled(xx_net_transfer_t *transfer);
/* Why a callback returned false. */
xx_net_status_t xx_net_transfer_abort_status(const xx_net_transfer_t *transfer);
/* Fields of the current response block, in arrival order, for message framing. */
const xx_net_headers_t *xx_net_transfer_response_headers(const xx_net_transfer_t *transfer);
/* Status code of the response block reported so far, 0 before the first. */
int xx_net_transfer_status_code(const xx_net_transfer_t *transfer);
/* The request's progress structure (may be NULL). Only its stop flag may be
 * read from another thread, with xx_pd_is_stopped(). */
const xx_pd_struct *xx_net_transfer_pd(const xx_net_transfer_t *transfer);
/* Record a transport error description. Returns @p status for tail calls. */
xx_net_status_t xx_net_transfer_fail(xx_net_transfer_t *transfer, xx_net_status_t status, const char *format, ...) XX_RT_PRINTF_LIKE(3, 4);

/*
 * Parse a raw header block ("Name: value" lines separated by CRLF or LF; a
 * leading status line is skipped; obsolete line folding is joined) and report
 * each field through xx_net_transfer_header().
 */
bool xx_net_transfer_header_block(xx_net_transfer_t *transfer, const char *block, size_t size);

/* ----------------------------------------------------------- backends --- */

typedef struct xx_net_backend_ops_s {
    xx_net_backend_t id;
    const char *name;
    bool (*available)(void);
    xx_net_status_t (*exchange)(const xx_net_exchange_t *exchange, xx_net_transfer_t *transfer);
} xx_net_backend_ops_t;

extern const xx_net_backend_ops_t xx_net_backend_native;
#if defined(XXNETLIB_WITH_WINHTTP)
extern const xx_net_backend_ops_t xx_net_backend_winhttp;
#endif
#if defined(XXNETLIB_WITH_CURL)
extern const xx_net_backend_ops_t xx_net_backend_curl;
#endif

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_INTERNAL_H */
