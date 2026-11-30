/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/*
 * A small HTTP/1.1 server on 127.0.0.1 for offline tests. It runs on its own
 * thread, serves one connection at a time and closes each connection after
 * one response. The handler decides status, headers, body and framing, and
 * can add delays to provoke timeouts. Built on xx_net_socket, so the server
 * side exercises that layer too.
 */

#ifndef XXNETLIB_XX_NET_TEST_SERVER_H
#define XXNETLIB_XX_NET_TEST_SERVER_H

#include "xxnetlib/xxnetlib.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xx_net_test_request_s {
    char method[32];
    char target[4096];
    xx_net_headers_t headers;
    xx_buf_t body;
} xx_net_test_request_t;

typedef enum xx_net_test_framing_e {
    XX_NET_TEST_FRAMING_LENGTH = 0, /* Content-Length */
    XX_NET_TEST_FRAMING_CHUNKED,    /* Transfer-Encoding: chunked */
    XX_NET_TEST_FRAMING_CLOSE       /* body ends when the connection closes */
} xx_net_test_framing_t;

typedef struct xx_net_test_response_s {
    int status;               /* 200 unless set */
    xx_net_headers_t headers; /* sent as given */
    xx_buf_t body;
    xx_net_test_framing_t framing;
    size_t chunk_size;       /* body is written in pieces this large (default 16384) */
    unsigned delay_ms;       /* wait before answering */
    unsigned chunk_delay_ms; /* wait between body pieces */
    int drop;                /* close without answering */
} xx_net_test_response_t;

typedef void (*xx_net_test_handler_fn)(void *user, const xx_net_test_request_t *request, xx_net_test_response_t *response);

typedef struct xx_net_test_server_s xx_net_test_server_t;

/* Start listening on an ephemeral port. NULL on failure. */
xx_net_test_server_t *xx_net_test_server_start(xx_net_test_handler_fn handler, void *user);

/* "http://127.0.0.1:<port>" */
const char *xx_net_test_server_url(const xx_net_test_server_t *server);
uint16_t xx_net_test_server_port(const xx_net_test_server_t *server);

/* Requests handled so far. */
unsigned xx_net_test_server_count(const xx_net_test_server_t *server);

void xx_net_test_server_stop(xx_net_test_server_t *server);

/* Helpers for handlers. */
void xx_net_test_respond(xx_net_test_response_t *response, int status, const char *content_type, const char *body);

/* Copy of the request's query parameter @p name, or NULL (free with xx_net_free). */
char *xx_net_test_query(const xx_net_test_request_t *request, const char *name);

/* True when the request target's path (without query) equals @p path. */
int xx_net_test_path_is(const xx_net_test_request_t *request, const char *path);

/* Read a whole file into memory; NULL on failure (free with xx_net_free). */
char *xx_net_test_read_file(const char *path, size_t *size);

/* Call xx_pd_stop(pd) from another thread after @p delay_ms, the way a GUI
 * cancel button would. Join with xx_net_test_stop_join(). */
typedef struct xx_net_test_stopper_s xx_net_test_stopper_t;
xx_net_test_stopper_t *xx_net_test_stop_later(xx_pd_struct *pd, unsigned delay_ms);
void xx_net_test_stop_join(xx_net_test_stopper_t *stopper);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_TEST_SERVER_H */
