/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/**
 * @file xx_net_http.h
 * @brief Synchronous HTTP/HTTPS client.
 *
 * One call, xx_net_http_perform(), sends a request and collects the response.
 * The transport is a backend chosen per request:
 *
 *   - WinHTTP on Windows (HTTPS through the system TLS stack and proxy),
 *   - libcurl, loaded at run time (no build-time dependency) on other systems,
 *   - a built-in HTTP/1.1 client over TCP sockets that needs nothing at all
 *     but cannot do TLS, so it serves http:// only.
 *
 * Redirects are followed by this layer, not by the backend, so every backend
 * behaves the same: credentials are dropped when a redirect leaves the
 * original origin, HTTPS is never downgraded to HTTP unless asked, and 307/308
 * replay the body while 301/302/303 turn a POST into a GET.
 *
 * Progress and cancellation go through xxfclib's xx_pd_struct: an upload and
 * a download each occupy one progress level while they run, and
 * xx_pd_stop() aborts the transfer at the next chunk.
 *
 * @code
 * xx_net_request_t req;
 * xx_net_response_t resp;
 * xx_net_request_init(&req);
 * xx_net_response_init(&resp);
 * xx_net_request_setup(&req, "GET", "https://api.github.com/zen");
 * if (xx_net_http_perform(&req, &resp) == XX_NET_OK && xx_net_response_ok(&resp)) {
 *     printf("%s\n", resp.body.data);
 * }
 * xx_net_response_free(&resp);
 * xx_net_request_free(&req);
 * @endcode
 */

#ifndef XXNETLIB_XX_NET_HTTP_H
#define XXNETLIB_XX_NET_HTTP_H

#include "xxnetlib/xx_net_defs.h"
#include "xxnetlib/xx_net_headers.h"
#include "xxfclib/buf/xx_buf.h"
#include "xxfclib/data/xx_pd.h"
#include "xxfclib/io/xx_io.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Transport implementation. */
typedef enum xx_net_backend_e {
    XX_NET_BACKEND_DEFAULT = 0, /**< WinHTTP on Windows, else libcurl when loadable, else native. */
    XX_NET_BACKEND_NATIVE,      /**< Built-in HTTP/1.1 over TCP; http:// only. */
    XX_NET_BACKEND_WINHTTP,     /**< Windows WinHTTP. */
    XX_NET_BACKEND_CURL         /**< libcurl, loaded with dlopen()/LoadLibrary(). */
} xx_net_backend_t;

/** @brief How the request reaches the network. */
typedef enum xx_net_proxy_mode_e {
    XX_NET_PROXY_SYSTEM = 0, /**< Platform configuration (WinHTTP: IE/PAC settings; curl: *_proxy variables). */
    XX_NET_PROXY_NONE,       /**< Always connect directly. */
    XX_NET_PROXY_URL         /**< Use xx_net_request_t::proxy ("http://host:port"). */
} xx_net_proxy_mode_t;

/** @brief Where the request body comes from. */
typedef enum xx_net_body_kind_e {
    XX_NET_BODY_NONE = 0,
    XX_NET_BODY_MEMORY, /**< body_data / body_size, borrowed. */
    XX_NET_BODY_DEVICE  /**< body_device, borrowed; read sequentially from body_device_offset. */
} xx_net_body_kind_t;

/** @brief Default limits. */
#define XX_NET_DEFAULT_CONNECT_TIMEOUT_MS 30000u
#define XX_NET_DEFAULT_TIMEOUT_MS 60000u
#define XX_NET_DEFAULT_MAX_REDIRECTS 10u
#define XX_NET_DEFAULT_MAX_BODY_SIZE (256ull * 1024ull * 1024ull)

/**
 * @brief An HTTP request. Initialise with xx_net_request_init(); every
 *        string field is owned, body sources and the sink are borrowed.
 */
typedef struct xx_net_request_s {
    char *method;             /**< NULL means "GET". Methods are case-sensitive tokens. */
    char *url;                /**< Absolute http:// or https:// URL. */
    xx_net_headers_t headers; /**< Host, Content-Length, Transfer-Encoding and Connection are managed and ignored here. */
    xx_net_body_kind_t body_kind;
    const void *body_data;
    size_t body_size;
    xx_io_device *body_device;
    int64_t body_device_offset;
    int64_t body_device_size;     /**< -1: up to the end of the device. */
    xx_io_device *sink;           /**< When set, a 2xx body is written here instead of xx_net_response_t::body. */
    uint64_t max_body_size;       /**< Limit for a body kept in memory; 0 = unlimited. */
    uint32_t connect_timeout_ms;  /**< Connection timeout in ms. Native TCP starts it after DNS. Curl caps it at LONG_MAX ms.
                                   *   With 0, curl uses its default and the other backends wait indefinitely. */
    uint32_t timeout_ms;          /**< Send/receive inactivity timeout in ms. 0 disables it. Curl rounds up to whole seconds. */
    uint32_t max_redirects;       /**< 0 returns 3xx responses to the caller unchanged. */
    bool allow_insecure_redirect; /**< Follow an https:// to http:// redirect. */
    bool verify_tls;              /**< Verify the server certificate and host name (default true). */
    xx_net_proxy_mode_t proxy_mode;
    char *proxy;      /**< For XX_NET_PROXY_URL. */
    char *user_agent; /**< NULL: "xxnetlib/<version>". Ignored when a User-Agent header is set. */
    xx_net_backend_t backend;
    xx_pd_struct *pd; /**< Optional progress and cancellation. */
} xx_net_request_t;

/** @brief The response to the last request of a redirect chain. */
typedef struct xx_net_response_s {
    int status_code;          /**< HTTP status, 0 when no response arrived. */
    char *reason;             /**< Reason phrase when the backend reports one, else NULL. */
    xx_net_headers_t headers; /**< Response header fields in arrival order. */
    xx_buf_t body;            /**< Body when it was not written to the request's sink. */
    uint64_t body_size;       /**< Body bytes received, wherever they went. */
    char *url;                /**< URL of the final response. */
    uint32_t redirect_count;  /**< Redirects followed. */
    xx_net_backend_t backend; /**< Backend that carried the exchange. */
    xx_net_status_t error;    /**< Same value xx_net_http_perform() returned. */
    char error_message[256];  /**< Detail for a transport error, "" on success. */
} xx_net_response_t;

/* ------------------------------------------------------------- request --- */

/** @brief Defaults: GET, no URL, timeouts and limits from XX_NET_DEFAULT_*, TLS verification on. Allocates nothing. */
XXNET_API void xx_net_request_init(xx_net_request_t *request);
XXNET_API void xx_net_request_free(xx_net_request_t *request);

/** @brief Copy @p method and @p url into the request. */
XXNET_API bool xx_net_request_setup(xx_net_request_t *request, const char *method, const char *url);

/** @brief Replace any header with the same name. */
XXNET_API bool xx_net_request_set_header(xx_net_request_t *request, const char *name, const char *value);

/** @brief Append a header; @p flags takes XX_NET_HEADER_SENSITIVE. */
XXNET_API bool xx_net_request_add_header(xx_net_request_t *request, const char *name, const char *value, uint32_t flags);

/** @brief "Authorization: Bearer <token>", marked sensitive. */
XXNET_API bool xx_net_request_set_bearer_token(xx_net_request_t *request, const char *token);

/** @brief "Authorization: Basic base64(user:password)", marked sensitive. */
XXNET_API bool xx_net_request_set_basic_auth(xx_net_request_t *request, const char *user, const char *password);

/** @brief Send @p size bytes at @p data (borrowed until perform returns). */
XXNET_API void xx_net_request_set_body(xx_net_request_t *request, const void *data, size_t size);

/**
 * @brief Send @p size bytes of @p device starting at @p offset (-1 = to the
 *        end). The device must report its size when @p size is -1, and must
 *        be seekable for a 307/308 redirect to replay the body.
 */
XXNET_API void xx_net_request_set_body_device(xx_net_request_t *request, xx_io_device *device, int64_t offset, int64_t size);

/* ------------------------------------------------------------ response --- */

XXNET_API void xx_net_response_init(xx_net_response_t *response);
XXNET_API void xx_net_response_free(xx_net_response_t *response);

/** @brief Transport succeeded and the status is 2xx. */
XXNET_API bool xx_net_response_ok(const xx_net_response_t *response);

/** @brief First response header named @p name, or NULL. */
XXNET_API const char *xx_net_response_header(const xx_net_response_t *response, const char *name);

/* ------------------------------------------------------------- perform --- */

/**
 * @brief Execute @p request.
 *
 * @p response must have been initialised; whatever it held is released
 * first. The return value is also stored in xx_net_response_t::error.
 */
XXNET_API xx_net_status_t xx_net_http_perform(const xx_net_request_t *request, xx_net_response_t *response);

/** @brief GET @p url into @p response with default settings. */
XXNET_API xx_net_status_t xx_net_http_get(const char *url, xx_net_response_t *response);

/**
 * @brief GET @p url into the file @p path.
 *
 * The file is written to a uniquely and exclusively created .part file in the
 * destination directory, then atomically replaces path only after a complete
 * 2xx response. Failure or cancellation preserves an existing destination and
 * removes only this call's temporary file; pre-existing .part files are kept.
 * @param status_code Optional; receives the HTTP status.
 */
XXNET_API xx_net_status_t xx_net_http_download(const char *url, const char *path, xx_pd_struct *pd, int *status_code);

/**
 * @brief xx_net_http_download() for a prepared request: its URL, method,
 *        headers, user agent, timeouts, proxy, backend and xx_pd_struct are
 *        used as given; its sink is replaced by the .part file and a body kept
 *        in memory (an error page) is limited to 1 MiB.
 * @param status_code Optional; receives the HTTP status.
 */
XXNET_API xx_net_status_t xx_net_http_download_request(const xx_net_request_t *request, const char *path, int *status_code);

/**
 * @brief True when GET @p url completes with a status below 400, which is
 *        what XOnlineTools::isPagePresent() reports.
 */
XXNET_API bool xx_net_http_url_exists(const char *url);

/* ------------------------------------------------------------ backends --- */

/** @brief Whether @p backend is compiled in and usable now (libcurl found, ...). */
XXNET_API bool xx_net_backend_available(xx_net_backend_t backend);

/** @brief The backend XX_NET_BACKEND_DEFAULT resolves to. */
XXNET_API xx_net_backend_t xx_net_backend_default(void);

/** @brief "native", "winhttp", "curl" or "default". */
XXNET_API const char *xx_net_backend_name(xx_net_backend_t backend);

/** @brief Standard reason phrase for @p status_code, "" when unknown. */
XXNET_API const char *xx_net_http_reason_phrase(int status_code);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_HTTP_H */
