/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/*
 * libcurl backend, loaded at run time.
 *
 * Linking libcurl would make its development package a build requirement and
 * its shared library a hard start-up dependency. Instead the library is
 * opened with dlopen()/LoadLibrary() on first use; if it is missing the
 * backend reports itself unavailable and XX_NET_BACKEND_DEFAULT falls back
 * to the native backend. libcurl.so.4 ships with practically every Linux
 * distribution and libcurl.4.dylib with macOS.
 *
 * Only the handful of entry points and option numbers used below are
 * declared here. Their values are part of libcurl's stable ABI (option
 * numbers are never reused), see include/curl/curl.h.
 */

#include <limits.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#include <pthread.h>
#endif

#include "../xx_net_internal.h"

/* --- The libcurl ABI subset this backend uses --------------------------- */

typedef void xx_curl_t;
typedef int xx_curl_code_t;
typedef long long xx_curl_off_t;

struct xx_curl_slist {
    char *data;
    struct xx_curl_slist *next;
};

#define XX_CURLE_OK 0
#define XX_CURLE_UNSUPPORTED_PROTOCOL 1
#define XX_CURLE_URL_MALFORMAT 3
#define XX_CURLE_COULDNT_RESOLVE_PROXY 5
#define XX_CURLE_COULDNT_RESOLVE_HOST 6
#define XX_CURLE_COULDNT_CONNECT 7
#define XX_CURLE_WEIRD_SERVER_REPLY 8
#define XX_CURLE_HTTP2 16
#define XX_CURLE_PARTIAL_FILE 18
#define XX_CURLE_WRITE_ERROR 23
#define XX_CURLE_READ_ERROR 26
#define XX_CURLE_OUT_OF_MEMORY 27
#define XX_CURLE_OPERATION_TIMEDOUT 28
#define XX_CURLE_SSL_CONNECT_ERROR 35
#define XX_CURLE_ABORTED_BY_CALLBACK 42
#define XX_CURLE_GOT_NOTHING 52
#define XX_CURLE_SEND_ERROR 55
#define XX_CURLE_RECV_ERROR 56
#define XX_CURLE_SSL_CERTPROBLEM 58
#define XX_CURLE_SSL_CIPHER 59
#define XX_CURLE_PEER_FAILED_VERIFICATION 60
#define XX_CURLE_SSL_CACERT_BADFILE 77
#define XX_CURLE_SSL_ISSUER_ERROR 83
#define XX_CURLE_HTTP2_STREAM 92

#define XX_CURLOPT_WRITEDATA 10001
#define XX_CURLOPT_URL 10002
#define XX_CURLOPT_PROXY 10004
#define XX_CURLOPT_READDATA 10009
#define XX_CURLOPT_ERRORBUFFER 10010
#define XX_CURLOPT_WRITEFUNCTION 20011
#define XX_CURLOPT_READFUNCTION 20012
#define XX_CURLOPT_POSTFIELDS 10015
#define XX_CURLOPT_LOW_SPEED_LIMIT 19
#define XX_CURLOPT_LOW_SPEED_TIME 20
#define XX_CURLOPT_HTTPHEADER 10023
#define XX_CURLOPT_HEADERDATA 10029
#define XX_CURLOPT_CUSTOMREQUEST 10036
#define XX_CURLOPT_NOPROGRESS 43
#define XX_CURLOPT_NOBODY 44
#define XX_CURLOPT_UPLOAD 46
#define XX_CURLOPT_POST 47
#define XX_CURLOPT_FOLLOWLOCATION 52
#define XX_CURLOPT_XFERINFODATA 10057
#define XX_CURLOPT_SSL_VERIFYPEER 64
#define XX_CURLOPT_HEADERFUNCTION 20079
#define XX_CURLOPT_HTTPGET 80
#define XX_CURLOPT_SSL_VERIFYHOST 81
#define XX_CURLOPT_NOSIGNAL 99
#define XX_CURLOPT_INFILESIZE_LARGE 30115
#define XX_CURLOPT_POSTFIELDSIZE_LARGE 30120
#define XX_CURLOPT_CONNECTTIMEOUT_MS 156
#define XX_CURLOPT_XFERINFOFUNCTION 20219
#define XX_CURLOPT_SUPPRESS_CONNECT_HEADERS 265

#define XX_CURL_GLOBAL_DEFAULT 3L
#define XX_CURL_READFUNC_ABORT 0x10000000
#define XX_CURL_ERROR_SIZE 256

typedef size_t (*xx_curl_data_fn)(char *data, size_t size, size_t count, void *user);
typedef int (*xx_curl_xferinfo_fn)(void *user, xx_curl_off_t download_total, xx_curl_off_t download_now, xx_curl_off_t upload_total, xx_curl_off_t upload_now);

typedef struct xx_curl_api_s {
    xx_curl_code_t (*global_init)(long flags);
    xx_curl_t *(*easy_init)(void);
    xx_curl_code_t (*easy_setopt)(xx_curl_t *curl, int option, ...);
    xx_curl_code_t (*easy_perform)(xx_curl_t *curl);
    void (*easy_cleanup)(xx_curl_t *curl);
    const char *(*easy_strerror)(xx_curl_code_t code);
    struct xx_curl_slist *(*slist_append)(struct xx_curl_slist *list, const char *text);
    void (*slist_free_all)(struct xx_curl_slist *list);
    bool loaded;
} xx_curl_api_t;

static xx_curl_api_t g_curl;

/* --- Loading ------------------------------------------------------------- */

#if defined(_WIN32)
typedef HMODULE xx_curl_module_t;
typedef FARPROC xx_curl_symbol_t;

static xx_curl_module_t xx_curl_open_module(void)
{
    static const char *const names[] = {"libcurl.dll", "libcurl-x64.dll", "libcurl-4.dll"};

    /* The application directory and System32 only: never the current
     * directory, where anyone could plant a libcurl.dll. */
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        HMODULE module = LoadLibraryExA(names[i], NULL, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);

        if (module) {
            return module;
        }
    }

    return NULL;
}

static xx_curl_symbol_t xx_curl_symbol(xx_curl_module_t module, const char *name)
{
    return GetProcAddress(module, name);
}
#else
typedef void *xx_curl_module_t;
typedef void *xx_curl_symbol_t;

/* Where each platform looks, and why no name below can come from the current
 * directory:
 *
 * macOS: absolute paths only. For a bare leaf name dyld searches
 * DYLD_LIBRARY_PATH, the LC_RPATHs and then the CURRENT DIRECTORY of any
 * process that is not restricted (an ad-hoc signed build without the hardened
 * runtime is not), so a libcurl.4.dylib planted in a folder of samples would
 * be loaded. Every macOS since 10.x ships libcurl in /usr/lib, which SIP
 * protects; since 11 it lives in the dyld shared cache and dlopen still
 * resolves the path.
 *
 * Linux and the other ELF systems: leaf sonames. glibc and musl look in
 * LD_LIBRARY_PATH, the caller's DT_RPATH/DT_RUNPATH, ld.so.cache and the
 * default system folders, never in the current directory as such; only an
 * empty or "." element of LD_LIBRARY_PATH (or a relative RUNPATH) would add
 * it, and that is the environment's choice, made for every library the
 * process loads. Absolute paths would instead tie the lookup to one
 * distribution's multiarch layout. */
static xx_curl_module_t xx_curl_open_module(void)
{
    static const char *const names[] = {
#if defined(__APPLE__)
        "/usr/lib/libcurl.4.dylib",
        "/usr/lib/libcurl.dylib",
#else
        "libcurl.so.4",
        "libcurl-gnutls.so.4",
        "libcurl-nss.so.4",
        "libcurl.so",
#endif
    };

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        void *module = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);

        if (module) {
            return module;
        }
    }

    return NULL;
}

static xx_curl_symbol_t xx_curl_symbol(xx_curl_module_t module, const char *name)
{
    return dlsym(module, name);
}
#endif

/* Copy the platform's symbol pointer into the corresponding libcurl function pointer. */
#define XX_CURL_BIND(field, name)                                  \
    do {                                                           \
        xx_curl_symbol_t symbol = xx_curl_symbol(module, name);    \
        if (!symbol) return;                                       \
        xx_mem_copy(&g_curl.field, &symbol, sizeof(g_curl.field)); \
    } while (0)

static void xx_curl_load(void)
{
    xx_curl_module_t module = xx_curl_open_module();

    if (!module) {
        return;
    }

    /* The module stays loaded for the life of the process. */
    XX_CURL_BIND(global_init, "curl_global_init");
    XX_CURL_BIND(easy_init, "curl_easy_init");
    XX_CURL_BIND(easy_setopt, "curl_easy_setopt");
    XX_CURL_BIND(easy_perform, "curl_easy_perform");
    XX_CURL_BIND(easy_cleanup, "curl_easy_cleanup");
    XX_CURL_BIND(easy_strerror, "curl_easy_strerror");
    XX_CURL_BIND(slist_append, "curl_slist_append");
    XX_CURL_BIND(slist_free_all, "curl_slist_free_all");

    g_curl.loaded = g_curl.global_init(XX_CURL_GLOBAL_DEFAULT) == XX_CURLE_OK;
}

#if defined(_WIN32)
static INIT_ONCE g_curl_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK xx_curl_load_once(PINIT_ONCE once, PVOID parameter, PVOID *context)
{
    (void)once;
    (void)parameter;
    (void)context;
    xx_curl_load();
    return TRUE;
}

static bool xx_curl_ready(void)
{
    InitOnceExecuteOnce(&g_curl_once, xx_curl_load_once, NULL, NULL);
    return g_curl.loaded;
}
#else
static pthread_once_t g_curl_once = PTHREAD_ONCE_INIT;

static bool xx_curl_ready(void)
{
    pthread_once(&g_curl_once, xx_curl_load);
    return g_curl.loaded;
}
#endif

/* --- Exchange ------------------------------------------------------------ */

typedef struct xx_curl_state_s {
    xx_net_transfer_t *transfer;
    int code;
    bool in_block;
    bool aborted;
    uint64_t sent;
} xx_curl_state_t;

static bool xx_curl_available(void)
{
    return xx_curl_ready();
}

static size_t xx_curl_on_header(char *data, size_t size, size_t count, void *user)
{
    xx_curl_state_t *state = (xx_curl_state_t *)user;
    size_t length = size * count;
    size_t line = length;

    while (line && ((data[line - 1] == '\r') || (data[line - 1] == '\n'))) {
        line--;
    }

    if ((line >= 5) && (xx_rt_memcmp(data, "HTTP/", 5) == 0)) {
        /* "HTTP/1.1 200 OK", or "HTTP/2 200" without a reason. */
        size_t p = 5;
        int code = 0;
        const char *reason = NULL;
        size_t reason_size = 0;

        while ((p < line) && (data[p] != ' ')) {
            p++;
        }

        if ((p + 4 <= line) && (data[p + 1] >= '0') && (data[p + 1] <= '9') && (data[p + 2] >= '0') && (data[p + 2] <= '9') && (data[p + 3] >= '0') &&
            (data[p + 3] <= '9')) {
            code = (data[p + 1] - '0') * 100 + (data[p + 2] - '0') * 10 + (data[p + 3] - '0');
            reason = data + p + 4;
            reason_size = line - p - 4;
        }

        state->code = code;
        state->in_block = true;

        if (!xx_net_transfer_status(state->transfer, code, reason, reason_size)) {
            state->aborted = true;
            return 0;
        }

        return length;
    }

    if (!line) {
        /* End of a header block. 1xx blocks are followed by another one. */
        if (state->in_block && (state->code >= 200)) {
            state->in_block = false;

            if (!xx_net_transfer_headers_done(state->transfer)) {
                state->aborted = true;
                return 0;
            }
        }

        return length;
    }

    if (state->in_block) {
        size_t colon = 0;

        while ((colon < line) && (data[colon] != ':')) {
            colon++;
        }

        if ((colon < line) && !xx_net_transfer_header(state->transfer, data, colon, data + colon + 1, line - colon - 1)) {
            state->aborted = true;
            return 0;
        }
    }

    return length;
}

static size_t xx_curl_on_body(char *data, size_t size, size_t count, void *user)
{
    xx_curl_state_t *state = (xx_curl_state_t *)user;
    size_t length = size * count;

    if (!xx_net_transfer_body(state->transfer, data, length)) {
        state->aborted = true;
        return 0;
    }

    return length;
}

static size_t xx_curl_on_read(char *data, size_t size, size_t count, void *user)
{
    xx_curl_state_t *state = (xx_curl_state_t *)user;
    size_t read = 0;

    if (!xx_net_transfer_read_body(state->transfer, data, size * count, &read)) {
        state->aborted = true;
        return XX_CURL_READFUNC_ABORT;
    }

    state->sent += read;

    if (read && !xx_net_transfer_upload_progress(state->transfer, state->sent)) {
        state->aborted = true;
        return XX_CURL_READFUNC_ABORT;
    }

    return read;
}

static int xx_curl_on_progress(void *user, xx_curl_off_t download_total, xx_curl_off_t download_now, xx_curl_off_t upload_total, xx_curl_off_t upload_now)
{
    xx_curl_state_t *state = (xx_curl_state_t *)user;

    (void)download_total;
    (void)download_now;
    (void)upload_total;
    (void)upload_now;

    if (xx_net_transfer_cancelled(state->transfer)) {
        state->aborted = true;
        return 1;
    }

    return 0;
}

static xx_net_status_t xx_curl_map(xx_curl_code_t code)
{
    switch (code) {
        case XX_CURLE_OK: return XX_NET_OK;
        case XX_CURLE_UNSUPPORTED_PROTOCOL: return XX_NET_ERROR_UNSUPPORTED;
        case XX_CURLE_URL_MALFORMAT: return XX_NET_ERROR_INVALID_URL;
        case XX_CURLE_COULDNT_RESOLVE_PROXY:
        case XX_CURLE_COULDNT_RESOLVE_HOST: return XX_NET_ERROR_RESOLVE;
        case XX_CURLE_COULDNT_CONNECT: return XX_NET_ERROR_CONNECT;
        case XX_CURLE_WEIRD_SERVER_REPLY:
        case XX_CURLE_HTTP2:
        case XX_CURLE_HTTP2_STREAM: return XX_NET_ERROR_PROTOCOL;
        case XX_CURLE_PARTIAL_FILE:
        case XX_CURLE_GOT_NOTHING:
        case XX_CURLE_RECV_ERROR: return XX_NET_ERROR_RECEIVE;
        case XX_CURLE_SEND_ERROR: return XX_NET_ERROR_SEND;
        case XX_CURLE_WRITE_ERROR:
        case XX_CURLE_READ_ERROR: return XX_NET_ERROR_IO;
        case XX_CURLE_OUT_OF_MEMORY: return XX_NET_ERROR_NO_MEMORY;
        case XX_CURLE_OPERATION_TIMEDOUT: return XX_NET_ERROR_TIMEOUT;
        case XX_CURLE_ABORTED_BY_CALLBACK: return XX_NET_ERROR_CANCELLED;
        case XX_CURLE_SSL_CONNECT_ERROR:
        case XX_CURLE_SSL_CERTPROBLEM:
        case XX_CURLE_SSL_CIPHER:
        case XX_CURLE_PEER_FAILED_VERIFICATION:
        case XX_CURLE_SSL_CACERT_BADFILE:
        case XX_CURLE_SSL_ISSUER_ERROR: return XX_NET_ERROR_TLS;
        default: return XX_NET_ERROR_BACKEND;
    }
}

static bool xx_curl_append(struct xx_curl_slist **list, const char *text)
{
    struct xx_curl_slist *next = g_curl.slist_append(*list, text);

    if (!next) {
        return false;
    }

    *list = next;

    return true;
}

static xx_net_status_t xx_curl_exchange(const xx_net_exchange_t *exchange, xx_net_transfer_t *transfer)
{
    xx_curl_state_t state;
    struct xx_curl_slist *headers = NULL;
    char error_buffer[XX_CURL_ERROR_SIZE];
    xx_curl_t *curl;
    xx_curl_code_t code;
    xx_net_status_t status = XX_NET_OK;
    bool is_get = xx_str_equals(exchange->method, "GET");
    bool is_post = xx_str_equals(exchange->method, "POST");

    if (!xx_curl_ready()) {
        return xx_net_transfer_fail(transfer, XX_NET_ERROR_UNSUPPORTED, "libcurl could not be loaded");
    }

    curl = g_curl.easy_init();

    if (!curl) {
        return xx_net_transfer_fail(transfer, XX_NET_ERROR_BACKEND, "curl_easy_init failed");
    }

    xx_mem_zero(&state, sizeof(state));
    state.transfer = transfer;
    error_buffer[0] = '\0';

    for (size_t i = 0; i < xx_net_headers_count(exchange->headers); i++) {
        const xx_net_header_t *header = xx_net_headers_at(exchange->headers, i);
        char *line = xx_str_concat3(header->name, ": ", header->value);
        bool added = line && xx_curl_append(&headers, line);

        xx_str_free(line);

        if (!added) {
            status = XX_NET_ERROR_NO_MEMORY;
            break;
        }
    }

    /* curl would otherwise wait for "100 Continue" before large bodies and
     * label every POST as a form; neither is wanted. */
    if ((status == XX_NET_OK) && !xx_curl_append(&headers, "Expect:")) {
        status = XX_NET_ERROR_NO_MEMORY;
    }

    if ((status == XX_NET_OK) && exchange->has_body && !xx_net_headers_get(exchange->headers, "Content-Type") && !xx_curl_append(&headers, "Content-Type:")) {
        status = XX_NET_ERROR_NO_MEMORY;
    }

    if (status == XX_NET_OK) {
        g_curl.easy_setopt(curl, XX_CURLOPT_URL, exchange->url_text);
        g_curl.easy_setopt(curl, XX_CURLOPT_ERRORBUFFER, error_buffer);
        g_curl.easy_setopt(curl, XX_CURLOPT_NOSIGNAL, 1L);
        g_curl.easy_setopt(curl, XX_CURLOPT_FOLLOWLOCATION, 0L);
        g_curl.easy_setopt(curl, XX_CURLOPT_SUPPRESS_CONNECT_HEADERS, 1L);
        g_curl.easy_setopt(curl, XX_CURLOPT_HTTPHEADER, headers);
        g_curl.easy_setopt(curl, XX_CURLOPT_HEADERFUNCTION, (xx_curl_data_fn)xx_curl_on_header);
        g_curl.easy_setopt(curl, XX_CURLOPT_HEADERDATA, &state);
        g_curl.easy_setopt(curl, XX_CURLOPT_WRITEFUNCTION, (xx_curl_data_fn)xx_curl_on_body);
        g_curl.easy_setopt(curl, XX_CURLOPT_WRITEDATA, &state);
        g_curl.easy_setopt(curl, XX_CURLOPT_NOPROGRESS, 0L);
        g_curl.easy_setopt(curl, XX_CURLOPT_XFERINFOFUNCTION, (xx_curl_xferinfo_fn)xx_curl_on_progress);
        g_curl.easy_setopt(curl, XX_CURLOPT_XFERINFODATA, &state);
        g_curl.easy_setopt(curl, XX_CURLOPT_SSL_VERIFYPEER, exchange->verify_tls ? 1L : 0L);
        g_curl.easy_setopt(curl, XX_CURLOPT_SSL_VERIFYHOST, exchange->verify_tls ? 2L : 0L);

        if (exchange->connect_timeout_ms) {
            uint32_t timeout_ms = exchange->connect_timeout_ms;
#if LONG_MAX < UINT32_MAX
            /* libcurl accepts milliseconds as a signed long. */
            if (timeout_ms > LONG_MAX) timeout_ms = LONG_MAX;
#endif
            g_curl.easy_setopt(curl, XX_CURLOPT_CONNECTTIMEOUT_MS, (long)timeout_ms);
        }

        if (exchange->timeout_ms) {
            /* Abort when fewer than 1 byte/s moves for the timeout period. */
            long seconds = 1L + (long)((exchange->timeout_ms - 1u) / 1000u);
            g_curl.easy_setopt(curl, XX_CURLOPT_LOW_SPEED_LIMIT, 1L);
            g_curl.easy_setopt(curl, XX_CURLOPT_LOW_SPEED_TIME, seconds);
        }

        if (exchange->proxy_mode == XX_NET_PROXY_NONE) {
            g_curl.easy_setopt(curl, XX_CURLOPT_PROXY, "");
        } else if ((exchange->proxy_mode == XX_NET_PROXY_URL) && exchange->proxy_text) {
            g_curl.easy_setopt(curl, XX_CURLOPT_PROXY, exchange->proxy_text);
        }

        if (exchange->is_head) {
            g_curl.easy_setopt(curl, XX_CURLOPT_NOBODY, 1L);
        } else if (is_get && !exchange->has_body) {
            g_curl.easy_setopt(curl, XX_CURLOPT_HTTPGET, 1L);
        } else if (is_post) {
            g_curl.easy_setopt(curl, XX_CURLOPT_POST, 1L);

            if (exchange->body_size) {
                g_curl.easy_setopt(curl, XX_CURLOPT_READFUNCTION, (xx_curl_data_fn)xx_curl_on_read);
                g_curl.easy_setopt(curl, XX_CURLOPT_READDATA, &state);
                g_curl.easy_setopt(curl, XX_CURLOPT_POSTFIELDSIZE_LARGE, (xx_curl_off_t)exchange->body_size);
            } else {
                g_curl.easy_setopt(curl, XX_CURLOPT_POSTFIELDS, "");
                g_curl.easy_setopt(curl, XX_CURLOPT_POSTFIELDSIZE_LARGE, (xx_curl_off_t)0);
            }
        } else {
            g_curl.easy_setopt(curl, XX_CURLOPT_CUSTOMREQUEST, exchange->method);

            if (exchange->has_body) {
                g_curl.easy_setopt(curl, XX_CURLOPT_UPLOAD, 1L);
                g_curl.easy_setopt(curl, XX_CURLOPT_READFUNCTION, (xx_curl_data_fn)xx_curl_on_read);
                g_curl.easy_setopt(curl, XX_CURLOPT_READDATA, &state);
                g_curl.easy_setopt(curl, XX_CURLOPT_INFILESIZE_LARGE, (xx_curl_off_t)exchange->body_size);
            }
        }

        code = g_curl.easy_perform(curl);

        if (state.aborted) {
            status = xx_net_transfer_abort_status(transfer);
        } else if (code != XX_CURLE_OK) {
            status = xx_net_transfer_fail(transfer, xx_curl_map(code), "libcurl error %d: %s", code, error_buffer[0] ? error_buffer : g_curl.easy_strerror(code));
        } else if (state.in_block) {
            /* A body-less response may end without the blank line reaching us. */
            if ((state.code >= 200) && !xx_net_transfer_headers_done(transfer)) {
                status = xx_net_transfer_abort_status(transfer);
            }
        }
    }

    g_curl.slist_free_all(headers);
    g_curl.easy_cleanup(curl);

    return status;
}

const xx_net_backend_ops_t xx_net_backend_curl = {XX_NET_BACKEND_CURL, "curl", xx_curl_available, xx_curl_exchange};
