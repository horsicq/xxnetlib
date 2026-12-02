/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_internal.h"

#define XX_NET_DEFAULT_USER_AGENT "xxnetlib/" XXNETLIB_VERSION_STRING

struct xx_net_transfer_s {
    const xx_net_request_t *request;
    xx_net_response_t *response;
    bool is_head;

    /* Request body of the current hop. */
    const uint8_t *body_data;
    xx_io_device *body_device;
    uint64_t body_size;
    uint64_t body_read;

    /* Final response handling. */
    bool headers_done;
    bool follow;
    bool to_sink;
    bool content_length_known;
    uint64_t content_length;

    int upload_level;
    int download_level;
    xx_net_status_t abort_status;
};

/* ------------------------------------------------------------- backends --- */

static const xx_net_backend_ops_t *xx_net_backend_ops(xx_net_backend_t backend)
{
    switch (backend) {
        case XX_NET_BACKEND_DEFAULT:
#if defined(XXNETLIB_WITH_WINHTTP)
            return &xx_net_backend_winhttp;
#else
#if defined(XXNETLIB_WITH_CURL)
            if (xx_net_backend_curl.available()) {
                return &xx_net_backend_curl;
            }
#endif
            return &xx_net_backend_native;
#endif
        case XX_NET_BACKEND_NATIVE: return &xx_net_backend_native;
        case XX_NET_BACKEND_WINHTTP:
#if defined(XXNETLIB_WITH_WINHTTP)
            return &xx_net_backend_winhttp;
#else
            return NULL;
#endif
        case XX_NET_BACKEND_CURL:
#if defined(XXNETLIB_WITH_CURL)
            return &xx_net_backend_curl;
#else
            return NULL;
#endif
    }

    return NULL;
}

bool xx_net_backend_available(xx_net_backend_t backend)
{
    const xx_net_backend_ops_t *ops = xx_net_backend_ops(backend);

    return ops && ops->available();
}

xx_net_backend_t xx_net_backend_default(void)
{
    return xx_net_backend_ops(XX_NET_BACKEND_DEFAULT)->id;
}

const char *xx_net_backend_name(xx_net_backend_t backend)
{
    switch (backend) {
        case XX_NET_BACKEND_DEFAULT: return "default";
        case XX_NET_BACKEND_NATIVE: return "native";
        case XX_NET_BACKEND_WINHTTP: return "winhttp";
        case XX_NET_BACKEND_CURL: return "curl";
    }

    return "unknown";
}

/* -------------------------------------------------------------- request --- */

void xx_net_request_init(xx_net_request_t *request)
{
    if (!request) {
        return;
    }

    xx_mem_zero(request, sizeof(*request));
    xx_net_headers_init(&request->headers);
    request->body_device_size = -1;
    request->max_body_size = XX_NET_DEFAULT_MAX_BODY_SIZE;
    request->connect_timeout_ms = XX_NET_DEFAULT_CONNECT_TIMEOUT_MS;
    request->timeout_ms = XX_NET_DEFAULT_TIMEOUT_MS;
    request->max_redirects = XX_NET_DEFAULT_MAX_REDIRECTS;
    request->verify_tls = true;
}

void xx_net_request_free(xx_net_request_t *request)
{
    if (!request) {
        return;
    }

    xx_str_free(request->method);
    xx_str_free(request->url);
    xx_str_free(request->proxy);
    xx_str_free(request->user_agent);
    xx_net_headers_free(&request->headers);
    xx_net_request_init(request);
}

bool xx_net_request_setup(xx_net_request_t *request, const char *method, const char *url)
{
    char *new_method;
    char *new_url;

    if (!request || !url) {
        return false;
    }

    new_method = xx_str_dup(method ? method : "GET");
    new_url = xx_str_dup(url);

    if (!new_method || !new_url) {
        xx_str_free(new_method);
        xx_str_free(new_url);
        return false;
    }

    xx_str_free(request->method);
    xx_str_free(request->url);
    request->method = new_method;
    request->url = new_url;

    return true;
}

bool xx_net_request_set_header(xx_net_request_t *request, const char *name, const char *value)
{
    return request && xx_net_headers_set(&request->headers, name, value, 0);
}

bool xx_net_request_add_header(xx_net_request_t *request, const char *name, const char *value, uint32_t flags)
{
    return request && xx_net_headers_add(&request->headers, name, value, flags);
}

bool xx_net_request_set_bearer_token(xx_net_request_t *request, const char *token)
{
    char *value;
    bool result;

    if (!request || !token) {
        return false;
    }

    value = xx_str_concat("Bearer ", token);
    result = value && xx_net_headers_set(&request->headers, "Authorization", value, XX_NET_HEADER_SENSITIVE);
    xx_str_free(value);

    return result;
}

static char *xx_net_basic_auth_value(const char *user, const char *password)
{
    char *pair = xx_str_concat3(user, ":", password ? password : "");
    char *encoded = NULL;
    char *value = NULL;

    if (pair) {
        encoded = xx_net_base64_encode(pair, xx_str_len(pair), false, true);
        xx_mem_zero(pair, xx_str_len(pair));
    }

    if (encoded) {
        value = xx_str_concat("Basic ", encoded);
    }

    xx_str_free(pair);
    xx_mem_free(encoded);

    return value;
}

bool xx_net_request_set_basic_auth(xx_net_request_t *request, const char *user, const char *password)
{
    char *value;
    bool result;

    if (!request || !user) {
        return false;
    }

    value = xx_net_basic_auth_value(user, password);
    result = value && xx_net_headers_set(&request->headers, "Authorization", value, XX_NET_HEADER_SENSITIVE);
    xx_str_free(value);

    return result;
}

void xx_net_request_set_body(xx_net_request_t *request, const void *data, size_t size)
{
    if (request) {
        request->body_kind = XX_NET_BODY_MEMORY;
        request->body_data = data;
        request->body_size = size;
        request->body_device = NULL;
    }
}

void xx_net_request_set_body_device(xx_net_request_t *request, xx_io_device *device, int64_t offset, int64_t size)
{
    if (request) {
        request->body_kind = XX_NET_BODY_DEVICE;
        request->body_device = device;
        request->body_device_offset = offset;
        request->body_device_size = size;
        request->body_data = NULL;
        request->body_size = 0;
    }
}

/* ------------------------------------------------------------- response --- */

void xx_net_response_init(xx_net_response_t *response)
{
    if (!response) {
        return;
    }

    xx_mem_zero(response, sizeof(*response));
    xx_net_headers_init(&response->headers);
    xx_buf_init(&response->body);
}

void xx_net_response_free(xx_net_response_t *response)
{
    if (!response) {
        return;
    }

    xx_str_free(response->reason);
    xx_str_free(response->url);
    xx_net_headers_free(&response->headers);
    xx_buf_free(&response->body);
    xx_net_response_init(response);
}

bool xx_net_response_ok(const xx_net_response_t *response)
{
    return response && (response->error == XX_NET_OK) && (response->status_code >= 200) && (response->status_code <= 299);
}

const char *xx_net_response_header(const xx_net_response_t *response, const char *name)
{
    return response ? xx_net_headers_get(&response->headers, name) : NULL;
}

/* ------------------------------------------------------------- transfer --- */

static bool xx_net_transfer_abort(xx_net_transfer_t *transfer, xx_net_status_t status, const char *message)
{
    if (transfer->abort_status == XX_NET_OK) {
        transfer->abort_status = status;
        xx_net_format(transfer->response->error_message, sizeof(transfer->response->error_message), "%s", message);
    }

    return false;
}

bool xx_net_transfer_cancelled(xx_net_transfer_t *transfer)
{
    if (xx_pd_is_stopped(transfer->request->pd)) {
        xx_net_transfer_abort(transfer, XX_NET_ERROR_CANCELLED, "Cancelled");
        return true;
    }

    return false;
}

xx_net_status_t xx_net_transfer_abort_status(const xx_net_transfer_t *transfer)
{
    return (transfer->abort_status != XX_NET_OK) ? transfer->abort_status : XX_NET_ERROR_BACKEND;
}

const xx_net_headers_t *xx_net_transfer_response_headers(const xx_net_transfer_t *transfer)
{
    return &transfer->response->headers;
}

int xx_net_transfer_status_code(const xx_net_transfer_t *transfer)
{
    return transfer->response->status_code;
}

const xx_pd_struct *xx_net_transfer_pd(const xx_net_transfer_t *transfer)
{
    return transfer->request->pd;
}

xx_net_status_t xx_net_transfer_fail(xx_net_transfer_t *transfer, xx_net_status_t status, const char *format, ...)
{
    XX_RT_VA_LIST args;
    char *message = transfer->response->error_message;

    /* A callback that aborted already said why; keep its status and text. */
    if (transfer->abort_status != XX_NET_OK) {
        return transfer->abort_status;
    }

    XX_RT_VA_START(args, format);
    xx_rt_vsnprintf(message, sizeof(transfer->response->error_message), format, args);
    XX_RT_VA_END(args);
    message[sizeof(transfer->response->error_message) - 1] = '\0';

    return status;
}

bool xx_net_transfer_status(xx_net_transfer_t *transfer, int status_code, const char *reason, size_t reason_size)
{
    xx_net_response_t *response = transfer->response;

    if ((status_code < 100) || (status_code > 999)) {
        return xx_net_transfer_abort(transfer, XX_NET_ERROR_PROTOCOL, "Invalid HTTP status code");
    }

    response->status_code = status_code;
    xx_str_free(response->reason);
    response->reason = NULL;

    if (reason) {
        xx_net_trim_ows(&reason, &reason_size);

        if (reason_size) {
            response->reason = xx_net_strndup(reason, reason_size);
        }
    }

    xx_net_headers_clear(&response->headers);
    transfer->headers_done = false;

    return true;
}

bool xx_net_transfer_header(xx_net_transfer_t *transfer, const char *name, size_t name_size, const char *value, size_t value_size)
{
    char *name_copy;
    char *value_copy;
    bool result = true;

    xx_net_trim_ows(&name, &name_size);
    xx_net_trim_ows(&value, &value_size);

    name_copy = xx_net_strndup(name, name_size);
    value_copy = xx_net_strndup(value, value_size);

    if (!name_copy || !value_copy) {
        xx_str_free(name_copy);
        xx_str_free(value_copy);
        return xx_net_transfer_abort(transfer, XX_NET_ERROR_NO_MEMORY, "Out of memory");
    }

    /* A field the list would refuse is a malformed line from the server:
     * drop it rather than failing a response that is otherwise usable. */
    for (size_t i = 0; i < value_size; i++) {
        unsigned char c = (unsigned char)value_copy[i];

        if (((c < 0x20) && (c != '\t')) || (c == 0x7F)) {
            value_copy[i] = ' ';
        }
    }

    if (xx_net_header_name_valid(name_copy)) {
        result = xx_net_headers_add(&transfer->response->headers, name_copy, value_copy, 0);
    }

    xx_str_free(name_copy);
    xx_str_free(value_copy);

    return result ? true : xx_net_transfer_abort(transfer, XX_NET_ERROR_NO_MEMORY, "Out of memory");
}

bool xx_net_transfer_header_block(xx_net_transfer_t *transfer, const char *block, size_t size)
{
    xx_buf_t value;
    const char *name = NULL;
    size_t name_size = 0;
    size_t position = 0;
    bool first = true;
    bool result = true;

    xx_buf_init(&value);

    while (result && (position < size)) {
        size_t end = position;
        size_t line_size;
        const char *line = block + position;

        while ((end < size) && (block[end] != '\n')) {
            end++;
        }

        line_size = end - position;
        position = (end < size) ? (end + 1) : end;

        if (line_size && (line[line_size - 1] == '\r')) {
            line_size--;
        }

        if (first) {
            first = false;

            if ((line_size >= 5) && (xx_rt_memcmp(line, "HTTP/", 5) == 0)) {
                continue;
            }
        }

        if (line_size && ((line[0] == ' ') || (line[0] == '\t'))) {
            /* Obsolete line folding: continue the previous value. */
            if (name) {
                xx_buf_append_char(&value, ' ');
                xx_buf_append(&value, line, line_size);
            }

            continue;
        }

        if (name) {
            result = xx_net_transfer_header(transfer, name, name_size, value.data ? value.data : "", value.size);
            name = NULL;
        }

        if (line_size) {
            size_t colon = 0;

            while ((colon < line_size) && (line[colon] != ':')) {
                colon++;
            }

            if (colon < line_size) {
                name = line;
                name_size = colon;
                xx_buf_clear(&value);
                xx_buf_append(&value, line + colon + 1, line_size - colon - 1);
            }
        }
    }

    if (result && name) {
        result = xx_net_transfer_header(transfer, name, name_size, value.data ? value.data : "", value.size);
    }

    if (result && !xx_buf_ok(&value)) {
        result = xx_net_transfer_abort(transfer, XX_NET_ERROR_NO_MEMORY, "Out of memory");
    }

    xx_buf_free(&value);

    return result;
}

static bool xx_net_is_redirect(int status_code)
{
    return (status_code == 301) || (status_code == 302) || (status_code == 303) || (status_code == 307) || (status_code == 308);
}

bool xx_net_transfer_headers_done(xx_net_transfer_t *transfer)
{
    const xx_net_request_t *request = transfer->request;
    xx_net_response_t *response = transfer->response;
    const char *length;
    int status_code = response->status_code;

    if (status_code < 200) {
        /* An interim block the backend passed on; the final one follows. */
        return true;
    }

    transfer->headers_done = true;
    transfer->follow = xx_net_is_redirect(status_code) && (request->max_redirects > 0) && (xx_net_headers_get(&response->headers, "Location") != NULL);
    transfer->to_sink = !transfer->follow && request->sink && (status_code >= 200) && (status_code <= 299);
    transfer->content_length_known = false;
    transfer->content_length = 0;

    /* A HEAD or 304 Content-Length describes the selected representation.
     * Only bodies delivered to the caller need a limit or progress record. */
    if (transfer->follow || !xx_net_response_has_body(transfer->is_head, status_code)) {
        return !xx_net_transfer_cancelled(transfer);
    }

    length = xx_net_headers_get(&response->headers, "Content-Length");

    /* Transfer-Encoding takes precedence over Content-Length (RFC 9112 6.3).
     * Backends deliver decoded chunk payloads, not their framing bytes. */
    if (length && !xx_net_headers_get(&response->headers, "Transfer-Encoding")) {
        uint64_t value = 0;
        size_t size = xx_str_len(length);

        xx_net_trim_ows(&length, &size);

        if (xx_net_parse_u64(length, size, &value)) {
            transfer->content_length_known = true;
            transfer->content_length = value;
        }
    }

    if (transfer->download_level < 0) {
        transfer->download_level = xx_pd_enter_level(request->pd, transfer->content_length, "Downloading");
    }

    if (!transfer->to_sink && request->max_body_size && (transfer->content_length > request->max_body_size)) {
        return xx_net_transfer_abort(transfer, XX_NET_ERROR_BODY_TOO_LARGE, "Response body exceeds the configured limit");
    }

    return !xx_net_transfer_cancelled(transfer);
}

bool xx_net_transfer_body(xx_net_transfer_t *transfer, const void *data, size_t size)
{
    const xx_net_request_t *request = transfer->request;
    xx_net_response_t *response = transfer->response;

    if (xx_net_transfer_cancelled(transfer)) {
        return false;
    }

    if (transfer->follow || !size) {
        return true;
    }

    if (transfer->to_sink) {
        const uint8_t *bytes = (const uint8_t *)data;
        size_t left = size;

        while (left) {
            ssize_t written = xx_io_write(request->sink, bytes, left);

            if (written <= 0) {
                return xx_net_transfer_abort(transfer, XX_NET_ERROR_IO, "Cannot write the response body to the sink");
            }

            bytes += written;
            left -= (size_t)written;
        }
    } else {
        if (request->max_body_size && ((uint64_t)response->body.size + size > request->max_body_size)) {
            return xx_net_transfer_abort(transfer, XX_NET_ERROR_BODY_TOO_LARGE, "Response body exceeds the configured limit");
        }

        if (!xx_buf_append(&response->body, data, size)) {
            return xx_net_transfer_abort(transfer, XX_NET_ERROR_NO_MEMORY, "Out of memory");
        }
    }

    response->body_size += size;
    xx_pd_set_current(request->pd, transfer->download_level, response->body_size);

    return true;
}

bool xx_net_transfer_read_body(xx_net_transfer_t *transfer, void *buffer, size_t size, size_t *read)
{
    uint64_t left = transfer->body_size - transfer->body_read;
    size_t wanted = (left < size) ? (size_t)left : size;

    *read = 0;

    if (!wanted) {
        return true;
    }

    if (transfer->body_device) {
        size_t total = 0;

        while (total < wanted) {
            ssize_t got = xx_io_read(transfer->body_device, (uint8_t *)buffer + total, wanted - total);

            if (got < 0) {
                return xx_net_transfer_abort(transfer, XX_NET_ERROR_IO, "Cannot read the request body");
            }

            if (got == 0) {
                return xx_net_transfer_abort(transfer, XX_NET_ERROR_IO, "The request body ended before its declared size");
            }

            total += (size_t)got;
        }
    } else {
        xx_mem_copy(buffer, transfer->body_data + transfer->body_read, wanted);
    }

    transfer->body_read += wanted;
    *read = wanted;

    return true;
}

bool xx_net_transfer_upload_progress(xx_net_transfer_t *transfer, uint64_t sent)
{
    xx_pd_set_current(transfer->request->pd, transfer->upload_level, sent);

    return !xx_net_transfer_cancelled(transfer);
}

/* -------------------------------------------------------------- perform --- */

static bool xx_net_method_valid(const char *method)
{
    /* A method is a token; reuse the header-name grammar. */
    return xx_net_header_name_valid(method);
}

static bool xx_net_method_is(const char *method, const char *name)
{
    return xx_str_equals(method, name);
}

static xx_net_status_t xx_net_finish(xx_net_response_t *response, xx_net_status_t status, const char *message)
{
    response->error = status;

    if ((status != XX_NET_OK) && message && !response->error_message[0]) {
        xx_net_format(response->error_message, sizeof(response->error_message), "%s", message);
    }

    if (status == XX_NET_OK) {
        response->error_message[0] = '\0';
    }

    return status;
}

/* Remove the fields this library manages itself, then add the defaults. */
static bool xx_net_prepare_headers(const xx_net_request_t *request, xx_net_headers_t *headers)
{
    static const char *const managed[] = {"Host", "Content-Length", "Transfer-Encoding", "Connection", "Expect", "TE", "Upgrade", "Keep-Alive"};

    if (!xx_net_headers_copy(headers, &request->headers)) {
        return false;
    }

    for (size_t i = 0; i < sizeof(managed) / sizeof(managed[0]); i++) {
        xx_net_headers_remove(headers, managed[i]);
    }

    if (!xx_net_headers_get(headers, "User-Agent")) {
        if (!xx_net_headers_add(headers, "User-Agent", request->user_agent ? request->user_agent : XX_NET_DEFAULT_USER_AGENT, 0)) {
            return false;
        }
    }

    if (!xx_net_headers_get(headers, "Accept")) {
        if (!xx_net_headers_add(headers, "Accept", "*/*", 0)) {
            return false;
        }
    }

    return true;
}

/* Turn "user:password@" in a URL into a Basic Authorization field and
 * remove it from the URL, which backends would otherwise handle differently. */
static bool xx_net_apply_userinfo(xx_net_url_t *url, xx_net_headers_t *headers)
{
    bool result = true;

    if (!url->user) {
        return true;
    }

    if (!xx_net_headers_get(headers, "Authorization")) {
        char *user = xx_net_url_decode(url->user, false);
        char *password = url->password ? xx_net_url_decode(url->password, false) : NULL;
        char *value = user ? xx_net_basic_auth_value(user, password) : NULL;

        result = value && xx_net_headers_add(headers, "Authorization", value, XX_NET_HEADER_SENSITIVE);

        if (password) xx_mem_zero(password, xx_str_len(password));

        xx_mem_free(user);
        xx_mem_free(password);
        xx_str_free(value);
    }

    xx_str_free(url->user);
    xx_str_free(url->password);
    url->user = NULL;
    url->password = NULL;

    return result;
}

static void xx_net_strip_sensitive(xx_net_headers_t *headers)
{
    size_t i = 0;

    while (i < xx_list_count(&headers->list)) {
        const xx_net_header_t *header = (const xx_net_header_t *)xx_list_at(&headers->list, i);

        if (xx_net_header_is_sensitive(header)) {
            xx_list_remove_at(&headers->list, i);
        } else {
            i++;
        }
    }
}

static void xx_net_reset_hop(xx_net_response_t *response)
{
    response->status_code = 0;
    xx_str_free(response->reason);
    response->reason = NULL;
    xx_net_headers_clear(&response->headers);
    xx_buf_free(&response->body);
    response->body_size = 0;
}

xx_net_status_t xx_net_http_perform(const xx_net_request_t *request, xx_net_response_t *response)
{
    const xx_net_backend_ops_t *ops;
    xx_net_headers_t headers;
    xx_net_url_t url;
    xx_net_url_t proxy;
    char *current_url = NULL;
    char *method = NULL;
    bool send_body;
    xx_net_status_t status = XX_NET_OK;

    if (!response) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    xx_net_response_free(response);

    if (!request || !request->url) {
        return xx_net_finish(response, XX_NET_ERROR_INVALID_ARGUMENT, "No request URL");
    }

    if (request->method && !xx_net_method_valid(request->method)) {
        return xx_net_finish(response, XX_NET_ERROR_INVALID_ARGUMENT, "Invalid request method");
    }

    if ((request->body_kind == XX_NET_BODY_DEVICE) && !request->body_device) {
        return xx_net_finish(response, XX_NET_ERROR_INVALID_ARGUMENT, "Body device is NULL");
    }

    if ((request->body_kind == XX_NET_BODY_MEMORY) && !request->body_data && request->body_size) {
        return xx_net_finish(response, XX_NET_ERROR_INVALID_ARGUMENT, "Body data is NULL");
    }

    ops = xx_net_backend_ops(request->backend);

    if (!ops) {
        return xx_net_finish(response, XX_NET_ERROR_UNSUPPORTED, "The requested backend is not compiled in");
    }

    response->backend = ops->id;

    if (!ops->available()) {
        return xx_net_finish(response, XX_NET_ERROR_UNSUPPORTED, "The requested backend is not available");
    }

    xx_net_url_init(&proxy);

    if (request->proxy_mode == XX_NET_PROXY_URL) {
        status = request->proxy ? xx_net_url_parse(request->proxy, &proxy) : XX_NET_ERROR_INVALID_URL;
        if (status == XX_NET_OK && !xx_str_equals(proxy.scheme, "http")) {
            status = XX_NET_ERROR_INVALID_URL;
        }
        if (status != XX_NET_OK) {
            xx_net_url_free(&proxy);
            return xx_net_finish(response, status, status == XX_NET_ERROR_INVALID_URL ? "The proxy must be an http:// URL" : xx_net_status_string(status));
        }
    }

    xx_net_url_init(&url);
    xx_net_headers_init(&headers);
    current_url = xx_str_dup(request->url);
    method = xx_str_dup(request->method ? request->method : "GET");
    send_body = (request->body_kind != XX_NET_BODY_NONE);

    if (!current_url || !method || !xx_net_prepare_headers(request, &headers)) {
        status = XX_NET_ERROR_NO_MEMORY;
    }

    while (status == XX_NET_OK) {
        xx_net_transfer_t transfer;
        xx_net_exchange_t exchange;
        char *url_text = NULL;
        char *target = NULL;
        char *authority = NULL;
        const char *location;
        char *next_url;
        xx_net_url_t next;
        int status_code;

        if (xx_pd_is_stopped(request->pd)) {
            status = XX_NET_ERROR_CANCELLED;
            break;
        }

        status = xx_net_url_parse(current_url, &url);

        if (status != XX_NET_OK) {
            xx_net_format(response->error_message, sizeof(response->error_message), "Invalid URL: %s", current_url);
            break;
        }

        if (!xx_str_equals(url.scheme, "http") && !xx_str_equals(url.scheme, "https")) {
            xx_net_format(response->error_message, sizeof(response->error_message), "Unsupported URL scheme: %s", url.scheme);
            status = XX_NET_ERROR_UNSUPPORTED;
            break;
        }

        if (!xx_net_apply_userinfo(&url, &headers)) {
            status = XX_NET_ERROR_NO_MEMORY;
            break;
        }

        url_text = xx_net_url_to_string(&url, false);
        target = xx_net_url_request_target(&url);
        authority = xx_net_url_authority(&url);

        xx_mem_zero(&transfer, sizeof(transfer));
        transfer.request = request;
        transfer.response = response;
        transfer.is_head = xx_net_method_is(method, "HEAD");
        transfer.upload_level = -1;
        transfer.download_level = -1;

        xx_mem_zero(&exchange, sizeof(exchange));
        exchange.method = method;
        exchange.is_head = transfer.is_head;
        exchange.url = &url;
        exchange.url_text = url_text;
        exchange.request_target = target;
        exchange.authority = authority;
        exchange.headers = &headers;
        exchange.connect_timeout_ms = request->connect_timeout_ms;
        exchange.timeout_ms = request->timeout_ms;
        exchange.verify_tls = request->verify_tls;
        exchange.proxy_mode = request->proxy_mode;
        exchange.proxy = (request->proxy_mode == XX_NET_PROXY_URL) ? &proxy : NULL;
        exchange.proxy_text = (request->proxy_mode == XX_NET_PROXY_URL) ? request->proxy : NULL;

        if (!url_text || !target || !authority) {
            status = XX_NET_ERROR_NO_MEMORY;
        } else if (send_body && (request->body_kind == XX_NET_BODY_DEVICE)) {
            int64_t size = request->body_device_size;

            if (size < 0) {
                int64_t total = xx_io_total_size(request->body_device);

                size = (total >= request->body_device_offset) ? (total - request->body_device_offset) : -1;
            }

            if (size < 0) {
                xx_net_format(response->error_message, sizeof(response->error_message), "The size of the request body device is unknown");
                status = XX_NET_ERROR_INVALID_ARGUMENT;
            } else if (xx_io_seek64(request->body_device, request->body_device_offset, XX_RT_SEEK_SET) != 0) {
                xx_net_format(response->error_message, sizeof(response->error_message), "Cannot seek the request body device");
                status = XX_NET_ERROR_IO;
            } else {
                transfer.body_device = request->body_device;
                transfer.body_size = (uint64_t)size;
            }
        } else if (send_body) {
            transfer.body_data = (const uint8_t *)request->body_data;
            transfer.body_size = request->body_size;
        }

        exchange.has_body = send_body || xx_net_method_is(method, "POST") || xx_net_method_is(method, "PUT") || xx_net_method_is(method, "PATCH");
        exchange.body_size = transfer.body_size;

        if (status == XX_NET_OK) {
            xx_net_reset_hop(response);
            xx_str_free(response->url);
            response->url = xx_str_dup(url_text);

            if (exchange.body_size) {
                transfer.upload_level = xx_pd_enter_level(request->pd, exchange.body_size, "Uploading");
            }

            status = ops->exchange(&exchange, &transfer);

            if ((status == XX_NET_OK) && ((response->status_code < 200) || !transfer.headers_done)) {
                xx_net_format(response->error_message, sizeof(response->error_message), "No HTTP response received");
                status = XX_NET_ERROR_PROTOCOL;
            }

            /* Some backends report a clean EOF even when the server closes
             * before its declared body length. A transport success must not
             * publish a truncated download. */
            if (status == XX_NET_OK && transfer.content_length_known && response->body_size != transfer.content_length) {
                status = xx_net_transfer_fail(&transfer, XX_NET_ERROR_RECEIVE, "Incomplete response body: received %llu of %llu bytes",
                                              (unsigned long long)response->body_size, (unsigned long long)transfer.content_length);
            }

            xx_pd_leave_level(request->pd, transfer.download_level);
            xx_pd_leave_level(request->pd, transfer.upload_level);
        }

        xx_mem_free(target);
        xx_mem_free(authority);

        if ((status != XX_NET_OK) || !transfer.follow) {
            xx_mem_free(url_text);
            break;
        }

        /* --- Redirect --- */
        status_code = response->status_code;

        if (response->redirect_count >= request->max_redirects) {
            xx_net_format(response->error_message, sizeof(response->error_message), "Stopped after %u redirects", (unsigned)request->max_redirects);
            xx_mem_free(url_text);
            status = XX_NET_ERROR_TOO_MANY_REDIRECTS;
            break;
        }

        location = xx_net_headers_get(&response->headers, "Location");
        next_url = xx_net_url_resolve(url_text, location);
        xx_mem_free(url_text);
        xx_net_url_init(&next);

        if (!next_url || (xx_net_url_parse(next_url, &next) != XX_NET_OK) || (!xx_str_equals(next.scheme, "http") && !xx_str_equals(next.scheme, "https"))) {
            xx_net_format(response->error_message, sizeof(response->error_message), "Invalid redirect target: %s", location);
            xx_mem_free(next_url);
            xx_net_url_free(&next);
            status = XX_NET_ERROR_REDIRECT_REFUSED;
            break;
        }

        if (xx_net_url_is_secure(&url) && !xx_net_url_is_secure(&next) && !request->allow_insecure_redirect) {
            xx_net_format(response->error_message, sizeof(response->error_message), "Refused to follow a redirect from HTTPS to HTTP");
            xx_mem_free(next_url);
            xx_net_url_free(&next);
            status = XX_NET_ERROR_REDIRECT_REFUSED;
            break;
        }

        if (!xx_net_url_same_origin(&url, &next)) {
            xx_net_strip_sensitive(&headers);
        }

        if (((status_code == 303) && !xx_net_method_is(method, "HEAD")) || (((status_code == 301) || (status_code == 302)) && xx_net_method_is(method, "POST"))) {
            xx_str_free(method);
            method = xx_str_dup("GET");
            send_body = false;
            xx_net_headers_remove(&headers, "Content-Type");

            if (!method) {
                xx_mem_free(next_url);
                xx_net_url_free(&next);
                status = XX_NET_ERROR_NO_MEMORY;
                break;
            }
        }

        xx_net_url_free(&next);
        xx_mem_free(current_url);
        current_url = next_url;
        response->redirect_count++;
    }

    xx_net_url_free(&url);
    xx_net_url_free(&proxy);
    xx_net_headers_free(&headers);
    xx_str_free(method);
    xx_mem_free(current_url);

    return xx_net_finish(response, status, xx_net_status_string(status));
}

/* ---------------------------------------------------------- convenience --- */

xx_net_status_t xx_net_http_get(const char *url, xx_net_response_t *response)
{
    xx_net_request_t request;
    xx_net_status_t status;

    if (!response) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    xx_net_request_init(&request);

    if (xx_net_request_setup(&request, "GET", url)) {
        status = xx_net_http_perform(&request, response);
    } else {
        xx_net_response_free(response);
        status = url ? XX_NET_ERROR_NO_MEMORY : XX_NET_ERROR_INVALID_ARGUMENT;
        xx_net_finish(response, status, url ? xx_net_status_string(status) : "No request URL");
    }

    xx_net_request_free(&request);

    return status;
}

/* Stage in the destination's directory, without ever opening somebody else's
 * partial file. Exclusive creation makes collisions safe across threads and
 * processes; the clock and this invocation's stack address keep retries rare.
 * Use a short independent leaf so a long destination filename still works. */
static xx_net_status_t xx_net_download_stage(const char *path, char **path_out, xx_io_device **device_out)
{
    const char *cursor;
    size_t directory_size = 0;
    char *part;
    unsigned long long clock = (unsigned long long)xx_rt_clock_ms();
    unsigned long long token = (unsigned long long)(uintptr_t)device_out;

    *path_out = NULL;
    *device_out = NULL;

    for (cursor = path; *cursor; cursor++) {
        if (*cursor == '/'
#if defined(_WIN32)
            || *cursor == '\\'
#endif
        ) {
            directory_size = (size_t)(cursor - path) + 1;
        }
    }
#if defined(_WIN32)
    if (!directory_size && path[0] && path[1] == ':') directory_size = 2;
#endif

    if (directory_size > SIZE_MAX - 96) return XX_NET_ERROR_NO_MEMORY;
    part = (char *)xx_mem_alloc(directory_size + 96);
    if (!part) return XX_NET_ERROR_NO_MEMORY;
    xx_mem_copy(part, path, directory_size);

    for (unsigned attempt = 0; attempt < 128; attempt++) {
        xx_rt_snprintf(part + directory_size, 96, ".xxnet-%llx-%llx-%u.part", clock, token, attempt);
        *device_out = xx_io_file_open(part, "wbx");
        if (*device_out) {
            *path_out = part;
            return XX_NET_OK;
        }
        if (!xx_io_file_exists_a(part)) break;
    }

    xx_mem_free(part);
    return XX_NET_ERROR_IO;
}

xx_net_status_t xx_net_http_download_request(const xx_net_request_t *request, const char *path, int *status_code)
{
    xx_net_request_t staged;
    xx_net_response_t response;
    xx_net_status_t status;
    xx_io_device *device;
    xx_pd_struct *pd;
    char *part;

    if (status_code) {
        *status_code = 0;
    }

    if (!request || !request->url || !*request->url || !path || !*path) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    pd = request->pd;
    if (xx_pd_is_stopped(pd)) return XX_NET_ERROR_CANCELLED;
    status = xx_net_download_stage(path, &part, &device);
    if (status != XX_NET_OK) return status;

    xx_net_response_init(&response);

    /* A shallow copy: the strings stay the caller's, only the sink changes. */
    staged = *request;
    staged.sink = device;
    if (!staged.max_body_size || (staged.max_body_size > 1024u * 1024u)) {
        staged.max_body_size = 1024u * 1024u; /* Only error pages land in memory. */
    }
    status = xx_net_http_perform(&staged, &response);

    if (xx_io_close(device) != 0 && status == XX_NET_OK) {
        status = XX_NET_ERROR_IO;
    }

    if (status_code) {
        *status_code = response.status_code;
    }

    if (status == XX_NET_OK && xx_pd_is_stopped(pd)) status = XX_NET_ERROR_CANCELLED;

    /* A non-2xx answer is a transport success with nothing to keep; the
     * caller sees it in *status_code and no file appears at @p path. */
    if ((status == XX_NET_OK) && xx_net_response_ok(&response)) {
        if (!xx_io_file_replace_a(part, path, true)) {
            status = XX_NET_ERROR_IO;
        }
    }

    if (xx_io_file_exists_a(part)) {
        xx_io_file_remove_a(part);
    }

    xx_net_response_free(&response);
    xx_mem_free(part);

    return status;
}

xx_net_status_t xx_net_http_download(const char *url, const char *path, xx_pd_struct *pd, int *status_code)
{
    xx_net_request_t request;
    xx_net_status_t status;

    if (status_code) {
        *status_code = 0;
    }

    if (!url || !*url || !path || !*path) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    xx_net_request_init(&request);

    if (xx_net_request_setup(&request, "GET", url)) {
        request.pd = pd;
        status = xx_net_http_download_request(&request, path, status_code);
    } else {
        status = XX_NET_ERROR_NO_MEMORY;
    }

    xx_net_request_free(&request);

    return status;
}

bool xx_net_http_url_exists(const char *url)
{
    xx_net_request_t request;
    xx_net_response_t response;
    bool result = false;

    xx_net_request_init(&request);
    xx_net_response_init(&response);

    if (xx_net_request_setup(&request, "GET", url)) {
        xx_net_status_t status;

        request.max_body_size = 64u * 1024u;
        status = xx_net_http_perform(&request, &response);

        /* Only the status matters; a large page aborting the read still counts. */
        result = ((status == XX_NET_OK) || (status == XX_NET_ERROR_BODY_TOO_LARGE)) && (response.status_code >= 200) && (response.status_code < 400);
    }

    xx_net_response_free(&response);
    xx_net_request_free(&request);

    return result;
}

const char *xx_net_http_reason_phrase(int status_code)
{
    switch (status_code) {
        case 100: return "Continue";
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 202: return "Accepted";
        case 203: return "Non-Authoritative Information";
        case 204: return "No Content";
        case 205: return "Reset Content";
        case 206: return "Partial Content";
        case 300: return "Multiple Choices";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 303: return "See Other";
        case 304: return "Not Modified";
        case 307: return "Temporary Redirect";
        case 308: return "Permanent Redirect";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 402: return "Payment Required";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 406: return "Not Acceptable";
        case 407: return "Proxy Authentication Required";
        case 408: return "Request Timeout";
        case 409: return "Conflict";
        case 410: return "Gone";
        case 411: return "Length Required";
        case 412: return "Precondition Failed";
        case 413: return "Content Too Large";
        case 414: return "URI Too Long";
        case 415: return "Unsupported Media Type";
        case 416: return "Range Not Satisfiable";
        case 417: return "Expectation Failed";
        case 421: return "Misdirected Request";
        case 422: return "Unprocessable Content";
        case 425: return "Too Early";
        case 426: return "Upgrade Required";
        case 428: return "Precondition Required";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 451: return "Unavailable For Legal Reasons";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        case 505: return "HTTP Version Not Supported";
        case 511: return "Network Authentication Required";
        default: return "";
    }
}
