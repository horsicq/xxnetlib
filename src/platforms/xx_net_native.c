/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/*
 * Built-in HTTP/1.1 client over xx_net_socket. It needs no library at all and
 * therefore cannot speak TLS: https:// requests fail with
 * XX_NET_ERROR_UNSUPPORTED. Every request is sent with "Connection: close",
 * so a response may be delimited by Content-Length, by chunked transfer
 * coding, or by the server closing the connection (RFC 9112 section 6.3).
 */

#include "../xx_net_internal.h"

#define XX_NET_NATIVE_MAX_LINE 8192u

typedef struct xx_net_native_s {
    xx_net_socket_t *socket;
    xx_net_transfer_t *transfer;
    uint32_t timeout_ms; /* 0 = no timeout */
    uint8_t buffer[XX_NET_IO_CHUNK];
    size_t start; /* First unread byte in buffer. */
    size_t end;   /* One past the last byte in buffer. */
    bool eof;
} xx_net_native_t;

static bool xx_net_native_available(void)
{
    return true;
}

/* Refill the buffer. At end of stream returns XX_NET_OK with eof set. */
static xx_net_status_t xx_net_native_fill(xx_net_native_t *native)
{
    uint32_t waited = 0;

    if (native->start == native->end) {
        native->start = 0;
        native->end = 0;
    }

    if (native->end == sizeof(native->buffer)) {
        xx_mem_move(native->buffer, native->buffer + native->start, native->end - native->start);
        native->end -= native->start;
        native->start = 0;
    }

    for (;;) {
        size_t got = 0;
        uint32_t slice = XX_NET_CANCEL_POLL_MS;
        xx_net_status_t status;

        if (xx_net_transfer_cancelled(native->transfer)) {
            return XX_NET_ERROR_CANCELLED;
        }

        if (native->timeout_ms && (native->timeout_ms - waited < slice)) {
            slice = native->timeout_ms - waited;
        }

        status = xx_net_socket_recv(native->socket, native->buffer + native->end, sizeof(native->buffer) - native->end, slice, &got);

        if (status == XX_NET_ERROR_TIMEOUT) {
            waited += slice;

            if (native->timeout_ms && (waited >= native->timeout_ms)) {
                return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_TIMEOUT, "No data from the server for %u ms", (unsigned)native->timeout_ms);
            }

            continue;
        }

        if (status != XX_NET_OK) {
            return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_RECEIVE, "Receiving the response failed");
        }

        if (got == 0) {
            native->eof = true;
        }

        native->end += got;

        return XX_NET_OK;
    }
}

/* Read one line (without its CRLF or LF) into @p line. */
static xx_net_status_t xx_net_native_read_line(xx_net_native_t *native, xx_buf_t *line)
{
    xx_buf_clear(line);

    for (;;) {
        while (native->start < native->end) {
            char c = (char)native->buffer[native->start++];

            if (c == '\n') {
                if (line->size && (line->data[line->size - 1] == '\r')) {
                    line->size--;
                    line->data[line->size] = '\0';
                }

                return xx_buf_ok(line) ? XX_NET_OK : XX_NET_ERROR_NO_MEMORY;
            }

            if (line->size >= XX_NET_NATIVE_MAX_LINE) {
                return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_PROTOCOL, "Response line too long");
            }

            xx_buf_append_char(line, c);
        }

        if (native->eof) {
            return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_RECEIVE, "Connection closed in the middle of a line");
        }

        {
            xx_net_status_t status = xx_net_native_fill(native);

            if (status != XX_NET_OK) {
                return status;
            }
        }
    }
}

/* Collect a header block, terminator included. */
static xx_net_status_t xx_net_native_read_head(xx_net_native_t *native, xx_buf_t *head)
{
    xx_buf_clear(head);

    for (;;) {
        while (native->start < native->end) {
            char c = (char)native->buffer[native->start++];

            xx_buf_append_char(head, c);

            if ((c == '\n') && (((head->size >= 4) && (xx_rt_memcmp(head->data + head->size - 4, "\r\n\r\n", 4) == 0)) ||
                                ((head->size >= 2) && (xx_rt_memcmp(head->data + head->size - 2, "\n\n", 2) == 0)))) {
                return xx_buf_ok(head) ? XX_NET_OK : XX_NET_ERROR_NO_MEMORY;
            }

            if (head->size > XX_NET_MAX_HEADER_BLOCK) {
                return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_PROTOCOL, "Response header block too large");
            }
        }

        if (native->eof) {
            if (head->size == 0) {
                return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_RECEIVE, "The server closed the connection without a response");
            }

            return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_RECEIVE, "Connection closed inside the response header");
        }

        {
            xx_net_status_t status = xx_net_native_fill(native);

            if (status != XX_NET_OK) {
                return status;
            }
        }
    }
}

/* "HTTP/1.1 200 OK" */
static bool xx_net_native_parse_status(const char *line, size_t size, int *code, const char **reason, size_t *reason_size)
{
    size_t p = 5;

    if ((size < 12) || (xx_rt_memcmp(line, "HTTP/", 5) != 0)) {
        return false;
    }

    while ((p < size) && (line[p] != ' ')) {
        p++;
    }

    if ((p + 4 > size) || (line[p] != ' ')) {
        return false;
    }

    p++;

    for (size_t i = 0; i < 3; i++) {
        if ((line[p + i] < '0') || (line[p + i] > '9')) {
            return false;
        }
    }

    *code = (line[p] - '0') * 100 + (line[p + 1] - '0') * 10 + (line[p + 2] - '0');
    p += 3;

    if ((p < size) && (line[p] != ' ') && (line[p] != '\r') && (line[p] != '\n')) {
        return false;
    }

    *reason = line + p;
    *reason_size = 0;

    while ((p + *reason_size < size) && (line[p + *reason_size] != '\r') && (line[p + *reason_size] != '\n')) {
        (*reason_size)++;
    }

    return true;
}

/* Hand body bytes that are already buffered, up to @p limit, to the core. */
static bool xx_net_native_deliver(xx_net_native_t *native, uint64_t limit, uint64_t *delivered)
{
    size_t available = native->end - native->start;
    size_t take = ((uint64_t)available < limit) ? available : (size_t)limit;

    *delivered = take;

    if (!take) {
        return true;
    }

    native->start += take;

    return xx_net_transfer_body(native->transfer, native->buffer + native->start - take, take);
}

static xx_net_status_t xx_net_native_read_fixed(xx_net_native_t *native, uint64_t length)
{
    while (length) {
        uint64_t delivered = 0;

        if (native->start == native->end) {
            xx_net_status_t status;

            if (native->eof) {
                return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_RECEIVE, "Connection closed before the end of the response body");
            }

            status = xx_net_native_fill(native);

            if (status != XX_NET_OK) {
                return status;
            }

            continue;
        }

        if (!xx_net_native_deliver(native, length, &delivered)) {
            return xx_net_transfer_abort_status(native->transfer);
        }

        length -= delivered;
    }

    return XX_NET_OK;
}

static xx_net_status_t xx_net_native_read_to_close(xx_net_native_t *native)
{
    for (;;) {
        uint64_t delivered = 0;

        if (!xx_net_native_deliver(native, UINT64_MAX, &delivered)) {
            return xx_net_transfer_abort_status(native->transfer);
        }

        if (native->eof) {
            return XX_NET_OK;
        }

        {
            xx_net_status_t status = xx_net_native_fill(native);

            if (status != XX_NET_OK) {
                return status;
            }
        }
    }
}

static xx_net_status_t xx_net_native_read_chunked(xx_net_native_t *native)
{
    xx_buf_t line;
    xx_net_status_t status = XX_NET_OK;

    xx_buf_init(&line);

    for (;;) {
        uint64_t size = 0;
        size_t digits = 0;

        status = xx_net_native_read_line(native, &line);

        if (status != XX_NET_OK) {
            break;
        }

        while ((digits < line.size) && (digits < 16)) {
            char c = line.data[digits];
            int value = ((c >= '0') && (c <= '9')) ? (c - '0') : ((c >= 'a') && (c <= 'f')) ? (c - 'a' + 10) : ((c >= 'A') && (c <= 'F')) ? (c - 'A' + 10) : -1;

            if (value < 0) {
                break;
            }

            size = (size << 4) | (uint64_t)value;
            digits++;
        }

        /* Anything after the digits must be whitespace or a chunk extension. */
        if (!digits || ((digits < line.size) && (line.data[digits] != ';') && (line.data[digits] != ' ') && (line.data[digits] != '\t'))) {
            status = xx_net_transfer_fail(native->transfer, XX_NET_ERROR_PROTOCOL, "Invalid chunk size");
            break;
        }

        if (size == 0) {
            /* Trailer section, ended by an empty line. */
            do {
                status = xx_net_native_read_line(native, &line);
            } while ((status == XX_NET_OK) && line.size);

            break;
        }

        status = xx_net_native_read_fixed(native, size);

        if (status != XX_NET_OK) {
            break;
        }

        status = xx_net_native_read_line(native, &line);

        if ((status == XX_NET_OK) && line.size) {
            status = xx_net_transfer_fail(native->transfer, XX_NET_ERROR_PROTOCOL, "Missing CRLF after chunk data");
        }

        if (status != XX_NET_OK) {
            break;
        }
    }

    xx_buf_free(&line);

    return status;
}

static xx_net_status_t xx_net_native_read_body(xx_net_native_t *native)
{
    const xx_net_headers_t *headers = xx_net_transfer_response_headers(native->transfer);
    const char *length_text;

    /* Transfer-Encoding can span several fields. Its final coding determines
     * the framing and takes precedence over any Content-Length. */
    for (size_t i = xx_net_headers_count(headers); i > 0; i--) {
        const xx_net_header_t *header = xx_net_headers_at(headers, i - 1);

        if (xx_str_iequals(header->name, "Transfer-Encoding")) {
            const char *last = xx_str_rchr(header->value, ',');
            const char *coding = last ? last + 1 : header->value;
            size_t size = xx_str_len(coding);

            xx_net_trim_ows(&coding, &size);

            return xx_net_ascii_iequals_n(coding, size, "chunked") ? xx_net_native_read_chunked(native) : xx_net_native_read_to_close(native);
        }
    }

    length_text = xx_net_headers_get(headers, "Content-Length");

    if (length_text) {
        uint64_t length;
        size_t size = xx_str_len(length_text);

        xx_net_trim_ows(&length_text, &size);

        if (!xx_net_parse_u64(length_text, size, &length)) {
            return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_PROTOCOL, "Invalid Content-Length");
        }

        return xx_net_native_read_fixed(native, length);
    }

    return xx_net_native_read_to_close(native);
}

static xx_net_status_t xx_net_native_send(xx_net_native_t *native, const void *data, size_t size, const char *part)
{
    uint32_t timeout = native->timeout_ms ? native->timeout_ms : XX_NET_WAIT_INFINITE;
    xx_net_status_t status = xx_net_socket_send_all_cancellable(native->socket, data, size, timeout, xx_net_transfer_pd(native->transfer));

    if (status == XX_NET_ERROR_CANCELLED) {
        return xx_net_transfer_fail(native->transfer, status, "Cancelled");
    }

    if (status != XX_NET_OK) {
        return xx_net_transfer_fail(native->transfer, status, "Sending the request %s failed", part);
    }

    return XX_NET_OK;
}

static xx_net_status_t xx_net_native_send_request(xx_net_native_t *native, const xx_net_exchange_t *exchange, bool via_proxy)
{
    xx_buf_t head;
    xx_net_status_t status;

    xx_buf_init(&head);
    xx_buf_appendf(&head, "%s %s HTTP/1.1\r\nHost: %s\r\n", exchange->method, via_proxy ? exchange->url_text : exchange->request_target, exchange->authority);

    for (size_t i = 0; i < xx_net_headers_count(exchange->headers); i++) {
        const xx_net_header_t *header = xx_net_headers_at(exchange->headers, i);

        xx_buf_append_str(&head, header->name);
        xx_buf_append_str(&head, ": ");
        xx_buf_append_str(&head, header->value);
        xx_buf_append_str(&head, "\r\n");
    }

    if (exchange->has_body) {
        xx_buf_appendf(&head, "Content-Length: %llu\r\n", (unsigned long long)exchange->body_size);
    }

    xx_buf_append_str(&head, "Connection: close\r\n\r\n");

    if (!xx_buf_ok(&head)) {
        xx_buf_free(&head);
        return XX_NET_ERROR_NO_MEMORY;
    }

    status = xx_net_native_send(native, head.data, head.size, "header");
    xx_buf_free(&head);

    if (status != XX_NET_OK) {
        return status;
    }

    if (exchange->body_size) {
        uint64_t sent = 0;

        while (sent < exchange->body_size) {
            size_t read = 0;

            if (!xx_net_transfer_read_body(native->transfer, native->buffer, sizeof(native->buffer), &read)) {
                return xx_net_transfer_abort_status(native->transfer);
            }

            if (!read) {
                return xx_net_transfer_fail(native->transfer, XX_NET_ERROR_IO, "The request body ended early");
            }

            status = xx_net_native_send(native, native->buffer, read, "body");

            if (status != XX_NET_OK) {
                return status;
            }

            sent += read;

            if (!xx_net_transfer_upload_progress(native->transfer, sent)) {
                return xx_net_transfer_abort_status(native->transfer);
            }
        }
    }

    return XX_NET_OK;
}

static xx_net_status_t xx_net_native_exchange(const xx_net_exchange_t *exchange, xx_net_transfer_t *transfer)
{
    xx_net_native_t *native;
    xx_net_status_t status;
    xx_net_status_t send_status;
    xx_buf_t head;
    char message[160];
    const char *host = exchange->url->host;
    uint16_t port = exchange->url->port;
    bool via_proxy = false;

    if (xx_net_url_is_secure(exchange->url)) {
        return xx_net_transfer_fail(transfer, XX_NET_ERROR_UNSUPPORTED, "The native backend has no TLS; https:// needs the WinHTTP or curl backend");
    }

    if ((exchange->proxy_mode == XX_NET_PROXY_URL) && exchange->proxy) {
        host = exchange->proxy->host;
        port = exchange->proxy->port;
        via_proxy = true;
    }

    native = (xx_net_native_t *)xx_mem_calloc(1, sizeof(xx_net_native_t));

    if (!native) {
        return XX_NET_ERROR_NO_MEMORY;
    }

    native->transfer = transfer;
    native->timeout_ms = exchange->timeout_ms;

    status =
        xx_net_tcp_connect(host, port, exchange->connect_timeout_ms ? exchange->connect_timeout_ms : XX_NET_WAIT_INFINITE, &native->socket, message, sizeof(message));

    if (status != XX_NET_OK) {
        status = xx_net_transfer_fail(transfer, status, "%s:%u: %s", host, (unsigned)port, message);
        xx_mem_free(native);
        return status;
    }

    xx_buf_init(&head);

    /* A server may answer and close before reading the whole body (413,
     * 401). If sending fails, still try to read that answer. */
    send_status = xx_net_native_send_request(native, exchange, via_proxy);

    if ((send_status == XX_NET_ERROR_CANCELLED) || (send_status == XX_NET_ERROR_IO) || (send_status == XX_NET_ERROR_NO_MEMORY)) {
        status = send_status;
    } else {
        int code = 0;

        do {
            const char *reason = NULL;
            size_t reason_size = 0;

            status = xx_net_native_read_head(native, &head);

            if (status != XX_NET_OK) {
                break;
            }

            if (!xx_net_native_parse_status(head.data, head.size, &code, &reason, &reason_size)) {
                status = xx_net_transfer_fail(transfer, XX_NET_ERROR_PROTOCOL, "Invalid HTTP status line");
                break;
            }

            if (!xx_net_transfer_status(transfer, code, reason, reason_size) || !xx_net_transfer_header_block(transfer, head.data, head.size)) {
                status = xx_net_transfer_abort_status(transfer);
                break;
            }
            /* 1xx responses are interim: another status line follows. */
        } while ((code >= 100) && (code < 200) && (code != 101));

        if ((status != XX_NET_OK) && (status != XX_NET_ERROR_CANCELLED) && (send_status != XX_NET_OK)) {
            /* Prefer the failed send unless the caller cancelled while waiting for the answer. */
            status = send_status;
        } else if (status == XX_NET_OK) {
            if (!xx_net_transfer_headers_done(transfer)) {
                status = xx_net_transfer_abort_status(transfer);
            } else if (xx_net_response_has_body(exchange->is_head, code)) {
                status = xx_net_native_read_body(native);
            }
        }
    }

    xx_buf_free(&head);
    xx_net_socket_close(native->socket);
    xx_mem_free(native);

    return status;
}

const xx_net_backend_ops_t xx_net_backend_native = {XX_NET_BACKEND_NATIVE, "native", xx_net_native_available, xx_net_native_exchange};
