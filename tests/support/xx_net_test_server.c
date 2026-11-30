/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xx_net_test_server.h"
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/strings/xx_string.h"

#define XX_TEST_IO_TIMEOUT 10000u

struct xx_net_test_server_s {
    xx_net_socket_t *listener;
    xx_net_test_handler_fn handler;
    void *user;
    char url[64];
    uint16_t port;
    volatile int stop;
    volatile unsigned count;
#if defined(_WIN32)
    HANDLE thread;
#else
    pthread_t thread;
#endif
};

static void xx_test_request_free(xx_net_test_request_t *request)
{
    xx_net_headers_free(&request->headers);
    xx_buf_free(&request->body);
}

static void xx_test_response_free(xx_net_test_response_t *response)
{
    xx_net_headers_free(&response->headers);
    xx_buf_free(&response->body);
}

/* Pull more bytes into @p in. Returns 0 at end of stream, -1 on error. */
static int xx_test_recv(xx_net_socket_t *socket, xx_buf_t *in)
{
    char chunk[16384];
    size_t got = 0;

    if (xx_net_socket_recv(socket, chunk, sizeof(chunk), XX_TEST_IO_TIMEOUT, &got) != XX_NET_OK) {
        return -1;
    }

    if (got) {
        xx_buf_append(in, chunk, got);
    }

    return got ? 1 : 0;
}

static const char *xx_test_find(const char *data, size_t size, const char *needle)
{
    size_t length = strlen(needle);

    for (size_t i = 0; i + length <= size; i++) {
        if (memcmp(data + i, needle, length) == 0) {
            return data + i;
        }
    }

    return NULL;
}

/* Make sure @p in holds at least @p wanted bytes from @p offset. */
static int xx_test_need(xx_net_socket_t *socket, xx_buf_t *in, size_t offset, size_t wanted)
{
    while (in->size < offset + wanted) {
        if (xx_test_recv(socket, in) <= 0) {
            return 0;
        }
    }

    return 1;
}

static int xx_test_read_request(xx_net_socket_t *socket, xx_net_test_request_t *request)
{
    xx_buf_t in;
    const char *end = NULL;
    size_t head_size;
    const char *line;
    const char *line_end;
    const char *value;
    int result = 0;

    xx_buf_init(&in);

    while (!(end = in.data ? xx_test_find(in.data, in.size, "\r\n\r\n") : NULL)) {
        if (xx_test_recv(socket, &in) <= 0) {
            xx_buf_free(&in);
            return 0;
        }
    }

    head_size = (size_t)(end - in.data) + 4;

    /* Request line. */
    line = in.data;
    line_end = strstr(line, "\r\n");

    if (sscanf(line, "%31s %4095s", request->method, request->target) != 2) {
        xx_buf_free(&in);
        return 0;
    }

    /* Header fields. */
    for (line = line_end + 2; line < in.data + head_size - 2; line = line_end + 2) {
        const char *colon;
        char *name;
        char *field;

        line_end = strstr(line, "\r\n");
        colon = memchr(line, ':', (size_t)(line_end - line));

        if (!colon) {
            continue;
        }

        name = (char *)xx_mem_alloc((size_t)(colon - line) + 1);
        memcpy(name, line, (size_t)(colon - line));
        name[colon - line] = '\0';

        value = colon + 1;

        while ((value < line_end) && (*value == ' ')) {
            value++;
        }

        field = (char *)xx_mem_alloc((size_t)(line_end - value) + 1);
        memcpy(field, value, (size_t)(line_end - value));
        field[line_end - value] = '\0';

        xx_net_headers_add(&request->headers, name, field, 0);
        xx_mem_free(name);
        xx_mem_free(field);
    }

    value = xx_net_headers_get(&request->headers, "Expect");

    if (value && xx_str_iequals(value, "100-continue")) {
        static const char continue_line[] = "HTTP/1.1 100 Continue\r\n\r\n";

        xx_net_socket_send_all(socket, continue_line, sizeof(continue_line) - 1, XX_TEST_IO_TIMEOUT);
    }

    value = xx_net_headers_get(&request->headers, "Transfer-Encoding");

    if (value && xx_str_iequals(value, "chunked")) {
        size_t position = head_size;

        for (;;) {
            const char *crlf;
            unsigned long long size;

            while (!(crlf = xx_test_find(in.data + position, in.size - position, "\r\n"))) {
                if (xx_test_recv(socket, &in) <= 0) {
                    goto done;
                }
            }

            size = strtoull(in.data + position, NULL, 16);
            position = (size_t)(crlf - in.data) + 2;

            if (size == 0) {
                result = 1;
                break;
            }

            if (!xx_test_need(socket, &in, position, (size_t)size + 2)) {
                goto done;
            }

            xx_buf_append(&request->body, in.data + position, (size_t)size);
            position += (size_t)size + 2;
        }
    } else {
        unsigned long long length = 0;

        value = xx_net_headers_get(&request->headers, "Content-Length");

        if (value) {
            length = strtoull(value, NULL, 10);
        }

        if (xx_test_need(socket, &in, head_size, (size_t)length)) {
            xx_buf_append(&request->body, in.data + head_size, (size_t)length);
            result = 1;
        }
    }

done:
    xx_buf_free(&in);

    return result;
}

static void xx_test_pause(unsigned ms)
{
    if (ms) {
        xx_net_sleep_ms(ms);
    }
}

static void xx_test_send_response(xx_net_socket_t *socket, const xx_net_test_request_t *request, xx_net_test_response_t *response)
{
    xx_buf_t head;
    size_t piece = response->chunk_size ? response->chunk_size : 16384u;
    int is_head = strcmp(request->method, "HEAD") == 0;
    const char *reason = xx_net_http_reason_phrase(response->status);

    xx_buf_init(&head);
    xx_buf_appendf(&head, "HTTP/1.1 %d %s\r\n", response->status, reason[0] ? reason : "Unknown");

    for (size_t i = 0; i < xx_net_headers_count(&response->headers); i++) {
        const xx_net_header_t *header = xx_net_headers_at(&response->headers, i);

        xx_buf_appendf(&head, "%s: %s\r\n", header->name, header->value);
    }

    if ((response->framing == XX_NET_TEST_FRAMING_LENGTH) && !xx_net_headers_get(&response->headers, "Content-Length")) {
        xx_buf_appendf(&head, "Content-Length: %zu\r\n", response->body.size);
    } else if (response->framing == XX_NET_TEST_FRAMING_CHUNKED) {
        xx_buf_append_str(&head, "Transfer-Encoding: chunked\r\n");
    }

    xx_buf_append_str(&head, "Connection: close\r\n\r\n");

    if (xx_net_socket_send_all(socket, head.data, head.size, XX_TEST_IO_TIMEOUT) != XX_NET_OK) {
        xx_buf_free(&head);
        return;
    }

    xx_buf_free(&head);

    if (is_head || (response->status == 204) || (response->status == 304)) {
        return;
    }

    for (size_t offset = 0; offset < response->body.size; offset += piece) {
        size_t size = (response->body.size - offset < piece) ? (response->body.size - offset) : piece;

        if (offset) {
            xx_test_pause(response->chunk_delay_ms);
        }

        if (response->framing == XX_NET_TEST_FRAMING_CHUNKED) {
            char prefix[32];

            snprintf(prefix, sizeof(prefix), "%zx\r\n", size);

            if (xx_net_socket_send_all(socket, prefix, strlen(prefix), XX_TEST_IO_TIMEOUT) != XX_NET_OK) return;
        }

        if (xx_net_socket_send_all(socket, response->body.data + offset, size, XX_TEST_IO_TIMEOUT) != XX_NET_OK) return;

        if ((response->framing == XX_NET_TEST_FRAMING_CHUNKED) && (xx_net_socket_send_all(socket, "\r\n", 2, XX_TEST_IO_TIMEOUT) != XX_NET_OK)) return;
    }

    if (response->framing == XX_NET_TEST_FRAMING_CHUNKED) {
        xx_net_socket_send_all(socket, "0\r\n\r\n", 5, XX_TEST_IO_TIMEOUT);
    }
}

static void xx_test_handle(xx_net_test_server_t *server, xx_net_socket_t *socket)
{
    xx_net_test_request_t request;
    xx_net_test_response_t response;

    memset(&request, 0, sizeof(request));
    memset(&response, 0, sizeof(response));
    xx_net_headers_init(&request.headers);
    xx_buf_init(&request.body);
    xx_net_headers_init(&response.headers);
    xx_buf_init(&response.body);
    response.status = 200;

    if (xx_test_read_request(socket, &request)) {
        server->handler(server->user, &request, &response);
        server->count++;
        xx_test_pause(response.delay_ms);

        if (!response.drop) {
            xx_test_send_response(socket, &request, &response);
        }
    }

    /* Half-close, then wait briefly for the client to close, so the response
     * is not cut off by a reset. */
    xx_net_socket_shutdown_write(socket);
    {
        char sink[4096];
        size_t got = 1;

        while (got && (xx_net_socket_recv(socket, sink, sizeof(sink), 1000, &got) == XX_NET_OK)) {
        }
    }

    xx_test_request_free(&request);
    xx_test_response_free(&response);
}

#if defined(_WIN32)
static DWORD WINAPI xx_test_thread(LPVOID parameter)
#else
static void *xx_test_thread(void *parameter)
#endif
{
    xx_net_test_server_t *server = (xx_net_test_server_t *)parameter;

    while (!server->stop) {
        xx_net_socket_t *client = NULL;

        if (xx_net_tcp_accept(server->listener, 50, &client) == XX_NET_OK) {
            xx_test_handle(server, client);
            xx_net_socket_close(client);
        }
    }

    return 0;
}

xx_net_test_server_t *xx_net_test_server_start(xx_net_test_handler_fn handler, void *user)
{
    xx_net_test_server_t *server = (xx_net_test_server_t *)calloc(1, sizeof(xx_net_test_server_t));

    if (!server) {
        return NULL;
    }

    server->handler = handler;
    server->user = user;

    if (xx_net_tcp_listen("127.0.0.1", 0, 16, &server->listener) != XX_NET_OK) {
        free(server);
        return NULL;
    }

    server->port = xx_net_socket_local_port(server->listener);
    snprintf(server->url, sizeof(server->url), "http://127.0.0.1:%u", (unsigned)server->port);

#if defined(_WIN32)
    server->thread = CreateThread(NULL, 0, xx_test_thread, server, 0, NULL);

    if (!server->thread) {
#else
    if (pthread_create(&server->thread, NULL, xx_test_thread, server) != 0) {
#endif
        xx_net_socket_close(server->listener);
        free(server);
        return NULL;
    }

    return server;
}

const char *xx_net_test_server_url(const xx_net_test_server_t *server)
{
    return server->url;
}

uint16_t xx_net_test_server_port(const xx_net_test_server_t *server)
{
    return server->port;
}

unsigned xx_net_test_server_count(const xx_net_test_server_t *server)
{
    return server->count;
}

void xx_net_test_server_stop(xx_net_test_server_t *server)
{
    if (!server) {
        return;
    }

    server->stop = 1;
#if defined(_WIN32)
    WaitForSingleObject(server->thread, INFINITE);
    CloseHandle(server->thread);
#else
    pthread_join(server->thread, NULL);
#endif
    xx_net_socket_close(server->listener);
    free(server);
}

void xx_net_test_respond(xx_net_test_response_t *response, int status, const char *content_type, const char *body)
{
    response->status = status;

    if (content_type) {
        xx_net_headers_set(&response->headers, "Content-Type", content_type, 0);
    }

    xx_buf_clear(&response->body);

    if (body) {
        xx_buf_append_str(&response->body, body);
    }
}

char *xx_net_test_query(const xx_net_test_request_t *request, const char *name)
{
    const char *query = strchr(request->target, '?');
    size_t name_size = strlen(name);

    while (query) {
        const char *item = query + 1;
        const char *next = strchr(item, '&');
        size_t size = next ? (size_t)(next - item) : strlen(item);

        if ((size > name_size) && (strncmp(item, name, name_size) == 0) && (item[name_size] == '=')) {
            char *raw = (char *)xx_mem_alloc(size - name_size);
            char *decoded;

            memcpy(raw, item + name_size + 1, size - name_size - 1);
            raw[size - name_size - 1] = '\0';
            decoded = xx_net_url_decode(raw, true);
            xx_mem_free(raw);

            return decoded;
        }

        query = next;
    }

    return NULL;
}

int xx_net_test_path_is(const xx_net_test_request_t *request, const char *path)
{
    size_t length = strlen(path);

    return (strncmp(request->target, path, length) == 0) && ((request->target[length] == '\0') || (request->target[length] == '?'));
}

char *xx_net_test_read_file(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    char *data = NULL;
    long length;

    if (!file) {
        return NULL;
    }

    if ((fseek(file, 0, SEEK_END) == 0) && ((length = ftell(file)) >= 0) && (fseek(file, 0, SEEK_SET) == 0)) {
        data = (char *)xx_mem_alloc((size_t)length + 1);

        if (data && (fread(data, 1, (size_t)length, file) == (size_t)length)) {
            data[length] = '\0';

            if (size) {
                *size = (size_t)length;
            }
        } else {
            xx_mem_free(data);
            data = NULL;
        }
    }

    fclose(file);

    return data;
}

struct xx_net_test_stopper_s {
    xx_pd_struct *pd;
    unsigned delay_ms;
#if defined(_WIN32)
    HANDLE thread;
#else
    pthread_t thread;
#endif
};

#if defined(_WIN32)
static DWORD WINAPI xx_test_stopper_thread(LPVOID parameter)
#else
static void *xx_test_stopper_thread(void *parameter)
#endif
{
    xx_net_test_stopper_t *stopper = (xx_net_test_stopper_t *)parameter;

    xx_net_sleep_ms(stopper->delay_ms);
    xx_pd_stop(stopper->pd);

    return 0;
}

xx_net_test_stopper_t *xx_net_test_stop_later(xx_pd_struct *pd, unsigned delay_ms)
{
    xx_net_test_stopper_t *stopper = (xx_net_test_stopper_t *)calloc(1, sizeof(xx_net_test_stopper_t));

    if (!stopper) {
        return NULL;
    }

    stopper->pd = pd;
    stopper->delay_ms = delay_ms;

#if defined(_WIN32)
    stopper->thread = CreateThread(NULL, 0, xx_test_stopper_thread, stopper, 0, NULL);

    if (!stopper->thread) {
#else
    if (pthread_create(&stopper->thread, NULL, xx_test_stopper_thread, stopper) != 0) {
#endif
        free(stopper);
        return NULL;
    }

    return stopper;
}

void xx_net_test_stop_join(xx_net_test_stopper_t *stopper)
{
    if (!stopper) {
        return;
    }

#if defined(_WIN32)
    WaitForSingleObject(stopper->thread, INFINITE);
    CloseHandle(stopper->thread);
#else
    pthread_join(stopper->thread, NULL);
#endif
    free(stopper);
}
