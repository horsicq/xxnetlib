/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/*
 * HTTP client tests against the local test server. Every scenario runs on
 * each backend that is available here (native always; WinHTTP on Windows;
 * curl when libcurl can be loaded), so the backends are held to the same
 * behaviour. Nothing leaves 127.0.0.1.
 */

#include "xx_net_check.h"
#include "xx_net_test_server.h"
#include "xxfclib/strings/xx_string.h"

#include <stdlib.h>

#define PATTERN_SIZE 100000u

typedef struct test_state_s {
    const char *name;
    xx_net_test_server_t *other; /* Target of cross-origin redirects. */
    char last_method[32];
    char last_target[4096];
    xx_net_headers_t last_headers;
    xx_buf_t last_body;
    xx_buf_t pattern;
} test_state_t;

static test_state_t g_main;
static test_state_t g_other;
static char g_base[64];
static const char g_sink_file[] = "xxnetlib_http_sink.bin";
static const char g_download_file[] = "xxnetlib_http_download.bin";

static size_t count_headers(const xx_net_headers_t *headers, const char *name)
{
    size_t count = 0;

    for (size_t i = 0; i < xx_net_headers_count(headers); i++) {
        if (xx_str_iequals(xx_net_headers_at(headers, i)->name, name)) {
            count++;
        }
    }

    return count;
}

static void test_header_replacement(void)
{
    xx_net_headers_t headers;
    const xx_net_header_t *header;

    xx_net_headers_init(&headers);
    XX_CHECK(xx_net_headers_add(&headers, "X-Mode", "brief", 0));
    XX_CHECK(xx_net_headers_add(&headers, "X-Other", "keep", 0));
    XX_CHECK(xx_net_headers_add(&headers, "x-mode", "full", 0));
    header = xx_net_headers_at(&headers, 0);
    XX_CHECK(header && xx_net_headers_set(&headers, header->name, header->value, XX_NET_HEADER_SENSITIVE));

    XX_CHECK_INT(xx_net_headers_count(&headers), 2);
    header = xx_net_headers_at(&headers, 1);
    XX_CHECK(header && header->flags == XX_NET_HEADER_SENSITIVE);
    XX_CHECK_STR(xx_net_headers_get(&headers, "X-Mode"), "brief");

    XX_CHECK(xx_net_headers_add(&headers, "x-mode", "more", 0));
    header = xx_net_headers_at(&headers, 1);
    XX_CHECK(header && xx_net_headers_remove(&headers, header->name) == 2);
    XX_CHECK_INT(xx_net_headers_count(&headers), 1);
    XX_CHECK_STR(xx_net_headers_get(&headers, "X-Other"), "keep");
    xx_net_headers_free(&headers);
}

static void fill_pattern(xx_buf_t *buf, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        xx_buf_append_char(buf, (char)('A' + (i * 7 + i / 251) % 26));
    }
}

/* --- Server routes ------------------------------------------------------- */

static void handler(void *user, const xx_net_test_request_t *request, xx_net_test_response_t *response)
{
    test_state_t *state = (test_state_t *)user;
    char *value;

    snprintf(state->last_method, sizeof(state->last_method), "%s", request->method);
    snprintf(state->last_target, sizeof(state->last_target), "%s", request->target);
    xx_net_headers_copy(&state->last_headers, &request->headers);
    xx_buf_clear(&state->last_body);
    xx_buf_append(&state->last_body, request->body.data ? request->body.data : "", request->body.size);

    if (xx_net_test_path_is(request, "/hello")) {
        xx_net_test_respond(response, 200, "text/plain", "Hello, world");
        xx_net_headers_add(&response->headers, "X-Test", "yes", 0);
        xx_net_headers_add(&response->headers, "X-Dup", "1", 0);
        xx_net_headers_add(&response->headers, "X-Dup", "2", 0);
    } else if (xx_net_test_path_is(request, "/chunked") || xx_net_test_path_is(request, "/close")) {
        xx_net_test_respond(response, 200, "application/octet-stream", NULL);
        xx_buf_append(&response->body, state->pattern.data, state->pattern.size);
        response->framing = xx_net_test_path_is(request, "/close") ? XX_NET_TEST_FRAMING_CLOSE : XX_NET_TEST_FRAMING_CHUNKED;
        response->chunk_size = 7000;
    } else if (xx_net_test_path_is(request, "/coded-close") || xx_net_test_path_is(request, "/coded-chunked")) {
        xx_net_test_respond(response, 200, "text/plain", "coded data");
        xx_net_headers_add(&response->headers, "Transfer-Encoding", "x-test", 0);

        if (xx_net_test_path_is(request, "/coded-close")) {
            response->framing = XX_NET_TEST_FRAMING_CLOSE;
            xx_net_headers_add(&response->headers, "Content-Length", "1", 0);
        } else {
            response->framing = XX_NET_TEST_FRAMING_CHUNKED;
        }
    } else if (xx_net_test_path_is(request, "/missing")) {
        xx_net_test_respond(response, 404, "text/plain", "not found");
    } else if (xx_net_test_path_is(request, "/truncated")) {
        xx_net_test_respond(response, 200, "text/plain", "short");
        xx_net_headers_add(&response->headers, "Content-Length", "100", 0);
    } else if (xx_net_test_path_is(request, "/notmodified")) {
        xx_net_test_respond(response, 304, NULL, NULL);
        xx_net_headers_add(&response->headers, "Content-Length", "100", 0);
    } else if (xx_net_test_path_is(request, "/echo")) {
        const char *type = xx_net_headers_get(&request->headers, "Content-Type");
        char count[16];

        xx_net_test_respond(response, 200, "application/octet-stream", NULL);
        xx_buf_append(&response->body, request->body.data ? request->body.data : "", request->body.size);
        snprintf(count, sizeof(count), "%u", (unsigned)count_headers(&request->headers, "Content-Length"));
        xx_net_headers_add(&response->headers, "X-Method", request->method, 0);
        xx_net_headers_add(&response->headers, "X-Request-Content-Type", type ? type : "none", 0);
        xx_net_headers_add(&response->headers, "X-Content-Length-Count", count, 0);
    } else if (xx_net_test_path_is(request, "/headers")) {
        xx_net_test_respond(response, 200, "text/plain", "ok");
    } else if (xx_net_test_path_is(request, "/redirect")) {
        char *code = xx_net_test_query(request, "code");
        char *to = xx_net_test_query(request, "to");

        xx_net_test_respond(response, code ? atoi(code) : 302, "text/plain", "moved");
        xx_net_headers_add(&response->headers, "Location", to ? to : "/hello", 0);
        xx_net_free(code);
        xx_net_free(to);
    } else if (xx_net_test_path_is(request, "/chain")) {
        char *n = xx_net_test_query(request, "n");
        int left = n ? atoi(n) : 0;

        if (left > 0) {
            char location[64];

            snprintf(location, sizeof(location), "chain?n=%d", left - 1);
            xx_net_test_respond(response, 302, NULL, NULL);
            xx_net_headers_add(&response->headers, "Location", location, 0);
        } else {
            xx_net_test_respond(response, 200, "text/plain", "end");
        }

        xx_net_free(n);
    } else if (xx_net_test_path_is(request, "/cross")) {
        char location[128];

        snprintf(location, sizeof(location), "%s/headers", xx_net_test_server_url(state->other));
        xx_net_test_respond(response, 302, NULL, NULL);
        xx_net_headers_add(&response->headers, "Location", location, 0);
    } else if (xx_net_test_path_is(request, "/big")) {
        xx_net_test_respond(response, 200, "application/octet-stream", NULL);
        fill_pattern(&response->body, 1024 * 1024);
    } else if (xx_net_test_path_is(request, "/slow")) {
        xx_net_test_respond(response, 200, "text/plain", "late");
        response->delay_ms = 3000;
    } else if (xx_net_test_path_is(request, "/stream")) {
        xx_net_test_respond(response, 200, "application/octet-stream", NULL);
        fill_pattern(&response->body, 4 * 1024 * 1024);
        response->chunk_size = 16384;
        response->chunk_delay_ms = 5;
    } else if (xx_net_test_path_is(request, "/drop")) {
        response->drop = 1;
    } else if (xx_net_test_path_is(request, "/nocontent")) {
        xx_net_test_respond(response, 204, NULL, NULL);
    } else {
        value = xx_net_test_query(request, "status");
        xx_net_test_respond(response, value ? atoi(value) : 400, "text/plain", "unknown route");
        xx_net_free(value);
    }
}

/* --- Progress observation ------------------------------------------------ */

typedef struct progress_s {
    uint64_t max_upload;
    uint64_t upload_total;
    uint64_t max_download;
    uint64_t stop_after_download; /* 0 = never stop */
} progress_t;

static bool observe(const xx_pd_struct *pd, void *user)
{
    progress_t *progress = (progress_t *)user;
    bool stop = false;

    for (int i = 0; i < XX_PD_LEVELS; i++) {
        const xx_pd_record *record = &pd->records[i];

        if (!record->is_busy) continue;

        if (strcmp(record->status, "Uploading") == 0) {
            if (record->current > progress->max_upload) progress->max_upload = record->current;
            progress->upload_total = record->total;
        } else if (strcmp(record->status, "Downloading") == 0) {
            if (record->current > progress->max_download) progress->max_download = record->current;
            if (progress->stop_after_download && (record->current >= progress->stop_after_download)) stop = true;
        }
    }

    return stop;
}

/* --- Helpers ------------------------------------------------------------- */

static void make_request(xx_net_request_t *request, xx_net_backend_t backend, const char *method, const char *path)
{
    char url[256];

    snprintf(url, sizeof(url), "%s%s", g_base, path);
    xx_net_request_init(request);
    xx_net_request_setup(request, method, url);
    request->backend = backend;
    request->proxy_mode = XX_NET_PROXY_NONE; /* Never route 127.0.0.1 through a system proxy. */
}

static xx_net_status_t run(xx_net_request_t *request, xx_net_response_t *response)
{
    xx_net_status_t status = xx_net_http_perform(request, response);

    if (status != XX_NET_OK) {
        printf("    [%s %s] -> %s: %s\n", request->method ? request->method : "GET", request->url, xx_net_status_string(status), response->error_message);
    }

    return status;
}

static bool body_equals(const xx_net_response_t *response, const void *data, size_t size)
{
    return (response->body.size == size) && ((size == 0) || (memcmp(response->body.data, data, size) == 0));
}

/* --- Scenarios ----------------------------------------------------------- */

static void test_basic(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    char expected_url[128];

    xx_net_response_init(&response);
    make_request(&request, backend, "GET", "/hello");
    xx_net_request_add_header(&request, "X-Custom", "1", 0);
    xx_net_request_add_header(&request, "Connection", "keep-alive", 0); /* Managed by the library: ignored. */

    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 200);
    XX_CHECK(xx_net_response_ok(&response));
    XX_CHECK_STR(response.reason, "OK");
    XX_CHECK(body_equals(&response, "Hello, world", 12));
    XX_CHECK_INT(response.body_size, 12);
    XX_CHECK_STR(xx_net_response_header(&response, "x-test"), "yes");
    XX_CHECK_INT(count_headers(&response.headers, "X-Dup"), 2);
    XX_CHECK_STR(xx_net_response_header(&response, "Content-Type"), "text/plain");
    XX_CHECK_INT(response.backend, backend);
    XX_CHECK_INT(response.redirect_count, 0);
    XX_CHECK_STR(response.error_message, "");
    snprintf(expected_url, sizeof(expected_url), "%s/hello", g_base);
    XX_CHECK_STR(response.url, expected_url);

    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "User-Agent"), "xxnetlib/" XXNETLIB_VERSION_STRING);
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "Accept"), "*/*");
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "X-Custom"), "1");
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "Host"), g_base + 7);
    XX_CHECK_INT(count_headers(&g_main.last_headers, "Host"), 1);
    XX_CHECK(xx_net_headers_get(&g_main.last_headers, "Expect") == NULL);
    XX_CHECK_INT(count_headers(&g_main.last_headers, "Content-Length"), 0);
    xx_net_request_free(&request);

    /* A user agent from the request field. */
    make_request(&request, backend, "GET", "/headers");
    request.user_agent = xx_str_dup("TestAgent/2");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "User-Agent"), "TestAgent/2");
    xx_net_request_free(&request);

    /* HEAD: headers only. */
    make_request(&request, backend, "HEAD", "/hello");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 200);
    XX_CHECK_INT(response.body.size, 0);
    XX_CHECK_STR(xx_net_response_header(&response, "Content-Length"), "12");
    XX_CHECK_STR(g_main.last_method, "HEAD");
    xx_net_request_free(&request);

    /* 404 is a transport success; the body is kept. */
    make_request(&request, backend, "GET", "/missing");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 404);
    XX_CHECK(!xx_net_response_ok(&response));
    XX_CHECK(body_equals(&response, "not found", 9));
    xx_net_request_free(&request);

    /* 204 has no body. */
    make_request(&request, backend, "GET", "/nocontent");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 204);
    XX_CHECK_INT(response.body.size, 0);
    xx_net_request_free(&request);

    xx_net_response_free(&response);
}

static void test_framing(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;

    xx_net_response_init(&response);

    make_request(&request, backend, "GET", "/chunked");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK(body_equals(&response, g_main.pattern.data, g_main.pattern.size));
    XX_CHECK_INT(response.body_size, PATTERN_SIZE);
    xx_net_request_free(&request);

    make_request(&request, backend, "GET", "/close");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK(body_equals(&response, g_main.pattern.data, g_main.pattern.size));
    xx_net_request_free(&request);

    if (backend == XX_NET_BACKEND_NATIVE) {
        make_request(&request, backend, "GET", "/coded-close");
        XX_CHECK_INT(run(&request, &response), XX_NET_OK);
        XX_CHECK(body_equals(&response, "coded data", 10));
        xx_net_request_free(&request);

        make_request(&request, backend, "GET", "/coded-chunked");
        XX_CHECK_INT(run(&request, &response), XX_NET_OK);
        XX_CHECK(body_equals(&response, "coded data", 10));
        xx_net_request_free(&request);
    }

    make_request(&request, backend, "GET", "/big");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.body.size, 1024 * 1024);
    xx_net_request_free(&request);

    make_request(&request, backend, "GET", "/truncated");
    XX_CHECK_INT(run(&request, &response), XX_NET_ERROR_RECEIVE);
    XX_CHECK_INT(response.status_code, 200);
    XX_CHECK(response.error_message[0] != '\0');
    xx_net_request_free(&request);

    /* These lengths describe a representation, not bytes on the wire. */
    make_request(&request, backend, "HEAD", "/truncated");
    request.max_body_size = 1;
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.body_size, 0);
    XX_CHECK_STR(xx_net_response_header(&response, "Content-Length"), "100");
    xx_net_request_free(&request);
    make_request(&request, backend, "GET", "/notmodified");
    request.max_body_size = 1;
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 304);
    XX_CHECK_INT(response.body_size, 0);
    XX_CHECK_STR(xx_net_response_header(&response, "Content-Length"), "100");
    xx_net_request_free(&request);

    xx_net_response_free(&response);
}

static void test_bodies(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    xx_pd_struct pd = xx_pd_init();
    progress_t progress;
    xx_pd_observer previous;
    xx_buf_t big;
    xx_io_device *device;

    xx_net_response_init(&response);
    xx_buf_init(&big);
    fill_pattern(&big, 3 * 1024 * 1024 + 17);

    /* Memory body without a Content-Type: none may be invented. */
    make_request(&request, backend, "POST", "/echo");
    xx_net_request_set_body(&request, "a=1&b=2", 7);
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK(body_equals(&response, "a=1&b=2", 7));
    XX_CHECK_STR(xx_net_response_header(&response, "X-Method"), "POST");
    XX_CHECK_STR(xx_net_response_header(&response, "X-Request-Content-Type"), "none");
    XX_CHECK_STR(xx_net_response_header(&response, "X-Content-Length-Count"), "1");
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "Content-Length"), "7");
    xx_net_request_free(&request);

    /* A 3 MB device body, with progress. */
    device = xx_io_mem_open_ro(big.data, big.size);
    make_request(&request, backend, "POST", "/echo");
    xx_net_request_set_header(&request, "Content-Type", "application/json");
    xx_net_request_set_body_device(&request, device, 0, -1);
    memset(&progress, 0, sizeof(progress));
    request.pd = &pd;
    previous = xx_pd_set_observer(&pd, observe, &progress);
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);
    XX_CHECK(body_equals(&response, big.data, big.size));
    XX_CHECK_STR(xx_net_response_header(&response, "X-Request-Content-Type"), "application/json");
    XX_CHECK_INT(progress.upload_total, big.size);
    XX_CHECK_INT(progress.max_upload, big.size);
    XX_CHECK(progress.max_download > 0);
    XX_CHECK(!pd.records[0].is_busy && !pd.records[1].is_busy);
    xx_net_request_free(&request);

    /* A device slice: offset 10, 1000 bytes. */
    make_request(&request, backend, "PUT", "/echo");
    xx_net_request_set_body_device(&request, device, 10, 1000);
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK(body_equals(&response, big.data + 10, 1000));
    XX_CHECK_STR(xx_net_response_header(&response, "X-Method"), "PUT");
    xx_net_request_free(&request);
    xx_io_close(device);

    /* POST without a body still declares an empty one. */
    make_request(&request, backend, "POST", "/echo");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.body.size, 0);
    XX_CHECK_STR(xx_net_response_header(&response, "X-Content-Length-Count"), "1");
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "Content-Length"), "0");
    xx_net_request_free(&request);

    /* DELETE without a body sends none. */
    make_request(&request, backend, "DELETE", "/echo");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_STR(xx_net_response_header(&response, "X-Method"), "DELETE");
    XX_CHECK_INT(g_main.last_body.size, 0);
    xx_net_request_free(&request);

    /* Multipart upload is byte-for-byte what the body device produces. */
    {
        xx_net_multipart_t *multipart = xx_net_multipart_create();
        xx_io_device *body;
        xx_buf_t expected;
        char piece[4096];
        ssize_t got;

        xx_net_multipart_add_field(multipart, "comment", "hello");
        xx_net_multipart_add_data(multipart, "file", "sample.bin", NULL, big.data, 200000);

        make_request(&request, backend, "POST", "/echo");
        XX_CHECK(xx_net_request_set_multipart(&request, multipart));
        XX_CHECK_INT(run(&request, &response), XX_NET_OK);
        XX_CHECK_STR(xx_net_response_header(&response, "X-Request-Content-Type"), xx_net_multipart_content_type(multipart));

        xx_buf_init(&expected);
        body = xx_net_multipart_device(multipart);
        xx_io_seek64(body, 0, XX_RT_SEEK_SET);

        while ((got = xx_io_read(body, piece, sizeof(piece))) > 0) {
            xx_buf_append(&expected, piece, (size_t)got);
        }

        XX_CHECK(body_equals(&response, expected.data, expected.size));
        xx_buf_free(&expected);
        xx_net_request_free(&request);
        xx_net_multipart_destroy(multipart);
    }

    xx_buf_free(&big);
    xx_net_response_free(&response);
}

static void test_redirects(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    char expected_url[128];

    xx_net_response_init(&response);

    make_request(&request, backend, "GET", "/redirect?code=302&to=/hello");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 200);
    XX_CHECK(body_equals(&response, "Hello, world", 12));
    XX_CHECK_INT(response.redirect_count, 1);
    snprintf(expected_url, sizeof(expected_url), "%s/hello", g_base);
    XX_CHECK_STR(response.url, expected_url);
    xx_net_request_free(&request);

    /* Relative locations, three hops. */
    make_request(&request, backend, "GET", "/chain?n=3");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK(body_equals(&response, "end", 3));
    XX_CHECK_INT(response.redirect_count, 3);
    xx_net_request_free(&request);

    make_request(&request, backend, "GET", "/chain?n=3");
    request.max_redirects = 2;
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_TOO_MANY_REDIRECTS);
    XX_CHECK_INT(response.error, XX_NET_ERROR_TOO_MANY_REDIRECTS);
    XX_CHECK_INT(response.status_code, 302);
    XX_CHECK_INT(response.redirect_count, 2);
    xx_net_request_free(&request);

    /* max_redirects 0 hands the 3xx back. */
    make_request(&request, backend, "GET", "/redirect?code=301&to=/hello");
    request.max_redirects = 0;
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 301);
    XX_CHECK_STR(xx_net_response_header(&response, "Location"), "/hello");
    XX_CHECK(body_equals(&response, "moved", 5));
    xx_net_request_free(&request);

    /* 303 and 302 turn a POST into a GET without a body. */
    make_request(&request, backend, "POST", "/redirect?code=303&to=/echo");
    xx_net_request_set_body(&request, "payload", 7);
    xx_net_request_set_header(&request, "Content-Type", "text/plain");
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_STR(xx_net_response_header(&response, "X-Method"), "GET");
    XX_CHECK_STR(xx_net_response_header(&response, "X-Request-Content-Type"), "none");
    XX_CHECK_INT(response.body.size, 0);
    xx_net_request_free(&request);

    make_request(&request, backend, "POST", "/redirect?code=302&to=/echo");
    xx_net_request_set_body(&request, "payload", 7);
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_STR(xx_net_response_header(&response, "X-Method"), "GET");
    xx_net_request_free(&request);

    /* 307 replays method and body, also from a device. */
    {
        xx_buf_t data;
        xx_io_device *device;

        xx_buf_init(&data);
        fill_pattern(&data, 100000);
        device = xx_io_mem_open_ro(data.data, data.size);

        make_request(&request, backend, "POST", "/redirect?code=307&to=/echo");
        xx_net_request_set_body_device(&request, device, 0, -1);
        XX_CHECK_INT(run(&request, &response), XX_NET_OK);
        XX_CHECK_STR(xx_net_response_header(&response, "X-Method"), "POST");
        XX_CHECK(body_equals(&response, data.data, data.size));
        XX_CHECK_INT(response.redirect_count, 1);
        xx_net_request_free(&request);

        make_request(&request, backend, "PUT", "/redirect?code=308&to=/echo");
        xx_net_request_set_body(&request, "replayed", 8);
        XX_CHECK_INT(run(&request, &response), XX_NET_OK);
        XX_CHECK_STR(xx_net_response_header(&response, "X-Method"), "PUT");
        XX_CHECK(body_equals(&response, "replayed", 8));
        xx_net_request_free(&request);

        xx_io_close(device);
        xx_buf_free(&data);
    }

    /* Same origin keeps credentials ... */
    make_request(&request, backend, "GET", "/redirect?code=302&to=/headers");
    xx_net_request_set_bearer_token(&request, "t0k3n");
    xx_net_request_add_header(&request, "X-Secret", "s", XX_NET_HEADER_SENSITIVE);
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "Authorization"), "Bearer t0k3n");
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "X-Secret"), "s");
    xx_net_request_free(&request);

    /* ... another origin (other port) gets none. */
    make_request(&request, backend, "GET", "/cross");
    xx_net_request_set_bearer_token(&request, "t0k3n");
    xx_net_request_add_header(&request, "X-Secret", "s", XX_NET_HEADER_SENSITIVE);
    xx_net_request_add_header(&request, "X-Plain", "p", 0);
    xx_net_request_add_header(&request, "Cookie", "c=1", 0);
    xx_net_headers_clear(&g_other.last_headers);
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK(body_equals(&response, "ok", 2));
    XX_CHECK_INT(response.redirect_count, 1);
    XX_CHECK_STR(xx_net_headers_get(&g_other.last_headers, "X-Plain"), "p");
    XX_CHECK(xx_net_headers_get(&g_other.last_headers, "Authorization") == NULL);
    XX_CHECK(xx_net_headers_get(&g_other.last_headers, "X-Secret") == NULL);
    XX_CHECK(xx_net_headers_get(&g_other.last_headers, "Cookie") == NULL);
    xx_net_request_free(&request);

    /* A Location that is not a URL. */
    make_request(&request, backend, "GET", "/redirect?code=302&to=ftp://example.com/x");
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_REDIRECT_REFUSED);
    xx_net_request_free(&request);

    xx_net_response_free(&response);
}

static void test_auth_url(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    char url[160];
    char expected_url[160];

    xx_net_response_init(&response);
    xx_net_request_init(&request);
    snprintf(url, sizeof(url), "http://user:p%%40ss@127.0.0.1:%u/headers", (unsigned)xx_net_test_server_port(g_other.other));
    xx_net_request_setup(&request, "GET", url);
    request.backend = backend;
    request.proxy_mode = XX_NET_PROXY_NONE;

    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "Authorization"), "Basic dXNlcjpwQHNz");
    snprintf(expected_url, sizeof(expected_url), "%s/headers", g_base);
    XX_CHECK_STR(response.url, expected_url);

    xx_net_request_free(&request);
    xx_net_response_free(&response);
}

static void test_sink(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    xx_io_device *sink;
    char *data;
    size_t size = 0;

    xx_net_response_init(&response);

    sink = xx_io_file_open(g_sink_file, "wb");
    make_request(&request, backend, "GET", "/chunked");
    request.sink = sink;
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    xx_io_close(sink);
    XX_CHECK_INT(response.body.size, 0);
    XX_CHECK_INT(response.body_size, PATTERN_SIZE);
    data = xx_net_test_read_file(g_sink_file, &size);
    XX_CHECK(data && (size == PATTERN_SIZE) && (memcmp(data, g_main.pattern.data, size) == 0));
    xx_net_free(data);
    xx_net_request_free(&request);

    /* An error page stays in memory; the sink is untouched. */
    sink = xx_io_file_open(g_sink_file, "wb");
    make_request(&request, backend, "GET", "/missing");
    request.sink = sink;
    XX_CHECK_INT(run(&request, &response), XX_NET_OK);
    xx_io_close(sink);
    XX_CHECK_INT(response.status_code, 404);
    XX_CHECK(body_equals(&response, "not found", 9));
    data = xx_net_test_read_file(g_sink_file, &size);
    XX_CHECK(data && (size == 0));
    xx_net_free(data);
    xx_net_request_free(&request);

    remove(g_sink_file);
    xx_net_response_free(&response);
}

static void test_failures(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    xx_pd_struct pd = xx_pd_init();
    progress_t progress;
    xx_pd_observer previous;
    long long started;
    xx_net_status_t status;

    xx_net_response_init(&response);

    /* Body limit, announced by Content-Length. */
    make_request(&request, backend, "GET", "/big");
    request.max_body_size = 1000;
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_BODY_TOO_LARGE);
    XX_CHECK_INT(response.status_code, 200);
    xx_net_request_free(&request);

    /* Body limit, chunked: found while reading. */
    make_request(&request, backend, "GET", "/chunked");
    request.max_body_size = 50000;
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_BODY_TOO_LARGE);
    xx_net_request_free(&request);

    /* Inactivity timeout. libcurl measures it in whole seconds (low-speed
     * limit), so 300 ms becomes one second there; the server waits three. */
    make_request(&request, backend, "GET", "/slow");
    request.timeout_ms = 300;
    started = xx_rt_clock_ms();
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_TIMEOUT);
    XX_CHECK(xx_rt_clock_ms() - started < ((backend == XX_NET_BACKEND_CURL) ? 2800 : 1000));
    XX_CHECK(response.error_message[0] != '\0');
    xx_net_request_free(&request);

    /* Cancellation through the progress structure, mid-body. */
    make_request(&request, backend, "GET", "/stream");
    memset(&progress, 0, sizeof(progress));
    progress.stop_after_download = 64 * 1024;
    request.pd = &pd;
    previous = xx_pd_set_observer(&pd, observe, &progress);
    started = xx_rt_clock_ms();
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_CANCELLED);
    xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);
    XX_CHECK(xx_pd_is_stopped(&pd));
    XX_CHECK(response.body_size < 4 * 1024 * 1024);
    XX_CHECK(xx_rt_clock_ms() - started < 5000);
    xx_net_request_free(&request);

    /* Stopped from another thread while waiting for the response header. */
    {
        xx_pd_struct waiting = xx_pd_init();
        xx_net_test_stopper_t *stopper;

        make_request(&request, backend, "GET", "/slow");
        request.pd = &waiting;
        stopper = xx_net_test_stop_later(&waiting, 300);
        started = xx_rt_clock_ms();
        XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_CANCELLED);
        XX_CHECK(xx_rt_clock_ms() - started < 2000);
        xx_net_test_stop_join(stopper);
        xx_net_request_free(&request);
    }

    /* Already stopped: nothing is sent. */
    make_request(&request, backend, "GET", "/hello");
    request.pd = &pd;
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_CANCELLED);
    xx_net_request_free(&request);

    /* The server hangs up without answering. */
    make_request(&request, backend, "GET", "/drop");
    status = xx_net_http_perform(&request, &response);
    XX_CHECK((status == XX_NET_ERROR_RECEIVE) || (status == XX_NET_ERROR_PROTOCOL));
    XX_CHECK_INT(response.status_code, 0);
    xx_net_request_free(&request);

    xx_net_response_free(&response);
}

static void test_stalled_upload(void)
{
    const size_t size = 16u * 1024u * 1024u;
    xx_net_socket_t *listener = NULL;
    xx_net_request_t request;
    xx_net_response_t response;
    xx_pd_struct pd = xx_pd_init();
    xx_net_test_stopper_t *stopper;
    progress_t progress = {0};
    char url[64];
    void *data = calloc(size, 1);

    /* A loopback listener completes the TCP handshake but never drains the upload. */
    XX_CHECK_INT(xx_net_tcp_listen("127.0.0.1", 0, 1, &listener), XX_NET_OK);
    XX_CHECK(data != NULL);
    if (listener && data) {
        snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)xx_net_socket_local_port(listener));
        xx_net_request_init(&request);
        xx_net_response_init(&response);
        xx_net_request_setup(&request, "POST", url);
        xx_net_request_set_body(&request, data, size);
        request.backend = XX_NET_BACKEND_NATIVE;
        request.proxy_mode = XX_NET_PROXY_NONE;
        request.timeout_ms = 3000;
        request.pd = &pd;
        stopper = xx_net_test_stop_later(&pd, 300);
        XX_CHECK(stopper != NULL);
        if (stopper) {
            long long started = xx_rt_clock_ms();
            xx_pd_observer previous = xx_pd_set_observer(&pd, observe, &progress);
            XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_CANCELLED);
            xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);
            XX_CHECK(xx_rt_clock_ms() - started < 2000);
            XX_CHECK(progress.max_upload > 0 && progress.max_upload < size);
            XX_CHECK_STR(response.error_message, "Cancelled");
            xx_net_test_stop_join(stopper);
        }
        xx_net_request_free(&request);
        xx_net_response_free(&response);
    }

    xx_net_socket_close(listener);
    free(data);
}

static void test_refused(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    xx_net_socket_t *probe = NULL;
    char url[64];
    uint16_t port;

    /* A port that was free a moment ago. */
    XX_CHECK_INT(xx_net_tcp_listen("127.0.0.1", 0, 1, &probe), XX_NET_OK);
    port = xx_net_socket_local_port(probe);
    xx_net_socket_close(probe);

    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
    xx_net_response_init(&response);
    xx_net_request_init(&request);
    xx_net_request_setup(&request, "GET", url);
    request.backend = backend;
    request.proxy_mode = XX_NET_PROXY_NONE;
    request.connect_timeout_ms = 5000;

    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_CONNECT);
    XX_CHECK(response.error_message[0] != '\0');

    xx_net_request_free(&request);
    xx_net_response_free(&response);
}

static void run_backend(xx_net_backend_t backend)
{
    int before = g_xx_check_failures;

    printf("backend %s\n", xx_net_backend_name(backend));
    test_basic(backend);
    test_framing(backend);
    test_bodies(backend);
    test_redirects(backend);
    test_auth_url(backend);
    test_sink(backend);
    test_failures(backend);
    if (backend == XX_NET_BACKEND_NATIVE) test_stalled_upload();
    test_refused(backend);
    printf("  %s: %d failure(s)\n", xx_net_backend_name(backend), g_xx_check_failures - before);
}

/* --- Backend-independent ------------------------------------------------- */

static void test_arguments(void)
{
    xx_net_request_t request;
    xx_net_response_t response;

    xx_net_request_init(&request);
    xx_net_response_init(&response);

    XX_CHECK_INT(xx_net_http_perform(NULL, &response), XX_NET_ERROR_INVALID_ARGUMENT);
    XX_CHECK_INT(xx_net_http_perform(&request, NULL), XX_NET_ERROR_INVALID_ARGUMENT);
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_INVALID_ARGUMENT);

    xx_net_request_setup(&request, "GE T", "http://127.0.0.1/");
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_INVALID_ARGUMENT);

    xx_net_request_setup(&request, "GET", "not a url");
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_INVALID_URL);

    xx_net_request_setup(&request, "GET", "ftp://127.0.0.1/");
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_UNSUPPORTED);

    xx_net_request_setup(&request, "GET", "https://127.0.0.1/");
    request.backend = XX_NET_BACKEND_NATIVE;
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_UNSUPPORTED);
    XX_CHECK(strstr(response.error_message, "TLS") != NULL);

    request.backend = XX_NET_BACKEND_DEFAULT;
    xx_net_request_setup(&request, "GET", "http://127.0.0.1/");
    request.proxy_mode = XX_NET_PROXY_URL;
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_INVALID_URL);
    request.proxy = xx_str_dup("https://proxy.example/");
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_INVALID_URL);

    request.proxy_mode = XX_NET_PROXY_NONE;
    xx_net_request_set_body_device(&request, NULL, 0, -1);
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_ERROR_INVALID_ARGUMENT);

    XX_CHECK(!xx_net_request_add_header(&request, "X-Bad", "a\r\nb", 0));
    XX_CHECK(!xx_net_request_setup(&request, "GET", NULL));

#if !defined(_WIN32)
    request.backend = XX_NET_BACKEND_WINHTTP;
    XX_CHECK(!xx_net_backend_available(XX_NET_BACKEND_WINHTTP));
#endif

    xx_net_request_free(&request);
    xx_net_response_free(&response);

    XX_CHECK(xx_net_backend_available(XX_NET_BACKEND_NATIVE));
    XX_CHECK(xx_net_backend_available(xx_net_backend_default()));
    XX_CHECK_STR(xx_net_backend_name(XX_NET_BACKEND_NATIVE), "native");
}

static void test_helpers(void)
{
    char url[160];
    int status_code = 0;
    char *data;
    size_t size = 0;
    xx_net_response_t response;

    /* The helpers use the default backend and the system proxy settings. */
    xx_net_response_init(&response);
    snprintf(url, sizeof(url), "%s/hello", g_base);
    XX_CHECK_INT(xx_net_http_get(url, &response), XX_NET_OK);
    XX_CHECK(body_equals(&response, "Hello, world", 12));
    XX_CHECK_INT(xx_net_http_get(NULL, &response), XX_NET_ERROR_INVALID_ARGUMENT);
    XX_CHECK_INT(response.error, XX_NET_ERROR_INVALID_ARGUMENT);
    XX_CHECK_INT(response.status_code, 0);
    XX_CHECK(response.url == NULL);
    XX_CHECK_INT(response.body_size, 0);
    XX_CHECK_INT(response.body.size, 0);
    XX_CHECK_INT(xx_net_headers_count(&response.headers), 0);
    XX_CHECK_STR(response.error_message, "No request URL");
    xx_net_response_free(&response);

    XX_CHECK(xx_net_http_url_exists(url));
    snprintf(url, sizeof(url), "%s/missing", g_base);
    XX_CHECK(!xx_net_http_url_exists(url));

    remove(g_download_file);
    snprintf(url, sizeof(url), "%s/chunked", g_base);
    XX_CHECK_INT(xx_net_http_download(url, g_download_file, NULL, &status_code), XX_NET_OK);
    XX_CHECK_INT(status_code, 200);
    data = xx_net_test_read_file(g_download_file, &size);
    XX_CHECK(data && (size == PATTERN_SIZE) && (memcmp(data, g_main.pattern.data, size) == 0));
    xx_net_free(data);
    XX_CHECK(!xx_io_file_exists_a("xxnetlib_http_download.bin.part"));
    remove(g_download_file);

    snprintf(url, sizeof(url), "%s/missing", g_base);
    XX_CHECK_INT(xx_net_http_download(url, g_download_file, NULL, &status_code), XX_NET_OK);
    XX_CHECK_INT(status_code, 404);
    XX_CHECK(!xx_io_file_exists_a(g_download_file));
    XX_CHECK(!xx_io_file_exists_a("xxnetlib_http_download.bin.part"));

    /* A prepared request: its headers go out (also after a redirect), the
     * caller's sink is not used, and the request is left as it was. */
    {
        xx_net_request_t request;
        xx_pd_struct pd = xx_pd_init();

        xx_net_request_init(&request);
        snprintf(url, sizeof(url), "%s/redirect?code=302&to=/chunked", g_base);
        XX_CHECK(xx_net_request_setup(&request, "GET", url));
        XX_CHECK(xx_net_request_set_header(&request, "User-Agent", "Microsoft-Symbol-Server/10.0.0.0"));
        request.max_body_size = 0;
        XX_CHECK_INT(xx_net_http_download_request(&request, g_download_file, &status_code), XX_NET_OK);
        XX_CHECK_INT(status_code, 200);
        XX_CHECK_STR(xx_net_headers_get(&g_main.last_headers, "User-Agent"), "Microsoft-Symbol-Server/10.0.0.0");
        data = xx_net_test_read_file(g_download_file, &size);
        XX_CHECK(data && (size == PATTERN_SIZE) && (memcmp(data, g_main.pattern.data, size) == 0));
        xx_net_free(data);
        XX_CHECK(request.sink == NULL);
        XX_CHECK(request.max_body_size == 0);
        remove(g_download_file);

        snprintf(url, sizeof(url), "%s/missing", g_base);
        XX_CHECK(xx_net_request_setup(&request, "GET", url));
        XX_CHECK_INT(xx_net_http_download_request(&request, g_download_file, &status_code), XX_NET_OK);
        XX_CHECK_INT(status_code, 404);
        XX_CHECK(!xx_io_file_exists_a(g_download_file));

        snprintf(url, sizeof(url), "%s/chunked", g_base);
        XX_CHECK(xx_net_request_setup(&request, "GET", url));
        xx_pd_stop(&pd);
        request.pd = &pd;
        XX_CHECK_INT(xx_net_http_download_request(&request, g_download_file, &status_code), XX_NET_ERROR_CANCELLED);
        XX_CHECK(!xx_io_file_exists_a(g_download_file));
        XX_CHECK_INT(xx_net_http_download_request(NULL, g_download_file, &status_code), XX_NET_ERROR_INVALID_ARGUMENT);
        xx_net_request_free(&request);
    }
}

static void write_download_fixture(const char *path, const char *text)
{
    xx_io_device *file = xx_io_file_open(path, "wb");
    XX_CHECK(file != NULL);
    if (file) {
        XX_CHECK_INT(xx_io_write(file, text, strlen(text)), (long long)strlen(text));
        XX_CHECK_INT(xx_io_close(file), 0);
    }
}

static void check_download_fixture(const char *path, const char *text)
{
    size_t size = 0;
    char *data = xx_net_test_read_file(path, &size);
    XX_CHECK(data && size == strlen(text) && memcmp(data, text, size) == 0);
    xx_net_free(data);
}

typedef struct nested_download_s {
    const char *url;
    const char *path;
    bool called;
    xx_net_status_t status;
} nested_download_t;

/* Start another download while the outer invocation still owns its stage.
 * A fixed <destination>.part path corrupts that outer file or its rename. */
static bool nested_download(const xx_pd_struct *pd, void *user)
{
    nested_download_t *nested = (nested_download_t *)user;
    for (int i = 0; i < XX_PD_LEVELS; i++) {
        if (!nested->called && pd->records[i].is_busy && !strcmp(pd->records[i].status, "Downloading")) {
            int status_code = 0;
            nested->called = true;
            nested->status = xx_net_http_download(nested->url, nested->path, NULL, &status_code);
            XX_CHECK_INT(status_code, 200);
            break;
        }
    }
    return false;
}

static void test_download_safety(void)
{
    static const char path[] = "xxnetlib_http_safe.bin";
    static const char existing_part[] = "xxnetlib_http_safe.bin.part";
    char url[160], nested_url[160];
    int status_code = 0;
    xx_pd_struct pd = xx_pd_init();
    xx_pd_observer previous;
    progress_t progress;
    nested_download_t nested;

    write_download_fixture(path, "existing destination");
    write_download_fixture(existing_part, "unrelated partial file");
    snprintf(url, sizeof(url), "%s/missing", g_base);
    XX_CHECK_INT(xx_net_http_download(url, path, NULL, &status_code), XX_NET_OK);
    XX_CHECK_INT(status_code, 404);
    check_download_fixture(path, "existing destination");
    check_download_fixture(existing_part, "unrelated partial file");

    snprintf(url, sizeof(url), "%s/truncated", g_base);
    XX_CHECK_INT(xx_net_http_download(url, path, NULL, &status_code), XX_NET_ERROR_RECEIVE);
    XX_CHECK_INT(status_code, 200);
    check_download_fixture(path, "existing destination");
    check_download_fixture(existing_part, "unrelated partial file");

    snprintf(url, sizeof(url), "%s/chunked", g_base);
    memset(&progress, 0, sizeof(progress));
    progress.stop_after_download = 1;
    previous = xx_pd_set_observer(&pd, observe, &progress);
    XX_CHECK_INT(xx_net_http_download(url, path, &pd, &status_code), XX_NET_ERROR_CANCELLED);
    xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);
    XX_CHECK(progress.max_download > 0);
    check_download_fixture(path, "existing destination");
    check_download_fixture(existing_part, "unrelated partial file");

    /* Already cancelled: do not create a stage or replace anything. */
    XX_CHECK_INT(xx_net_http_download(url, path, &pd, &status_code), XX_NET_ERROR_CANCELLED);
    XX_CHECK_INT(status_code, 0);
    check_download_fixture(path, "existing destination");

    /* Cross-thread stop must interrupt a backend waiting for response headers,
     * before any worker-side progress observer gets an opportunity to run. */
    {
        xx_net_test_stopper_t *stopper;
        long long started;
        pd = xx_pd_init();
        snprintf(url, sizeof(url), "%s/slow", g_base);
        stopper = xx_net_test_stop_later(&pd, 100);
        XX_CHECK(stopper != NULL);
        if (stopper) {
            started = xx_rt_clock_ms();
            XX_CHECK_INT(xx_net_http_download(url, path, &pd, &status_code), XX_NET_ERROR_CANCELLED);
            xx_net_test_stop_join(stopper);
            XX_CHECK(xx_pd_is_stopped(&pd));
            XX_CHECK(xx_rt_clock_ms() - started < 2000);
            check_download_fixture(path, "existing destination");
            check_download_fixture(existing_part, "unrelated partial file");
        }
    }

    snprintf(url, sizeof(url), "%s/hello", g_base);
    XX_CHECK_INT(xx_net_http_download(url, path, NULL, &status_code), XX_NET_OK);
    XX_CHECK_INT(status_code, 200);
    check_download_fixture(path, "Hello, world");
    check_download_fixture(existing_part, "unrelated partial file");

    pd = xx_pd_init();
    snprintf(nested_url, sizeof(nested_url), "%s/chunked", g_base);
    memset(&nested, 0, sizeof(nested));
    nested.url = nested_url;
    nested.path = path;
    previous = xx_pd_set_observer(&pd, nested_download, &nested);
    XX_CHECK_INT(xx_net_http_download(url, path, &pd, &status_code), XX_NET_OK);
    xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);
    XX_CHECK(nested.called);
    XX_CHECK_INT(nested.status, XX_NET_OK);
    check_download_fixture(path, "Hello, world");
    check_download_fixture(existing_part, "unrelated partial file");

    XX_CHECK_INT(xx_net_http_download("", path, NULL, NULL), XX_NET_ERROR_INVALID_ARGUMENT);
    XX_CHECK_INT(xx_net_http_download(url, "", NULL, NULL), XX_NET_ERROR_INVALID_ARGUMENT);
    remove(path);
    remove(existing_part);
}

static void state_init(test_state_t *state, const char *name)
{
    memset(state, 0, sizeof(*state));
    state->name = name;
    xx_net_headers_init(&state->last_headers);
    xx_buf_init(&state->last_body);
    xx_buf_init(&state->pattern);
    fill_pattern(&state->pattern, PATTERN_SIZE);
}

static void state_free(test_state_t *state)
{
    xx_net_headers_free(&state->last_headers);
    xx_buf_free(&state->last_body);
    xx_buf_free(&state->pattern);
}

int main(void)
{
    static const xx_net_backend_t backends[] = {XX_NET_BACKEND_NATIVE, XX_NET_BACKEND_WINHTTP, XX_NET_BACKEND_CURL};
    xx_net_test_server_t *main_server;
    xx_net_test_server_t *other_server;

    test_header_replacement();
    state_init(&g_main, "main");
    state_init(&g_other, "other");

    main_server = xx_net_test_server_start(handler, &g_main);
    other_server = xx_net_test_server_start(handler, &g_other);
    XX_CHECK(main_server && other_server);

    if (!main_server || !other_server) {
        return XX_CHECK_RESULT();
    }

    g_main.other = other_server;
    g_other.other = main_server;
    snprintf(g_base, sizeof(g_base), "%s", xx_net_test_server_url(main_server));
    printf("test server %s, default backend %s\n", g_base, xx_net_backend_name(xx_net_backend_default()));

    test_arguments();

    for (size_t i = 0; i < sizeof(backends) / sizeof(backends[0]); i++) {
        if (xx_net_backend_available(backends[i])) {
            run_backend(backends[i]);
        } else {
            printf("backend %s not available, skipped\n", xx_net_backend_name(backends[i]));
        }
    }

    test_helpers();
    test_download_safety();

    xx_net_test_server_stop(main_server);
    xx_net_test_server_stop(other_server);
    state_free(&g_main);
    state_free(&g_other);

    return XX_CHECK_RESULT();
}
