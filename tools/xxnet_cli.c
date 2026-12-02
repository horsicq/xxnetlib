/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/* xxnet: a small curl-like client on top of xxnetlib. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

#include "xxnetlib/xxnetlib.h"
#include "xxfclib/strings/xx_string.h"

static void usage(void)
{
    fprintf(stderr,
            "xxnet %s - HTTP client\n"
            "Usage: xxnet [options] URL\n"
            "  -X METHOD         request method (default GET, or POST with -d/-F)\n"
            "  -H 'Name: value'  add a request header (repeatable)\n"
            "  -d DATA           request body; -d @FILE sends a file\n"
            "  -F name=value     multipart field; name=@FILE uploads a file (repeatable)\n"
            "  -u USER:PASSWORD  basic authentication\n"
            "  --bearer TOKEN    bearer authentication\n"
            "  -o FILE           write the body to FILE\n"
            "  -i                print response headers\n"
            "  -I                HEAD request\n"
            "  -L N              follow at most N redirects (default 10, 0 = none)\n"
            "  -k                do not verify TLS certificates\n"
            "  --timeout MS      inactivity timeout\n"
            "  --proxy URL       use an HTTP proxy;  --noproxy  connect directly\n"
            "  --backend NAME    native, winhttp or curl\n"
            "  -v                verbose\n"
            "Exit status: 0 success, 1 transfer or output error, 2 HTTP status >= 400, 3 usage.\n",
            xx_net_version());
}

static bool add_header_line(xx_net_request_t *request, const char *line)
{
    const char *colon = strchr(line, ':');
    char name[256];
    const char *value;
    size_t length;

    if (!colon || (colon == line) || ((size_t)(colon - line) >= sizeof(name))) {
        return false;
    }

    length = (size_t)(colon - line);
    memcpy(name, line, length);
    name[length] = '\0';
    value = colon + 1;

    while (*value == ' ') {
        value++;
    }

    return xx_net_request_add_header(request, name, value, 0);
}

static bool parse_uint32(const char *text, uint32_t *value)
{
    char *end;
    unsigned long long number;

    if (*text < '0' || *text > '9') {
        return false;
    }

    number = strtoull(text, &end, 10);
    if (*end != '\0' || number > UINT32_MAX) {
        return false;
    }

    *value = (uint32_t)number;
    return true;
}

int main(int argc, char **argv)
{
    xx_net_request_t request;
    xx_net_response_t response;
    xx_net_multipart_t *multipart = NULL;
    xx_io_device *body_device = NULL;
    xx_io_device *output = NULL;
    const char *method = NULL;
    const char *url = NULL;
    const char *data = NULL;
    const char *output_path = NULL;
    bool show_headers = false;
    bool verbose = false;
    int result = 3;
    xx_net_status_t status;

    xx_net_request_init(&request);
    xx_net_response_init(&response);

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *next = (i + 1 < argc) ? argv[i + 1] : NULL;

        if (!strcmp(arg, "-X") && next) {
            method = argv[++i];
        } else if (!strcmp(arg, "-H") && next) {
            if (!add_header_line(&request, argv[++i])) {
                fprintf(stderr, "invalid header: %s\n", argv[i]);
                goto cleanup;
            }
        } else if (!strcmp(arg, "-d") && next) {
            data = argv[++i];
        } else if (!strcmp(arg, "-F") && next) {
            const char *field = argv[++i];
            const char *equals = strchr(field, '=');
            char name[256];
            bool ok;

            if (!equals || ((size_t)(equals - field) >= sizeof(name))) {
                fprintf(stderr, "invalid form field: %s\n", field);
                goto cleanup;
            }

            memcpy(name, field, (size_t)(equals - field));
            name[equals - field] = '\0';

            if (!multipart) {
                multipart = xx_net_multipart_create();
            }

            ok = (equals[1] == '@') ? xx_net_multipart_add_file(multipart, name, equals + 2, NULL, NULL) : xx_net_multipart_add_field(multipart, name, equals + 1);

            if (!ok) {
                fprintf(stderr, "cannot add form field: %s\n", field);
                goto cleanup;
            }
        } else if (!strcmp(arg, "-u") && next) {
            char *pair = argv[++i];
            char *colon = strchr(pair, ':');

            if (colon) *colon = '\0';
            if (!xx_net_request_set_basic_auth(&request, pair, colon ? colon + 1 : "")) {
                fprintf(stderr, "cannot set basic authentication\n");
                goto cleanup;
            }
        } else if (!strcmp(arg, "--bearer") && next) {
            if (!xx_net_request_set_bearer_token(&request, argv[++i])) {
                fprintf(stderr, "cannot set bearer authentication\n");
                goto cleanup;
            }
        } else if (!strcmp(arg, "-o") && next) {
            output_path = argv[++i];
        } else if (!strcmp(arg, "-i")) {
            show_headers = true;
        } else if (!strcmp(arg, "-I")) {
            method = "HEAD";
            show_headers = true;
        } else if ((!strcmp(arg, "-L") || !strcmp(arg, "--timeout")) && next) {
            uint32_t *value = !strcmp(arg, "-L") ? &request.max_redirects : &request.timeout_ms;
            if (!parse_uint32(argv[++i], value)) {
                fprintf(stderr, "%s requires an integer from 0 to 4294967295\n", arg);
                goto cleanup;
            }
        } else if (!strcmp(arg, "-k")) {
            request.verify_tls = false;
        } else if (!strcmp(arg, "--proxy") && next) {
            request.proxy_mode = XX_NET_PROXY_URL;
            xx_str_free(request.proxy);
            request.proxy = xx_str_dup(argv[++i]);
            if (!request.proxy) {
                fprintf(stderr, "cannot set proxy\n");
                goto cleanup;
            }
        } else if (!strcmp(arg, "--noproxy")) {
            request.proxy_mode = XX_NET_PROXY_NONE;
        } else if (!strcmp(arg, "--backend") && next) {
            const char *name = argv[++i];

            if (!strcmp(name, "native")) request.backend = XX_NET_BACKEND_NATIVE;
            else if (!strcmp(name, "winhttp")) request.backend = XX_NET_BACKEND_WINHTTP;
            else if (!strcmp(name, "curl")) request.backend = XX_NET_BACKEND_CURL;
            else {
                fprintf(stderr, "unknown backend: %s\n", name);
                goto cleanup;
            }
        } else if (!strcmp(arg, "-v")) {
            verbose = true;
        } else if ((arg[0] == '-') || url) {
            usage();
            goto cleanup;
        } else {
            url = arg;
        }
    }

    if (!url) {
        usage();
        goto cleanup;
    }

    if (!method) {
        method = (data || multipart) ? "POST" : "GET";
    }

    if (!xx_net_request_setup(&request, method, url)) {
        fprintf(stderr, "cannot prepare request\n");
        goto cleanup;
    }

    if (multipart) {
        if (!xx_net_request_set_multipart(&request, multipart)) {
            fprintf(stderr, "cannot prepare multipart body\n");
            goto cleanup;
        }
    } else if (data && (data[0] == '@')) {
        body_device = xx_io_file_open(data + 1, "rb");

        if (!body_device) {
            fprintf(stderr, "cannot open %s\n", data + 1);
            goto cleanup;
        }

        xx_net_request_set_body_device(&request, body_device, 0, -1);
    } else if (data) {
        xx_net_request_set_body(&request, data, strlen(data));
    }

    if (output_path) {
        output = xx_io_file_open(output_path, "wb");

        if (!output) {
            fprintf(stderr, "cannot create %s\n", output_path);
            goto cleanup;
        }

        request.sink = output;
    }

    status = xx_net_http_perform(&request, &response);

    if (verbose) {
        fprintf(stderr, "* backend: %s\n* url: %s\n* redirects: %u\n", xx_net_backend_name(response.backend), response.url ? response.url : url,
                (unsigned)response.redirect_count);
    }

    if (show_headers && response.status_code) {
        printf("HTTP %d %s\n", response.status_code, response.reason ? response.reason : xx_net_http_reason_phrase(response.status_code));

        for (size_t i = 0; i < xx_net_headers_count(&response.headers); i++) {
            const xx_net_header_t *header = xx_net_headers_at(&response.headers, i);

            printf("%s: %s\n", header->name, header->value);
        }

        printf("\n");
    }

    if (response.body.size) {
#if defined(_WIN32)
        fflush(stdout);
        _setmode(_fileno(stdout), _O_BINARY);
#endif
        if (fwrite(response.body.data, 1, response.body.size, stdout) != response.body.size) {
            fprintf(stderr, "cannot write response to stdout\n");
            result = 1;
            goto cleanup;
        }
    }

    result = 0;
    if ((show_headers || response.body.size) && (fflush(stdout) != 0 || ferror(stdout))) {
        fprintf(stderr, "cannot write response to stdout\n");
        result = 1;
    }

    if (status != XX_NET_OK) {
        fprintf(stderr, "xxnet: %s: %s\n", xx_net_status_string(status), response.error_message);
        result = 1;
    } else if (result == 0 && response.status_code >= 400) {
        result = 2;
    }

cleanup:
    if (output && xx_io_close(output) != 0) {
        fprintf(stderr, "cannot finish writing %s\n", output_path);
        result = 1;
    }
    if (body_device) xx_io_close(body_device);

    xx_net_multipart_destroy(multipart);
    xx_net_response_free(&response);
    xx_net_request_free(&request);

    return result;
}
