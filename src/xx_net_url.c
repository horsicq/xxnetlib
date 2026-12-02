/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_internal.h"

/* A slice of the input text; present distinguishes "absent" from "empty". */
typedef struct xx_net_view_s {
    const char *text;
    size_t size;
    bool present;
} xx_net_view_t;

/* The five components of RFC 3986 appendix B. */
typedef struct xx_net_url_parts_s {
    xx_net_view_t scheme;
    xx_net_view_t authority;
    xx_net_view_t path;
    xx_net_view_t query;
    xx_net_view_t fragment;
} xx_net_url_parts_t;

static const char g_hex_upper[] = "0123456789ABCDEF";

static bool xx_net_is_alpha(int c)
{
    return ((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z'));
}

static bool xx_net_is_digit(int c)
{
    return (c >= '0') && (c <= '9');
}

static int xx_net_hex_value(int c)
{
    if ((c >= '0') && (c <= '9')) return c - '0';
    if ((c >= 'a') && (c <= 'f')) return c - 'a' + 10;
    if ((c >= 'A') && (c <= 'F')) return c - 'A' + 10;
    return -1;
}

static bool xx_net_is_unreserved(int c)
{
    return xx_net_is_alpha(c) || xx_net_is_digit(c) || (c == '-') || (c == '.') || (c == '_') || (c == '~');
}

/* Bytes that may not appear literally in a path, query or fragment. */
static bool xx_net_needs_escape(unsigned char c)
{
    if ((c <= 0x20) || (c >= 0x7F)) {
        return true;
    }

    switch (c) {
        case '"':
        case '<':
        case '>':
        case '\\':
        case '^':
        case '`':
        case '{':
        case '|':
        case '}': return true;
        default: return false;
    }
}

static void xx_net_view_set(xx_net_view_t *view, const char *text, size_t size)
{
    view->text = text;
    view->size = size;
    view->present = true;
}

static bool xx_net_scheme_valid(const char *text, size_t size)
{
    if (!size || !xx_net_is_alpha((unsigned char)text[0])) {
        return false;
    }

    for (size_t i = 1; i < size; i++) {
        int c = (unsigned char)text[i];

        if (!xx_net_is_alpha(c) && !xx_net_is_digit(c) && (c != '+') && (c != '-') && (c != '.')) {
            return false;
        }
    }

    return true;
}

/* RFC 3986 appendix B: ^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))? */
static void xx_net_url_split(const char *text, xx_net_url_parts_t *parts)
{
    const char *p = text;
    const char *end = text + xx_str_len(text);
    const char *mark = p;

    xx_mem_zero(parts, sizeof(*parts));

    while ((mark < end) && (*mark != ':') && (*mark != '/') && (*mark != '?') && (*mark != '#')) {
        mark++;
    }

    if ((mark < end) && (*mark == ':') && xx_net_scheme_valid(p, (size_t)(mark - p))) {
        xx_net_view_set(&parts->scheme, p, (size_t)(mark - p));
        p = mark + 1;
    }

    if ((end - p >= 2) && (p[0] == '/') && (p[1] == '/')) {
        p += 2;
        mark = p;

        while ((mark < end) && (*mark != '/') && (*mark != '?') && (*mark != '#')) {
            mark++;
        }

        xx_net_view_set(&parts->authority, p, (size_t)(mark - p));
        p = mark;
    }

    mark = p;

    while ((mark < end) && (*mark != '?') && (*mark != '#')) {
        mark++;
    }

    xx_net_view_set(&parts->path, p, (size_t)(mark - p));
    p = mark;

    if ((p < end) && (*p == '?')) {
        p++;
        mark = p;

        while ((mark < end) && (*mark != '#')) {
            mark++;
        }

        xx_net_view_set(&parts->query, p, (size_t)(mark - p));
        p = mark;
    }

    if ((p < end) && (*p == '#')) {
        p++;
        xx_net_view_set(&parts->fragment, p, (size_t)(end - p));
    }
}

/* Copy a path/query/fragment, escaping bytes that may not appear literally
 * and any '%' that does not start a valid escape. */
static char *xx_net_normalize_component(const char *text, size_t size)
{
    xx_buf_t buf;

    xx_buf_init(&buf);

    for (size_t i = 0; i < size; i++) {
        unsigned char c = (unsigned char)text[i];

        if (c == '%') {
            if ((i + 2 < size) && (xx_net_hex_value((unsigned char)text[i + 1]) >= 0) && (xx_net_hex_value((unsigned char)text[i + 2]) >= 0)) {
                xx_buf_append(&buf, text + i, 3);
                i += 2;
            } else {
                xx_buf_append_str(&buf, "%25");
            }
        } else if (xx_net_needs_escape(c)) {
            char escape[3];

            escape[0] = '%';
            escape[1] = g_hex_upper[c >> 4];
            escape[2] = g_hex_upper[c & 0x0F];
            xx_buf_append(&buf, escape, 3);
        } else {
            xx_buf_append_char(&buf, (char)c);
        }
    }

    return xx_buf_detach(&buf, NULL);
}

static char *xx_net_lower_dup(const char *text, size_t size)
{
    char *result = xx_net_strndup(text, size);

    if (result) {
        for (size_t i = 0; i < size; i++) {
            result[i] = (char)xx_net_ascii_lower((unsigned char)result[i]);
        }
    }

    return result;
}

static bool xx_net_host_char_valid(int c)
{
    if (xx_net_is_unreserved(c) || (c == '%')) {
        return true;
    }

    switch (c) {
        case '!':
        case '$':
        case '&':
        case '\'':
        case '(':
        case ')':
        case '*':
        case '+':
        case ',':
        case ';':
        case '=': return true;
        default: return false;
    }
}

static xx_net_status_t xx_net_parse_authority(const char *text, size_t size, xx_net_url_t *url)
{
    const char *host = text;
    size_t host_size = size;
    const char *port = NULL;
    size_t port_size = 0;

    for (size_t i = size; i > 0; i--) {
        if (text[i - 1] == '@') {
            const char *colon = NULL;

            for (size_t j = 0; j + 1 < i; j++) {
                if (text[j] == ':') {
                    colon = text + j;
                    break;
                }
            }

            if (colon) {
                url->user = xx_net_strndup(text, (size_t)(colon - text));
                url->password = xx_net_strndup(colon + 1, (size_t)(text + i - 1 - (colon + 1)));

                if (!url->user || !url->password) return XX_NET_ERROR_NO_MEMORY;
            } else {
                url->user = xx_net_strndup(text, i - 1);

                if (!url->user) return XX_NET_ERROR_NO_MEMORY;
            }

            host = text + i;
            host_size = size - i;
            break;
        }
    }

    if (host_size && (host[0] == '[')) {
        size_t close = 1;

        while ((close < host_size) && (host[close] != ']')) {
            close++;
        }

        if ((close >= host_size) || (close == 1)) {
            return XX_NET_ERROR_INVALID_URL;
        }

        for (size_t i = 1; i < close; i++) {
            int c = (unsigned char)host[i];

            if (!xx_net_is_digit(c) && (xx_net_hex_value(c) < 0) && (c != ':') && (c != '.') && (c != '%')) {
                return XX_NET_ERROR_INVALID_URL;
            }
        }

        if (close + 1 < host_size) {
            if (host[close + 1] != ':') return XX_NET_ERROR_INVALID_URL;

            port = host + close + 2;
            port_size = host_size - close - 2;
        }

        url->host = xx_net_lower_dup(host + 1, close - 1);
    } else {
        size_t colon = 0;

        while ((colon < host_size) && (host[colon] != ':')) {
            colon++;
        }

        if (colon < host_size) {
            port = host + colon + 1;
            port_size = host_size - colon - 1;
        }

        for (size_t i = 0; i < colon; i++) {
            if (!xx_net_host_char_valid((unsigned char)host[i])) {
                return XX_NET_ERROR_INVALID_URL;
            }
        }

        url->host = xx_net_lower_dup(host, colon);
    }

    if (!url->host) {
        return XX_NET_ERROR_NO_MEMORY;
    }

    if (port && port_size) {
        uint64_t value = 0;

        if (!xx_net_parse_u64(port, port_size, &value) || (value > 65535u)) {
            return XX_NET_ERROR_INVALID_URL;
        }

        url->port = (uint16_t)value;
        url->has_port = true;
    }

    return XX_NET_OK;
}

void xx_net_url_init(xx_net_url_t *url)
{
    if (url) {
        xx_mem_zero(url, sizeof(*url));
    }
}

void xx_net_url_free(xx_net_url_t *url)
{
    if (!url) {
        return;
    }

    xx_str_free(url->scheme);
    xx_str_free(url->user);
    xx_str_free(url->password);
    xx_str_free(url->host);
    xx_str_free(url->path);
    xx_str_free(url->query);
    xx_str_free(url->fragment);
    xx_net_url_init(url);
}

uint16_t xx_net_url_default_port(const char *scheme)
{
    if (!scheme) return 0;
    if (xx_str_equals(scheme, "http") || xx_str_equals(scheme, "ws")) return 80;
    if (xx_str_equals(scheme, "https") || xx_str_equals(scheme, "wss")) return 443;
    if (xx_str_equals(scheme, "ftp")) return 21;
    return 0;
}

bool xx_net_url_is_secure(const xx_net_url_t *url)
{
    return url && url->scheme && (xx_str_equals(url->scheme, "https") || xx_str_equals(url->scheme, "wss"));
}

xx_net_status_t xx_net_url_parse(const char *text, xx_net_url_t *url)
{
    xx_net_url_parts_t parts;
    xx_net_status_t status;
    size_t start = 0;
    size_t length;
    char *trimmed;

    if (!text || !url) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    xx_net_url_free(url);

    /* Leading and trailing C0 controls and spaces are never part of a URL
     * (a pasted URL with a trailing newline should still work). */
    length = xx_str_len(text);

    while ((start < length) && ((unsigned char)text[start] <= 0x20)) {
        start++;
    }

    while ((length > start) && ((unsigned char)text[length - 1] <= 0x20)) {
        length--;
    }

    trimmed = xx_net_strndup(text + start, length - start);

    if (!trimmed) {
        return XX_NET_ERROR_NO_MEMORY;
    }

    xx_net_url_split(trimmed, &parts);

    if (!parts.scheme.present || !parts.authority.present) {
        xx_str_free(trimmed);
        return XX_NET_ERROR_INVALID_URL;
    }

    url->scheme = xx_net_lower_dup(parts.scheme.text, parts.scheme.size);
    status = url->scheme ? xx_net_parse_authority(parts.authority.text, parts.authority.size, url) : XX_NET_ERROR_NO_MEMORY;

    if ((status == XX_NET_OK) && (url->host[0] == '\0')) {
        status = XX_NET_ERROR_INVALID_URL;
    }

    if (status == XX_NET_OK) {
        url->path = parts.path.size ? xx_net_normalize_component(parts.path.text, parts.path.size) : xx_str_dup("/");

        if (!url->path) status = XX_NET_ERROR_NO_MEMORY;
    }

    if ((status == XX_NET_OK) && parts.query.present) {
        url->query = xx_net_normalize_component(parts.query.text, parts.query.size);

        if (!url->query) status = XX_NET_ERROR_NO_MEMORY;
    }

    if ((status == XX_NET_OK) && parts.fragment.present) {
        url->fragment = xx_net_normalize_component(parts.fragment.text, parts.fragment.size);

        if (!url->fragment) status = XX_NET_ERROR_NO_MEMORY;
    }

    if ((status == XX_NET_OK) && !url->has_port) {
        url->port = xx_net_url_default_port(url->scheme);
    }

    xx_str_free(trimmed);

    if (status != XX_NET_OK) {
        xx_net_url_free(url);
    }

    return status;
}

static void xx_net_append_host(xx_buf_t *buf, const xx_net_url_t *url)
{
    bool is_ipv6 = xx_str_chr(url->host, ':') != NULL;

    if (is_ipv6) xx_buf_append_char(buf, '[');
    xx_buf_append_str(buf, url->host);
    if (is_ipv6) xx_buf_append_char(buf, ']');

    /* Zero can mean either an explicit :0 or an unknown scheme's default. */
    if (url->port ? (url->port != xx_net_url_default_port(url->scheme)) : url->has_port) {
        xx_buf_appendf(buf, ":%u", (unsigned)url->port);
    }
}

char *xx_net_url_to_string(const xx_net_url_t *url, bool with_fragment)
{
    xx_buf_t buf;

    if (!url || !url->scheme || !url->host) {
        return NULL;
    }

    xx_buf_init(&buf);
    xx_buf_append_str(&buf, url->scheme);
    xx_buf_append_str(&buf, "://");

    if (url->user) {
        xx_buf_append_str(&buf, url->user);

        if (url->password) {
            xx_buf_append_char(&buf, ':');
            xx_buf_append_str(&buf, url->password);
        }

        xx_buf_append_char(&buf, '@');
    }

    xx_net_append_host(&buf, url);
    xx_buf_append_str(&buf, url->path ? url->path : "/");

    if (url->query) {
        xx_buf_append_char(&buf, '?');
        xx_buf_append_str(&buf, url->query);
    }

    if (with_fragment && url->fragment) {
        xx_buf_append_char(&buf, '#');
        xx_buf_append_str(&buf, url->fragment);
    }

    return xx_buf_detach(&buf, NULL);
}

char *xx_net_url_request_target(const xx_net_url_t *url)
{
    xx_buf_t buf;

    if (!url) {
        return NULL;
    }

    xx_buf_init(&buf);
    xx_buf_append_str(&buf, url->path ? url->path : "/");

    if (url->query) {
        xx_buf_append_char(&buf, '?');
        xx_buf_append_str(&buf, url->query);
    }

    return xx_buf_detach(&buf, NULL);
}

char *xx_net_url_authority(const xx_net_url_t *url)
{
    xx_buf_t buf;

    if (!url || !url->host) {
        return NULL;
    }

    xx_buf_init(&buf);
    xx_net_append_host(&buf, url);

    return xx_buf_detach(&buf, NULL);
}

bool xx_net_url_same_origin(const xx_net_url_t *a, const xx_net_url_t *b)
{
    return a && b && a->scheme && b->scheme && a->host && b->host && xx_str_equals(a->scheme, b->scheme) && xx_str_equals(a->host, b->host) && (a->port == b->port);
}

/* RFC 3986 5.2.4. The output never grows past the input. */
static char *xx_net_remove_dot_segments(const char *text, size_t size)
{
    char *input = xx_net_strndup(text, size);
    char *output = (char *)xx_mem_alloc(size + 1);
    size_t in = 0;
    size_t out = 0;

    if (!input || !output) {
        xx_str_free(input);
        xx_mem_free(output);
        return NULL;
    }

    while (in < size) {
        const char *p = input + in;
        size_t rest = size - in;

        if ((rest >= 3) && (xx_rt_memcmp(p, "../", 3) == 0)) {
            in += 3;
        } else if ((rest >= 2) && (xx_rt_memcmp(p, "./", 2) == 0)) {
            in += 2;
        } else if ((rest >= 3) && (xx_rt_memcmp(p, "/./", 3) == 0)) {
            in += 2;
        } else if ((rest == 2) && (xx_rt_memcmp(p, "/.", 2) == 0)) {
            /* "/." at the end becomes "/". */
            input[in + 1] = '/';
            in += 1;
        } else if (((rest >= 4) && (xx_rt_memcmp(p, "/../", 4) == 0)) || ((rest == 3) && (xx_rt_memcmp(p, "/..", 3) == 0))) {
            if (rest == 3) {
                input[in + 2] = '/';
                in += 2;
            } else {
                in += 3;
            }

            while ((out > 0) && (output[out - 1] != '/')) {
                out--;
            }

            if (out > 0) {
                out--;
            }
        } else if (((rest == 1) && (p[0] == '.')) || ((rest == 2) && (xx_rt_memcmp(p, "..", 2) == 0))) {
            in = size;
        } else {
            size_t segment = (p[0] == '/') ? 1 : 0;

            while ((segment < rest) && (p[segment] != '/')) {
                segment++;
            }

            xx_mem_copy(output + out, p, segment);
            out += segment;
            in += segment;
        }
    }

    output[out] = '\0';
    xx_str_free(input);

    return output;
}

static void xx_net_append_view(xx_buf_t *buf, const xx_net_view_t *view)
{
    if (view->present && view->size) {
        xx_buf_append(buf, view->text, view->size);
    }
}

char *xx_net_url_resolve(const char *base, const char *reference)
{
    xx_net_url_parts_t b;
    xx_net_url_parts_t r;
    xx_net_view_t authority;
    xx_net_view_t query;
    char *path = NULL;
    char *combined;
    char *result = NULL;
    xx_buf_t buf;
    xx_net_url_t url;

    if (!base || !reference) {
        return NULL;
    }

    xx_net_url_split(base, &b);
    xx_net_url_split(reference, &r);

    if (!b.scheme.present) {
        return NULL;
    }

    if (r.scheme.present) {
        authority = r.authority;
        path = xx_net_remove_dot_segments(r.path.text, r.path.size);
        query = r.query;
    } else if (r.authority.present) {
        authority = r.authority;
        path = xx_net_remove_dot_segments(r.path.text, r.path.size);
        query = r.query;
    } else {
        authority = b.authority;

        if (r.path.size == 0) {
            path = xx_net_strndup(b.path.text, b.path.size);
            query = r.query.present ? r.query : b.query;
        } else {
            if (r.path.text[0] == '/') {
                path = xx_net_remove_dot_segments(r.path.text, r.path.size);
            } else {
                xx_buf_t merged;
                size_t keep = b.path.size;

                xx_buf_init(&merged);

                if (b.authority.present && (b.path.size == 0)) {
                    xx_buf_append_char(&merged, '/');
                } else {
                    while ((keep > 0) && (b.path.text[keep - 1] != '/')) {
                        keep--;
                    }

                    xx_buf_append(&merged, b.path.text, keep);
                }

                xx_buf_append(&merged, r.path.text, r.path.size);

                if (xx_buf_ok(&merged)) {
                    path = xx_net_remove_dot_segments(merged.data ? merged.data : "", merged.size);
                }

                xx_buf_free(&merged);
            }

            query = r.query;
        }
    }

    if (!path) {
        return NULL;
    }

    xx_buf_init(&buf);

    if (r.scheme.present) {
        xx_buf_append(&buf, r.scheme.text, r.scheme.size);
    } else {
        xx_buf_append(&buf, b.scheme.text, b.scheme.size);
    }

    xx_buf_append_char(&buf, ':');

    if (authority.present) {
        xx_buf_append_str(&buf, "//");
        xx_net_append_view(&buf, &authority);
    }

    xx_buf_append_str(&buf, path);

    if (query.present) {
        xx_buf_append_char(&buf, '?');
        xx_net_append_view(&buf, &query);
    }

    if (r.fragment.present) {
        xx_buf_append_char(&buf, '#');
        xx_net_append_view(&buf, &r.fragment);
    }

    xx_mem_free(path);
    combined = xx_buf_detach(&buf, NULL);

    if (!combined) {
        return NULL;
    }

    xx_net_url_init(&url);

    if (xx_net_url_parse(combined, &url) == XX_NET_OK) {
        result = xx_net_url_to_string(&url, true);
    }

    xx_net_url_free(&url);
    xx_mem_free(combined);

    return result;
}

char *xx_net_url_encode(const char *text, const char *keep)
{
    xx_buf_t buf;

    if (!text) {
        return NULL;
    }

    xx_buf_init(&buf);

    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        if (xx_net_is_unreserved(*p) || (keep && xx_str_chr(keep, *p))) {
            xx_buf_append_char(&buf, (char)*p);
        } else {
            char escape[3];

            escape[0] = '%';
            escape[1] = g_hex_upper[*p >> 4];
            escape[2] = g_hex_upper[*p & 0x0F];
            xx_buf_append(&buf, escape, 3);
        }
    }

    return xx_buf_detach(&buf, NULL);
}

char *xx_net_url_encode_component(const char *text)
{
    return xx_net_url_encode(text, NULL);
}

char *xx_net_url_encode_path(const char *text)
{
    return xx_net_url_encode(text, "/");
}

char *xx_net_url_decode(const char *text, bool plus_as_space)
{
    xx_buf_t buf;

    if (!text) {
        return NULL;
    }

    xx_buf_init(&buf);

    for (const char *p = text; *p; p++) {
        if ((p[0] == '%') && (xx_net_hex_value((unsigned char)p[1]) >= 0) && (xx_net_hex_value((unsigned char)p[2]) >= 0)) {
            xx_buf_append_char(&buf, (char)((xx_net_hex_value((unsigned char)p[1]) << 4) | xx_net_hex_value((unsigned char)p[2])));
            p += 2;
        } else if (plus_as_space && (p[0] == '+')) {
            xx_buf_append_char(&buf, ' ');
        } else {
            xx_buf_append_char(&buf, p[0]);
        }
    }

    return xx_buf_detach(&buf, NULL);
}

bool xx_net_url_append_query(xx_buf_t *buf, const char *name, const char *value)
{
    char *encoded;

    if (!buf || !name) {
        return false;
    }

    if (buf->size) {
        xx_buf_append_char(buf, '&');
    }

    encoded = xx_net_url_encode_component(name);

    if (!encoded) {
        return false;
    }

    xx_buf_append_str(buf, encoded);
    xx_mem_free(encoded);

    if (value) {
        encoded = xx_net_url_encode_component(value);

        if (!encoded) {
            return false;
        }

        xx_buf_append_char(buf, '=');
        xx_buf_append_str(buf, encoded);
        xx_mem_free(encoded);
    }

    return xx_buf_ok(buf);
}
