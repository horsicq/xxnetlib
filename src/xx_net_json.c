/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_internal.h"

/* The cursor's fields are public (xx_json.h: "Copy it to save a position"),
 * so number scanning can work on them directly with the same whitespace
 * rules as xx_json itself. */
static void xx_net_json_skip_space(xx_json *json)
{
    while (json->position < json->size) {
        uint8_t c = json->data[json->position];

        if ((c != ' ') && (c != '\t') && (c != '\n') && (c != '\r')) {
            break;
        }

        json->position++;
    }
}

/* Length of the JSON number (RFC 8259 grammar) at the cursor, 0 if none. */
static size_t xx_net_json_number_length(const xx_json *json, bool *is_integer)
{
    const uint8_t *p = json->data + json->position;
    size_t size = json->size - json->position;
    size_t i = 0;
    bool integer = true;

    if ((i < size) && (p[i] == '-')) i++;

    if ((i < size) && (p[i] == '0')) {
        i++;
    } else if ((i < size) && (p[i] >= '1') && (p[i] <= '9')) {
        while ((i < size) && (p[i] >= '0') && (p[i] <= '9')) i++;
    } else {
        return 0;
    }

    if ((i < size) && (p[i] == '.')) {
        size_t digits;

        integer = false;
        i++;
        digits = i;

        while ((i < size) && (p[i] >= '0') && (p[i] <= '9')) i++;

        if (i == digits) return 0;
    }

    if ((i < size) && ((p[i] == 'e') || (p[i] == 'E'))) {
        size_t digits;

        integer = false;
        i++;

        if ((i < size) && ((p[i] == '+') || (p[i] == '-'))) i++;

        digits = i;

        while ((i < size) && (p[i] >= '0') && (p[i] <= '9')) i++;

        if (i == digits) return 0;
    }

    if (is_integer) {
        *is_integer = integer;
    }

    return i;
}

bool xx_net_json_read_int64(xx_json *json, int64_t *out)
{
    const uint8_t *p;
    size_t length;
    bool integer = false;
    bool negative;
    uint64_t magnitude = 0;

    if (!json) {
        return false;
    }

    xx_net_json_skip_space(json);
    length = xx_net_json_number_length(json, &integer);

    if (!length || !integer) {
        return false;
    }

    p = json->data + json->position;
    negative = (p[0] == '-');

    for (size_t i = negative ? 1 : 0; i < length; i++) {
        unsigned digit = (unsigned)(p[i] - '0');

        if (magnitude > (UINT64_MAX - digit) / 10u) {
            return false;
        }

        magnitude = magnitude * 10u + digit;
    }

    if ((!negative && (magnitude > (uint64_t)INT64_MAX)) || (negative && (magnitude > (uint64_t)INT64_MAX + 1u))) {
        return false;
    }

    if (out) {
        *out = negative ? (int64_t)(0 - magnitude) : (int64_t)magnitude;
    }

    json->position += length;

    return true;
}

bool xx_net_json_read_double(xx_json *json, double *out)
{
    char text[128];
    const char *end = NULL;
    size_t length;
    double value;

    if (!json) {
        return false;
    }

    xx_net_json_skip_space(json);
    length = xx_net_json_number_length(json, NULL);

    if (!length || (length >= sizeof(text))) {
        return false;
    }

    xx_mem_copy(text, json->data + json->position, length);
    text[length] = '\0';
    value = xx_rt_strtod(text, &end);

    if (!end || (*end != '\0')) {
        return false;
    }

    if (out) {
        *out = value;
    }

    json->position += length;

    return true;
}

bool xx_net_json_read_scalar(xx_json *json, char **out)
{
    if (!json || !out) {
        return false;
    }

    *out = NULL;

    switch (xx_json_peek(json)) {
        case XX_JSON_TYPE_STRING: return xx_json_string(json, out);
        case XX_JSON_TYPE_NUMBER: {
            size_t length;

            xx_net_json_skip_space(json);
            length = xx_net_json_number_length(json, NULL);

            if (!length) {
                return false;
            }

            *out = xx_net_strndup((const char *)json->data + json->position, length);
            json->position += length;

            return *out != NULL;
        }
        case XX_JSON_TYPE_BOOL: {
            bool value = false;

            if (!xx_json_bool(json, &value)) {
                return false;
            }

            *out = xx_str_dup(value ? "true" : "false");

            return *out != NULL;
        }
        case XX_JSON_TYPE_NULL: return xx_json_null(json);
        default: return false;
    }
}

bool xx_net_json_find(const xx_json *json, const char *path, xx_json *out)
{
    xx_json cursor;
    const char *segment = path;

    if (!json || !out) {
        return false;
    }

    cursor = *json;

    while (segment && *segment) {
        const char *dot = xx_str_chr(segment, '.');
        size_t length = dot ? (size_t)(dot - segment) : xx_str_len(segment);
        xx_json_type_t type = xx_json_peek(&cursor);

        if (type == XX_JSON_TYPE_OBJECT) {
            bool found = false;

            if (!xx_json_object_begin(&cursor)) {
                return false;
            }

            /* xx_json_object_empty() is true when the closing brace is next. */
            if (!xx_json_object_empty(&cursor)) {
                do {
                    char *key = NULL;
                    bool match;

                    if (!xx_json_object_key(&cursor, &key)) {
                        return false;
                    }

                    match = (xx_str_len(key) == length) && (xx_rt_memcmp(key, segment, length) == 0);
                    xx_str_free(key);

                    if (match) {
                        found = true;
                        break;
                    }

                    if (!xx_json_skip(&cursor)) {
                        return false;
                    }
                } while (xx_json_more(&cursor));
            }

            if (!found) {
                return false;
            }
        } else if (type == XX_JSON_TYPE_ARRAY) {
            uint64_t index = 0;

            if (!xx_net_parse_u64(segment, length, &index) || !xx_json_array_begin(&cursor) || xx_json_array_empty(&cursor)) {
                return false;
            }

            for (uint64_t i = 0; i < index; i++) {
                if (!xx_json_skip(&cursor) || !xx_json_more(&cursor)) {
                    return false;
                }
            }
        } else {
            return false;
        }

        segment = dot ? (dot + 1) : NULL;
    }

    *out = cursor;

    return true;
}

bool xx_net_json_get_string(const xx_json *json, const char *path, char **out)
{
    xx_json value;

    if (!out) {
        return false;
    }

    *out = NULL;

    return xx_net_json_find(json, path, &value) && (xx_json_peek(&value) == XX_JSON_TYPE_STRING) && xx_json_string(&value, out);
}

bool xx_net_json_get_int64(const xx_json *json, const char *path, int64_t *out)
{
    xx_json value;

    return xx_net_json_find(json, path, &value) && xx_net_json_read_int64(&value, out);
}

bool xx_net_json_get_double(const xx_json *json, const char *path, double *out)
{
    xx_json value;

    return xx_net_json_find(json, path, &value) && xx_net_json_read_double(&value, out);
}

bool xx_net_json_get_bool(const xx_json *json, const char *path, bool *out)
{
    xx_json value;

    return xx_net_json_find(json, path, &value) && (xx_json_peek(&value) == XX_JSON_TYPE_BOOL) && xx_json_bool(&value, out);
}

xx_json_type_t xx_net_json_type(const xx_json *json, const char *path)
{
    xx_json value;

    return xx_net_json_find(json, path, &value) ? xx_json_peek(&value) : XX_JSON_TYPE_INVALID;
}

bool xx_net_json_append_string(xx_buf_t *buf, const char *text)
{
    static const char hex[] = "0123456789abcdef";

    if (!buf) {
        return false;
    }

    if (!text) {
        return xx_buf_append_str(buf, "null");
    }

    xx_buf_append_char(buf, '"');

    for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
        switch (*p) {
            case '"': xx_buf_append_str(buf, "\\\""); break;
            case '\\': xx_buf_append_str(buf, "\\\\"); break;
            case '\b': xx_buf_append_str(buf, "\\b"); break;
            case '\f': xx_buf_append_str(buf, "\\f"); break;
            case '\n': xx_buf_append_str(buf, "\\n"); break;
            case '\r': xx_buf_append_str(buf, "\\r"); break;
            case '\t': xx_buf_append_str(buf, "\\t"); break;
            default:
                if (*p < 0x20) {
                    char escape[6] = {'\\', 'u', '0', '0', hex[*p >> 4], hex[*p & 0x0F]};

                    xx_buf_append(buf, escape, sizeof(escape));
                } else {
                    xx_buf_append_char(buf, (char)*p);
                }
                break;
        }
    }

    return xx_buf_append_char(buf, '"');
}

static bool xx_net_json_member_prefix(xx_buf_t *buf, const char *key)
{
    if (!buf || !key) {
        return false;
    }

    if (buf->size && (buf->data[buf->size - 1] != '{')) {
        xx_buf_append_char(buf, ',');
    }

    xx_net_json_append_string(buf, key);

    return xx_buf_append_char(buf, ':');
}

bool xx_net_json_append_member_string(xx_buf_t *buf, const char *key, const char *value)
{
    return xx_net_json_member_prefix(buf, key) && xx_net_json_append_string(buf, value);
}

bool xx_net_json_append_member_int64(xx_buf_t *buf, const char *key, int64_t value)
{
    return xx_net_json_member_prefix(buf, key) && xx_buf_appendf(buf, "%lld", (long long)value);
}

bool xx_net_json_append_member_bool(xx_buf_t *buf, const char *key, bool value)
{
    return xx_net_json_member_prefix(buf, key) && xx_buf_append_str(buf, value ? "true" : "false");
}
