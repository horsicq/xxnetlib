/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/* Header lists and the JSON helpers. */

#include "xx_net_check.h"
#include "xxnetlib/xxnetlib.h"
#include "xxfclib/strings/xx_string.h"

static const char g_document[] =
    "{\n"
    "  \"data\": {\"id\": \"abc\", \"attributes\": {\"size\": 1234, \"reputation\": -5, \"ratio\": 0.25, \"flag\": true,\n"
    "            \"nothing\": null, \"names\": [\"a.exe\", \"b\\u00e4.dll\"], \"stats\": {\"malicious\": 3}}},\n"
    "  \"list\": [{\"n\": 1}, {\"n\": 2}, {\"n\": 3}],\n"
    "  \"empty\": {}, \"none\": [],\n"
    "  \"big\": 9223372036854775807, \"neg\": -9223372036854775808, \"over\": 9223372036854775808,\n"
    "  \"exp\": 1e3, \"frac\": -2.5E-1, \"esc\": \"q\\\"\\\\\\n\", \"dot.key\": 7\n"
    "}";

static void test_headers(void)
{
    xx_net_headers_t headers;
    xx_net_headers_t copy;
    xx_net_header_t sensitive = {(char *)"X-Api-Key", (char *)"k", XX_NET_HEADER_SENSITIVE};
    xx_net_header_t auth = {(char *)"authorization", (char *)"k", 0};
    xx_net_header_t plain = {(char *)"Accept", (char *)"*/*", 0};

    xx_net_headers_init(&headers);
    xx_net_headers_init(&copy);

    XX_CHECK(xx_net_headers_add(&headers, "Content-Type", "text/plain", 0));
    XX_CHECK(xx_net_headers_add(&headers, "X-Multi", "1", 0));
    XX_CHECK(xx_net_headers_add(&headers, "x-multi", "2", 0));
    XX_CHECK(xx_net_headers_add(&headers, "X-Tab", "a\tb", 0));
    XX_CHECK_INT(xx_net_headers_count(&headers), 4);
    XX_CHECK_STR(xx_net_headers_get(&headers, "content-type"), "text/plain");
    XX_CHECK_STR(xx_net_headers_get(&headers, "X-MULTI"), "1");
    XX_CHECK(xx_net_headers_get(&headers, "Missing") == NULL);

    XX_CHECK(xx_net_headers_set(&headers, "X-Multi", "3", 0));
    XX_CHECK_INT(xx_net_headers_count(&headers), 3);
    XX_CHECK_STR(xx_net_headers_get(&headers, "x-multi"), "3");

    XX_CHECK(!xx_net_headers_add(&headers, "Bad Name", "v", 0));
    XX_CHECK(!xx_net_headers_add(&headers, "", "v", 0));
    XX_CHECK(!xx_net_headers_add(&headers, "a:b", "v", 0));
    XX_CHECK(!xx_net_headers_add(&headers, "X-Inject", "a\r\nEvil: 1", 0));
    XX_CHECK(!xx_net_headers_add(&headers, "X-Inject", "a\nb", 0));
    XX_CHECK(!xx_net_headers_add(&headers, "X-Null", NULL, 0));
    XX_CHECK(!xx_net_headers_set(&headers, "X-Multi", "bad\r\n", 0));
    XX_CHECK_STR(xx_net_headers_get(&headers, "x-multi"), "3");
    XX_CHECK_INT(xx_net_headers_count(&headers), 3);

    XX_CHECK(xx_net_headers_copy(&copy, &headers));
    XX_CHECK_INT(xx_net_headers_count(&copy), 3);
    XX_CHECK_STR(xx_net_headers_at(&copy, 0)->name, "Content-Type");
    XX_CHECK(xx_net_headers_at(&copy, 3) == NULL);

    XX_CHECK_INT(xx_net_headers_remove(&headers, "X-MULTI"), 1);
    XX_CHECK_INT(xx_net_headers_remove(&headers, "X-MULTI"), 0);
    XX_CHECK_INT(xx_net_headers_count(&headers), 2);

    XX_CHECK(xx_net_header_is_sensitive(&sensitive));
    XX_CHECK(xx_net_header_is_sensitive(&auth));
    XX_CHECK(!xx_net_header_is_sensitive(&plain));

    XX_CHECK(xx_net_header_name_valid("X-Custom_1.2~"));
    XX_CHECK(!xx_net_header_name_valid("X(1)"));

    xx_net_headers_free(&headers);
    xx_net_headers_free(&copy);
}

static void test_lookup(void)
{
    xx_json root;
    xx_json list;
    char *text = NULL;
    int64_t number = 0;
    double real = 0;
    bool flag = false;
    int64_t sum = 0;

    xx_json_init(&root, g_document, sizeof(g_document) - 1);

    XX_CHECK(xx_net_json_get_string(&root, "data.id", &text));
    XX_CHECK_STR(text, "abc");
    xx_str_free(text);

    XX_CHECK(xx_net_json_get_int64(&root, "data.attributes.size", &number));
    XX_CHECK_INT(number, 1234);
    XX_CHECK(xx_net_json_get_int64(&root, "data.attributes.reputation", &number));
    XX_CHECK_INT(number, -5);
    XX_CHECK(xx_net_json_get_int64(&root, "data.attributes.stats.malicious", &number));
    XX_CHECK_INT(number, 3);
    XX_CHECK(xx_net_json_get_double(&root, "data.attributes.ratio", &real));
    XX_CHECK(real == 0.25);
    XX_CHECK(!xx_net_json_get_int64(&root, "data.attributes.ratio", &number));
    XX_CHECK(xx_net_json_get_bool(&root, "data.attributes.flag", &flag));
    XX_CHECK(flag);
    XX_CHECK(!xx_net_json_get_bool(&root, "data.attributes.size", &flag));

    XX_CHECK(!xx_net_json_get_string(&root, "data.attributes.nothing", &text));
    XX_CHECK(text == NULL);
    XX_CHECK_INT(xx_net_json_type(&root, "data.attributes.nothing"), XX_JSON_TYPE_NULL);
    XX_CHECK_INT(xx_net_json_type(&root, "data"), XX_JSON_TYPE_OBJECT);
    XX_CHECK_INT(xx_net_json_type(&root, ""), XX_JSON_TYPE_OBJECT);
    XX_CHECK_INT(xx_net_json_type(&root, "list"), XX_JSON_TYPE_ARRAY);
    XX_CHECK_INT(xx_net_json_type(&root, "data.missing"), XX_JSON_TYPE_INVALID);
    XX_CHECK_INT(xx_net_json_type(&root, "empty.x"), XX_JSON_TYPE_INVALID);
    XX_CHECK_INT(xx_net_json_type(&root, "none.0"), XX_JSON_TYPE_INVALID);
    XX_CHECK_INT(xx_net_json_type(&root, "list.x"), XX_JSON_TYPE_INVALID);
    XX_CHECK_INT(xx_net_json_type(&root, "data.id.deeper"), XX_JSON_TYPE_INVALID);

    XX_CHECK(xx_net_json_get_string(&root, "data.attributes.names.1", &text));
    XX_CHECK_STR(text, "b\xC3\xA4.dll");
    xx_str_free(text);

    XX_CHECK(xx_net_json_get_int64(&root, "list.2.n", &number));
    XX_CHECK_INT(number, 3);
    XX_CHECK(!xx_net_json_get_int64(&root, "list.3.n", &number));

    XX_CHECK(xx_net_json_get_int64(&root, "big", &number));
    XX_CHECK(number == INT64_MAX);
    XX_CHECK(xx_net_json_get_int64(&root, "neg", &number));
    XX_CHECK(number == INT64_MIN);
    XX_CHECK(!xx_net_json_get_int64(&root, "over", &number));
    XX_CHECK(!xx_net_json_get_int64(&root, "exp", &number));
    XX_CHECK(xx_net_json_get_double(&root, "exp", &real));
    XX_CHECK(real == 1000.0);
    XX_CHECK(xx_net_json_get_double(&root, "frac", &real));
    XX_CHECK(real == -0.25);

    XX_CHECK(xx_net_json_get_string(&root, "esc", &text));
    XX_CHECK_STR(text, "q\"\\\n");
    xx_str_free(text);

    /* A key containing a dot cannot be addressed by path. */
    XX_CHECK(!xx_net_json_get_int64(&root, "dot.key", &number));

    /* Walk an array and look up fields relative to each element. */
    XX_CHECK(xx_net_json_find(&root, "list", &list));
    XX_CHECK(xx_json_array_begin(&list));

    if (!xx_json_array_empty(&list)) {
        do {
            XX_CHECK(xx_net_json_get_int64(&list, "n", &number));
            sum += number;
            XX_CHECK(xx_json_skip(&list));
        } while (xx_json_more(&list));
    }

    XX_CHECK(xx_json_array_end(&list));
    XX_CHECK_INT(sum, 6);

    /* The cursor handed in is never moved. */
    XX_CHECK_INT(root.position, 0);
}

static void test_scalar(void)
{
    xx_json root;
    xx_json value;
    char *text = NULL;

    xx_json_init(&root, g_document, sizeof(g_document) - 1);

    XX_CHECK(xx_net_json_find(&root, "data.attributes.size", &value));
    XX_CHECK(xx_net_json_read_scalar(&value, &text));
    XX_CHECK_STR(text, "1234");
    xx_str_free(text);

    XX_CHECK(xx_net_json_find(&root, "frac", &value));
    XX_CHECK(xx_net_json_read_scalar(&value, &text));
    XX_CHECK_STR(text, "-2.5E-1");
    xx_str_free(text);

    XX_CHECK(xx_net_json_find(&root, "data.attributes.flag", &value));
    XX_CHECK(xx_net_json_read_scalar(&value, &text));
    XX_CHECK_STR(text, "true");
    xx_str_free(text);

    XX_CHECK(xx_net_json_find(&root, "data.id", &value));
    XX_CHECK(xx_net_json_read_scalar(&value, &text));
    XX_CHECK_STR(text, "abc");
    xx_str_free(text);

    XX_CHECK(xx_net_json_find(&root, "data.attributes.nothing", &value));
    XX_CHECK(xx_net_json_read_scalar(&value, &text));
    XX_CHECK(text == NULL);

    XX_CHECK(xx_net_json_find(&root, "data", &value));
    XX_CHECK(!xx_net_json_read_scalar(&value, &text));
}

static void test_writer(void)
{
    xx_buf_t buf;
    xx_json root;
    char *text = NULL;
    int64_t number = 0;
    bool flag = false;

    xx_buf_init(&buf);
    xx_buf_append_char(&buf, '{');
    XX_CHECK(xx_net_json_append_member_string(&buf, "a", "x\"y\\z\n\x01\xC3\xA4"));
    XX_CHECK(xx_net_json_append_member_int64(&buf, "n", -42));
    XX_CHECK(xx_net_json_append_member_bool(&buf, "b", true));
    XX_CHECK(xx_net_json_append_member_string(&buf, "z", NULL));
    xx_buf_append_char(&buf, '}');

    XX_CHECK_STR(buf.data, "{\"a\":\"x\\\"y\\\\z\\n\\u0001\xC3\xA4\",\"n\":-42,\"b\":true,\"z\":null}");

    xx_json_init(&root, buf.data, buf.size);
    XX_CHECK(xx_net_json_get_string(&root, "a", &text));
    XX_CHECK_STR(text, "x\"y\\z\n\x01\xC3\xA4");
    xx_str_free(text);
    XX_CHECK(xx_net_json_get_int64(&root, "n", &number));
    XX_CHECK_INT(number, -42);
    XX_CHECK(xx_net_json_get_bool(&root, "b", &flag));
    XX_CHECK(flag);
    XX_CHECK_INT(xx_net_json_type(&root, "z"), XX_JSON_TYPE_NULL);

    xx_buf_free(&buf);
}

int main(void)
{
    test_headers();
    test_lookup();
    test_scalar();
    test_writer();

    return XX_CHECK_RESULT();
}
