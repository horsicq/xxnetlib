/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_check.h"
#include "xxnetlib/xxnetlib.h"

static void test_base64(void)
{
    /* RFC 4648 section 10. */
    static const char *const vectors[][2] = {
        {"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"},
    };
    static const unsigned char binary[] = {0xFB, 0xFF, 0x00, 0x10};
    xx_buf_t out;
    char *text;

    for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        text = xx_net_base64_encode(vectors[i][0], strlen(vectors[i][0]), false, true);
        XX_CHECK_STR(text, vectors[i][1]);
        xx_net_free(text);

        xx_buf_init(&out);
        XX_CHECK(xx_net_base64_decode(vectors[i][1], strlen(vectors[i][1]), &out));
        XX_CHECK_INT(out.size, strlen(vectors[i][0]));
        XX_CHECK(out.size == 0 || memcmp(out.data, vectors[i][0], out.size) == 0);
        xx_buf_free(&out);
    }

    text = xx_net_base64_encode(binary, 2, false, true);
    XX_CHECK_STR(text, "+/8=");
    xx_net_free(text);

    text = xx_net_base64_encode(binary, 2, true, false);
    XX_CHECK_STR(text, "-_8");
    xx_net_free(text);

    xx_buf_init(&out);
    XX_CHECK(xx_net_base64_decode("-_8", 3, &out));
    XX_CHECK_INT(out.size, 2);
    XX_CHECK(memcmp(out.data, binary, 2) == 0);
    xx_buf_free(&out);

    xx_buf_init(&out);
    XX_CHECK(xx_net_base64_decode("Zm9v\r\n YmFy", 11, &out));
    XX_CHECK_STR(out.data, "foobar");
    xx_buf_free(&out);

    xx_buf_init(&out);
    XX_CHECK(xx_net_base64_decode("Zg", 2, &out));
    XX_CHECK_STR(out.data, "f");
    xx_buf_free(&out);

    xx_buf_init(&out);
    XX_CHECK(!xx_net_base64_decode("Zm9v*", 5, &out));
    XX_CHECK(!xx_net_base64_decode("Z", 1, &out));
    XX_CHECK(!xx_net_base64_decode("Zg=", 3, &out));
    XX_CHECK(!xx_net_base64_decode("Zg==Zg==", 8, &out));
    XX_CHECK(!xx_net_base64_decode("Zm9v=", 5, &out));
    xx_buf_free(&out);
}

static void test_hex(void)
{
    static const unsigned char data[] = {0x00, 0xAB, 0xFF};
    char *text = xx_net_hex_encode(data, sizeof(data), false);

    XX_CHECK_STR(text, "00abff");
    xx_net_free(text);

    text = xx_net_hex_encode(data, sizeof(data), true);
    XX_CHECK_STR(text, "00ABFF");
    xx_net_free(text);

    text = xx_net_hex_encode(data, 0, false);
    XX_CHECK_STR(text, "");
    xx_net_free(text);
}

static void check_time(const char *text, int64_t expected)
{
    int64_t value = 0x7FFF;

    XX_CHECK(xx_net_time_parse_iso8601(text, &value));
    XX_CHECK_INT(value, expected);
}

static void test_time(void)
{
    char buffer[32];
    int64_t value = 0;

    check_time("1970-01-01T00:00:00Z", 0);
    check_time("2024-01-02T03:04:05Z", 1704164645);
    check_time("2024-01-02T03:04:05.123Z", 1704164645);
    check_time("2024-01-02 03:04:05z", 1704164645);
    check_time("2024-01-02T03:04Z", 1704164640);
    check_time("2024-01-02", 1704153600);
    check_time("2024-01-02T03:04:05", 1704164645);
    check_time("2000-02-29T12:00:00+02:00", 951818400);
    check_time("2000-02-29T12:00:00+0200", 951818400);
    check_time("2000-02-29T08:30:00-01:30", 951818400);
    check_time("1969-12-31T23:59:59Z", -1);

    XX_CHECK(!xx_net_time_parse_iso8601("2023-02-29T00:00:00Z", &value));
    XX_CHECK(!xx_net_time_parse_iso8601("2024-13-01T00:00:00Z", &value));
    XX_CHECK(!xx_net_time_parse_iso8601("2024-01-01T24:00:00Z", &value));
    XX_CHECK(!xx_net_time_parse_iso8601("2024-01-01T00:00:00Zjunk", &value));
    XX_CHECK(!xx_net_time_parse_iso8601("2024-1-01", &value));
    XX_CHECK(!xx_net_time_parse_iso8601("2024-01-01T00:00:00.", &value));
    XX_CHECK(!xx_net_time_parse_iso8601("", &value));

    XX_CHECK(xx_net_time_format_iso8601(1704164645, buffer, sizeof(buffer)));
    XX_CHECK_STR(buffer, "2024-01-02T03:04:05Z");
    XX_CHECK(xx_net_time_format_iso8601(0, buffer, sizeof(buffer)));
    XX_CHECK_STR(buffer, "1970-01-01T00:00:00Z");
    XX_CHECK(xx_net_time_format_iso8601(-1, buffer, sizeof(buffer)));
    XX_CHECK_STR(buffer, "1969-12-31T23:59:59Z");
    XX_CHECK(xx_net_time_format_iso8601(951818400, buffer, sizeof(buffer)));
    XX_CHECK_STR(buffer, "2000-02-29T10:00:00Z");
    XX_CHECK(!xx_net_time_format_iso8601(0, buffer, 10));

    XX_CHECK(xx_net_time_now() > 1700000000);
}

static void test_status(void)
{
    XX_CHECK_STR(xx_net_status_string(XX_NET_OK), "OK");
    XX_CHECK_STR(xx_net_status_string(XX_NET_ERROR_TIMEOUT), "Timed out");
    XX_CHECK_STR(xx_net_status_string((xx_net_status_t)999), "Unknown error");
    XX_CHECK_STR(xx_net_version(), XXNETLIB_VERSION_STRING);
    XX_CHECK_STR(xx_net_http_reason_phrase(404), "Not Found");
    XX_CHECK_STR(xx_net_http_reason_phrase(299), "");
}

int main(void)
{
    test_base64();
    test_hex();
    test_time();
    test_status();

    return XX_CHECK_RESULT();
}
