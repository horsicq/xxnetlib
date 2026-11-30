/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_internal.h"

#include <time.h>

static const char g_base64_standard[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char g_base64_url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

char *xx_net_base64_encode(const void *data, size_t size, bool url_safe, bool padding)
{
    const unsigned char *bytes = (const unsigned char *)data;
    const char *alphabet = url_safe ? g_base64_url : g_base64_standard;
    xx_buf_t buf;
    size_t i = 0;

    if (!data && size) {
        return NULL;
    }

    xx_buf_init(&buf);
    xx_buf_reserve(&buf, ((size + 2) / 3) * 4);

    for (; i + 3 <= size; i += 3) {
        uint32_t value = ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1] << 8) | bytes[i + 2];
        char out[4];

        out[0] = alphabet[(value >> 18) & 0x3F];
        out[1] = alphabet[(value >> 12) & 0x3F];
        out[2] = alphabet[(value >> 6) & 0x3F];
        out[3] = alphabet[value & 0x3F];
        xx_buf_append(&buf, out, 4);
    }

    if (size - i == 1) {
        uint32_t value = (uint32_t)bytes[i] << 16;

        xx_buf_append_char(&buf, alphabet[(value >> 18) & 0x3F]);
        xx_buf_append_char(&buf, alphabet[(value >> 12) & 0x3F]);

        if (padding) xx_buf_append_str(&buf, "==");
    } else if (size - i == 2) {
        uint32_t value = ((uint32_t)bytes[i] << 16) | ((uint32_t)bytes[i + 1] << 8);

        xx_buf_append_char(&buf, alphabet[(value >> 18) & 0x3F]);
        xx_buf_append_char(&buf, alphabet[(value >> 12) & 0x3F]);
        xx_buf_append_char(&buf, alphabet[(value >> 6) & 0x3F]);

        if (padding) xx_buf_append_char(&buf, '=');
    }

    return xx_buf_detach(&buf, NULL);
}

static int xx_net_base64_value(int c)
{
    if ((c >= 'A') && (c <= 'Z')) return c - 'A';
    if ((c >= 'a') && (c <= 'z')) return c - 'a' + 26;
    if ((c >= '0') && (c <= '9')) return c - '0' + 52;
    if ((c == '+') || (c == '-')) return 62;
    if ((c == '/') || (c == '_')) return 63;
    return -1;
}

bool xx_net_base64_decode(const char *text, size_t length, xx_buf_t *out)
{
    uint32_t accumulator = 0;
    size_t count = 0;
    size_t padding = 0;

    if (!text || !out) {
        return false;
    }

    for (size_t i = 0; i < length; i++) {
        int c = (unsigned char)text[i];
        int value;

        if ((c == ' ') || (c == '\t') || (c == '\r') || (c == '\n')) {
            continue;
        }

        if (c == '=') {
            padding++;
            continue;
        }

        if (padding) {
            /* Data after padding. */
            return false;
        }

        value = xx_net_base64_value(c);

        if (value < 0) {
            return false;
        }

        accumulator = (accumulator << 6) | (uint32_t)value;
        count++;

        if ((count & 3) == 0) {
            char bytes[3];

            bytes[0] = (char)((accumulator >> 16) & 0xFF);
            bytes[1] = (char)((accumulator >> 8) & 0xFF);
            bytes[2] = (char)(accumulator & 0xFF);
            xx_buf_append(out, bytes, 3);
            accumulator = 0;
        }
    }

    switch (count & 3) {
        case 0:
            if (padding) return false;
            break;
        case 1: return false;
        case 2:
            if (padding && (padding != 2)) return false;
            xx_buf_append_char(out, (char)((accumulator >> 4) & 0xFF));
            break;
        case 3:
            if (padding && (padding != 1)) return false;
            xx_buf_append_char(out, (char)((accumulator >> 10) & 0xFF));
            xx_buf_append_char(out, (char)((accumulator >> 2) & 0xFF));
            break;
    }

    return xx_buf_ok(out);
}

char *xx_net_hex_encode(const void *data, size_t size, bool upper_case)
{
    const char *digits = upper_case ? "0123456789ABCDEF" : "0123456789abcdef";
    const unsigned char *bytes = (const unsigned char *)data;
    char *result;

    if (!data && size) {
        return NULL;
    }

    result = (char *)xx_mem_alloc(size * 2 + 1);

    if (result) {
        for (size_t i = 0; i < size; i++) {
            result[i * 2] = digits[bytes[i] >> 4];
            result[i * 2 + 1] = digits[bytes[i] & 0x0F];
        }

        result[size * 2] = '\0';
    }

    return result;
}

/* Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant). */
static int64_t xx_net_days_from_civil(int64_t year, unsigned month, unsigned day)
{
    int64_t era;
    unsigned yoe;
    unsigned doy;
    unsigned doe;

    year -= (month <= 2) ? 1 : 0;
    era = ((year >= 0) ? year : (year - 399)) / 400;
    yoe = (unsigned)(year - era * 400);
    doy = (153u * ((month > 2) ? (month - 3) : (month + 9)) + 2u) / 5u + day - 1u;
    doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;

    return era * 146097 + (int64_t)doe - 719468;
}

static void xx_net_civil_from_days(int64_t days, int64_t *year, unsigned *month, unsigned *day)
{
    int64_t era;
    unsigned doe;
    unsigned yoe;
    unsigned doy;
    unsigned mp;

    days += 719468;
    era = ((days >= 0) ? days : (days - 146096)) / 146097;
    doe = (unsigned)(days - era * 146097);
    yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    mp = (5u * doy + 2u) / 153u;
    *day = doy - (153u * mp + 2u) / 5u + 1u;
    *month = (mp < 10u) ? (mp + 3u) : (mp - 9u);
    *year = (int64_t)yoe + era * 400 + ((*month <= 2u) ? 1 : 0);
}

static bool xx_net_read_digits(const char **cursor, unsigned count, unsigned *value)
{
    unsigned result = 0;

    for (unsigned i = 0; i < count; i++) {
        char c = (*cursor)[i];

        if ((c < '0') || (c > '9')) {
            return false;
        }

        result = result * 10u + (unsigned)(c - '0');
    }

    *cursor += count;
    *value = result;

    return true;
}

static unsigned xx_net_days_in_month(int64_t year, unsigned month)
{
    static const unsigned days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    bool leap = ((year % 4) == 0) && (((year % 100) != 0) || ((year % 400) == 0));

    return ((month == 2) && leap) ? 29u : days[month - 1];
}

bool xx_net_time_parse_iso8601(const char *text, int64_t *unix_seconds)
{
    const char *p = text;
    unsigned year = 0;
    unsigned month = 0;
    unsigned day = 0;
    unsigned hour = 0;
    unsigned minute = 0;
    unsigned second = 0;
    int64_t offset = 0;

    if (!text || !unix_seconds) {
        return false;
    }

    if (!xx_net_read_digits(&p, 4, &year) || (*p++ != '-') || !xx_net_read_digits(&p, 2, &month) || (*p++ != '-') || !xx_net_read_digits(&p, 2, &day)) {
        return false;
    }

    if ((month < 1) || (month > 12) || (day < 1) || (day > xx_net_days_in_month(year, month))) {
        return false;
    }

    if ((*p == 'T') || (*p == 't') || (*p == ' ')) {
        p++;

        if (!xx_net_read_digits(&p, 2, &hour) || (*p++ != ':') || !xx_net_read_digits(&p, 2, &minute)) {
            return false;
        }

        if (*p == ':') {
            p++;

            if (!xx_net_read_digits(&p, 2, &second)) {
                return false;
            }

            if ((*p == '.') || (*p == ',')) {
                p++;

                if ((*p < '0') || (*p > '9')) {
                    return false;
                }

                while ((*p >= '0') && (*p <= '9')) {
                    p++;
                }
            }
        }

        if ((hour > 23) || (minute > 59) || (second > 60)) {
            return false;
        }

        if ((*p == 'Z') || (*p == 'z')) {
            p++;
        } else if ((*p == '+') || (*p == '-')) {
            int sign = (*p == '-') ? -1 : 1;
            unsigned zone_hour = 0;
            unsigned zone_minute = 0;

            p++;

            if (!xx_net_read_digits(&p, 2, &zone_hour)) {
                return false;
            }

            if (*p == ':') {
                p++;
            }

            if (!xx_net_read_digits(&p, 2, &zone_minute) || (zone_hour > 23) || (zone_minute > 59)) {
                return false;
            }

            offset = sign * (int64_t)(zone_hour * 3600u + zone_minute * 60u);
        }
    }

    if (*p != '\0') {
        return false;
    }

    *unix_seconds = xx_net_days_from_civil(year, month, day) * 86400 + (int64_t)hour * 3600 + (int64_t)minute * 60 + second - offset;

    return true;
}

bool xx_net_time_format_iso8601(int64_t unix_seconds, char *buffer, size_t buffer_size)
{
    int64_t days;
    int64_t seconds;
    int64_t year;
    unsigned month;
    unsigned day;

    if (!buffer || (buffer_size < 21)) {
        return false;
    }

    days = unix_seconds / 86400;
    seconds = unix_seconds % 86400;

    if (seconds < 0) {
        seconds += 86400;
        days--;
    }

    xx_net_civil_from_days(days, &year, &month, &day);

    if ((year < 0) || (year > 9999)) {
        return false;
    }

    xx_rt_snprintf(buffer, buffer_size, "%04u-%02u-%02uT%02u:%02u:%02uZ", (unsigned)year, month, day, (unsigned)(seconds / 3600), (unsigned)((seconds / 60) % 60),
                   (unsigned)(seconds % 60));

    return true;
}

int64_t xx_net_time_now(void)
{
    return (int64_t)time(NULL);
}
