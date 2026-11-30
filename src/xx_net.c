/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_internal.h"

const char *xx_net_status_string(xx_net_status_t status)
{
    switch (status) {
        case XX_NET_OK: return "OK";
        case XX_NET_ERROR_INVALID_ARGUMENT: return "Invalid argument";
        case XX_NET_ERROR_INVALID_URL: return "Invalid URL";
        case XX_NET_ERROR_NO_MEMORY: return "Out of memory";
        case XX_NET_ERROR_UNSUPPORTED: return "Not supported";
        case XX_NET_ERROR_RESOLVE: return "Cannot resolve host name";
        case XX_NET_ERROR_CONNECT: return "Cannot connect";
        case XX_NET_ERROR_TLS: return "TLS error";
        case XX_NET_ERROR_TIMEOUT: return "Timed out";
        case XX_NET_ERROR_SEND: return "Send failed";
        case XX_NET_ERROR_RECEIVE: return "Receive failed";
        case XX_NET_ERROR_PROTOCOL: return "Invalid HTTP response";
        case XX_NET_ERROR_TOO_MANY_REDIRECTS: return "Too many redirects";
        case XX_NET_ERROR_REDIRECT_REFUSED: return "Redirect refused";
        case XX_NET_ERROR_BODY_TOO_LARGE: return "Response body too large";
        case XX_NET_ERROR_IO: return "I/O error";
        case XX_NET_ERROR_CANCELLED: return "Cancelled";
        case XX_NET_ERROR_BACKEND: return "Network backend error";
    }

    return "Unknown error";
}

const char *xx_net_version(void)
{
    return XXNETLIB_VERSION_STRING;
}

void xx_net_free(void *ptr)
{
    xx_mem_free(ptr);
}

char *xx_net_strndup(const char *text, size_t size)
{
    char *result = (char *)xx_mem_alloc(size + 1);

    if (result) {
        if (size) {
            xx_mem_copy(result, text, size);
        }

        result[size] = '\0';
    }

    return result;
}

int xx_net_ascii_lower(int c)
{
    return ((c >= 'A') && (c <= 'Z')) ? (c - 'A' + 'a') : c;
}

bool xx_net_ascii_iequals_n(const char *a, size_t a_size, const char *b)
{
    size_t i = 0;

    for (; i < a_size; i++) {
        if ((b[i] == '\0') || (xx_net_ascii_lower((unsigned char)a[i]) != xx_net_ascii_lower((unsigned char)b[i]))) {
            return false;
        }
    }

    return b[i] == '\0';
}

void xx_net_format(char *buffer, size_t size, const char *format, ...)
{
    XX_RT_VA_LIST args;

    if (!buffer || !size) {
        return;
    }

    XX_RT_VA_START(args, format);
    xx_rt_vsnprintf(buffer, size, format, args);
    XX_RT_VA_END(args);
    buffer[size - 1] = '\0';
}

void xx_net_trim_ows(const char **text, size_t *size)
{
    while (*size && (((*text)[0] == ' ') || ((*text)[0] == '\t'))) {
        (*text)++;
        (*size)--;
    }

    while (*size && (((*text)[*size - 1] == ' ') || ((*text)[*size - 1] == '\t'))) {
        (*size)--;
    }
}

bool xx_net_parse_u64(const char *text, size_t size, uint64_t *value)
{
    uint64_t result = 0;

    if (!size) {
        return false;
    }

    for (size_t i = 0; i < size; i++) {
        unsigned digit;

        if ((text[i] < '0') || (text[i] > '9')) {
            return false;
        }

        digit = (unsigned)(text[i] - '0');

        if (result > (UINT64_MAX - digit) / 10u) {
            return false;
        }

        result = result * 10u + digit;
    }

    *value = result;

    return true;
}
