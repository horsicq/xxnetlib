/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#include "xx_net_internal.h"

static void xx_net_header_release(void *element)
{
    xx_net_header_t *header = (xx_net_header_t *)element;

    xx_str_free(header->name);
    xx_str_free(header->value);
    header->name = NULL;
    header->value = NULL;
}

bool xx_net_header_name_valid(const char *name)
{
    if (!name || !*name) {
        return false;
    }

    /* tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." /
     *         "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA */
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        unsigned char c = *p;

        if (((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || ((c >= '0') && (c <= '9'))) {
            continue;
        }

        if (!xx_str_chr("!#$%&'*+-.^_`|~", c)) {
            return false;
        }
    }

    return true;
}

bool xx_net_header_value_valid(const char *value)
{
    if (!value) {
        return false;
    }

    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        if (((*p < 0x20) && (*p != '\t')) || (*p == 0x7F)) {
            return false;
        }
    }

    return true;
}

bool xx_net_header_is_sensitive(const xx_net_header_t *header)
{
    if (!header || !header->name) {
        return false;
    }

    return (header->flags & XX_NET_HEADER_SENSITIVE) || xx_str_iequals(header->name, "Authorization") || xx_str_iequals(header->name, "Cookie") ||
           xx_str_iequals(header->name, "Proxy-Authorization");
}

void xx_net_headers_init(xx_net_headers_t *headers)
{
    if (headers) {
        xx_list_init(&headers->list, sizeof(xx_net_header_t), xx_net_header_release);
    }
}

void xx_net_headers_free(xx_net_headers_t *headers)
{
    if (headers) {
        xx_list_cleanup(&headers->list);
        xx_net_headers_init(headers);
    }
}

void xx_net_headers_clear(xx_net_headers_t *headers)
{
    if (headers) {
        xx_list_clear(&headers->list);
    }
}

bool xx_net_headers_copy(xx_net_headers_t *dst, const xx_net_headers_t *src)
{
    if (!dst || !src || (dst == src)) {
        return dst && (dst == src);
    }

    xx_net_headers_clear(dst);

    for (size_t i = 0; i < xx_list_count(&src->list); i++) {
        const xx_net_header_t *header = (const xx_net_header_t *)xx_list_at(&src->list, i);

        if (!xx_net_headers_add(dst, header->name, header->value, header->flags)) {
            return false;
        }
    }

    return true;
}

bool xx_net_headers_add(xx_net_headers_t *headers, const char *name, const char *value, uint32_t flags)
{
    xx_net_header_t header;

    if (!headers || !xx_net_header_name_valid(name) || !xx_net_header_value_valid(value)) {
        return false;
    }

    header.name = xx_str_dup(name);
    header.value = xx_str_dup(value);
    header.flags = flags;

    if (!header.name || !header.value || !xx_list_append(&headers->list, &header)) {
        xx_net_header_release(&header);
        return false;
    }

    return true;
}

static size_t xx_net_headers_remove_matches(xx_net_headers_t *headers, const char *name, size_t count)
{
    for (size_t first = 0; first < count; first++) {
        const xx_net_header_t *header = (const xx_net_header_t *)xx_list_at(&headers->list, first);
        size_t removed = 0;

        if (!xx_str_iequals(header->name, name)) {
            continue;
        }

        /* The caller can supply a name or value owned by this list. Use the
         * first match's own name and release that entry last. */
        name = header->name;
        for (size_t i = count; i > first; i--) {
            header = (const xx_net_header_t *)xx_list_at(&headers->list, i - 1);
            if (xx_str_iequals(header->name, name)) {
                xx_list_remove_at(&headers->list, i - 1);
                removed++;
            }
        }
        return removed;
    }

    return 0;
}

bool xx_net_headers_set(xx_net_headers_t *headers, const char *name, const char *value, uint32_t flags)
{
    if (!xx_net_headers_add(headers, name, value, flags)) {
        return false;
    }

    xx_net_headers_remove_matches(headers, name, xx_list_count(&headers->list) - 1);
    return true;
}

size_t xx_net_headers_remove(xx_net_headers_t *headers, const char *name)
{
    if (!headers || !name) {
        return 0;
    }

    return xx_net_headers_remove_matches(headers, name, xx_list_count(&headers->list));
}

const char *xx_net_headers_get(const xx_net_headers_t *headers, const char *name)
{
    if (!headers || !name) {
        return NULL;
    }

    for (size_t i = 0; i < xx_list_count(&headers->list); i++) {
        const xx_net_header_t *header = (const xx_net_header_t *)xx_list_at(&headers->list, i);

        if (xx_str_iequals(header->name, name)) {
            return header->value;
        }
    }

    return NULL;
}

size_t xx_net_headers_count(const xx_net_headers_t *headers)
{
    return headers ? xx_list_count(&headers->list) : 0;
}

const xx_net_header_t *xx_net_headers_at(const xx_net_headers_t *headers, size_t index)
{
    if (!headers || (index >= xx_list_count(&headers->list))) {
        return NULL;
    }

    return (const xx_net_header_t *)xx_list_at(&headers->list, index);
}
