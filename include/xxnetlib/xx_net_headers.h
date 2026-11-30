/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/**
 * @file xx_net_headers.h
 * @brief Ordered, case-insensitive list of HTTP header fields.
 *
 * Names must be RFC 9110 tokens and values may not contain CR, LF or NUL, so
 * a value taken from user input cannot smuggle a second header line into a
 * request. Adding a field that breaks either rule fails instead.
 */

#ifndef XXNETLIB_XX_NET_HEADERS_H
#define XXNETLIB_XX_NET_HEADERS_H

#include "xxnetlib/xx_net_defs.h"
#include "xxfclib/list/xx_list.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief The field carries a credential. It is dropped when a redirect leaves
 *        the origin it was sent to. Authorization, Cookie and
 *        Proxy-Authorization are treated as sensitive without this flag.
 */
#define XX_NET_HEADER_SENSITIVE 0x1u

/** @brief One header field. */
typedef struct xx_net_header_s {
    char *name;
    char *value;
    uint32_t flags; /**< XX_NET_HEADER_* bits. */
} xx_net_header_t;

/** @brief A list of xx_net_header_t. Initialise with xx_net_headers_init(). */
typedef struct xx_net_headers_s {
    xx_list_t list;
} xx_net_headers_t;

XXNET_API void xx_net_headers_init(xx_net_headers_t *headers);
XXNET_API void xx_net_headers_free(xx_net_headers_t *headers);
XXNET_API void xx_net_headers_clear(xx_net_headers_t *headers);

/** @brief Replace @p dst with a deep copy of @p src. */
XXNET_API bool xx_net_headers_copy(xx_net_headers_t *dst, const xx_net_headers_t *src);

/** @brief Append a field; duplicates are kept. */
XXNET_API bool xx_net_headers_add(xx_net_headers_t *headers, const char *name, const char *value, uint32_t flags);

/** @brief Remove every field named @p name, then append one. */
XXNET_API bool xx_net_headers_set(xx_net_headers_t *headers, const char *name, const char *value, uint32_t flags);

/** @brief Remove every field named @p name. @return How many were removed. */
XXNET_API size_t xx_net_headers_remove(xx_net_headers_t *headers, const char *name);

/** @brief Value of the first field named @p name, or NULL. */
XXNET_API const char *xx_net_headers_get(const xx_net_headers_t *headers, const char *name);

XXNET_API size_t xx_net_headers_count(const xx_net_headers_t *headers);
XXNET_API const xx_net_header_t *xx_net_headers_at(const xx_net_headers_t *headers, size_t index);

/** @brief True when @p name is a valid field name (an RFC 9110 token). */
XXNET_API bool xx_net_header_name_valid(const char *name);

/** @brief True when @p value contains no CR, LF or other control except HTAB. */
XXNET_API bool xx_net_header_value_valid(const char *value);

/**
 * @brief True when the field is one a cross-origin redirect must not carry:
 *        flagged XX_NET_HEADER_SENSITIVE, or Authorization, Cookie,
 *        Proxy-Authorization.
 */
XXNET_API bool xx_net_header_is_sensitive(const xx_net_header_t *header);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_HEADERS_H */
