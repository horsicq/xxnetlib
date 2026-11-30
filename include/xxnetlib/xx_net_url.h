/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/**
 * @file xx_net_url.h
 * @brief URL parsing, reference resolution and percent-encoding.
 *
 * The parser follows RFC 3986 for absolute URLs ("scheme://authority/path").
 * It is deliberately forgiving in one direction only: bytes a URL may not
 * contain literally (spaces, controls, non-ASCII, and the characters RFC 3986
 * calls unsafe) are percent-encoded in the path, query and fragment instead of
 * being rejected, the way a browser would treat a typed address. The
 * authority is strict: a host with spaces or a port above 65535 is an error.
 */

#ifndef XXNETLIB_XX_NET_URL_H
#define XXNETLIB_XX_NET_URL_H

#include "xxnetlib/xx_net_defs.h"
#include "xxfclib/buf/xx_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Components of an absolute URL. Every string is owned by the struct.
 */
typedef struct xx_net_url_s {
    char *scheme;   /**< Lower case, e.g. "https". */
    char *user;     /**< Userinfo user, still percent-encoded; NULL when absent. */
    char *password; /**< Userinfo password, still percent-encoded; NULL when absent. */
    char *host;     /**< Lower case; IPv6 literals are stored without brackets. */
    uint16_t port;  /**< Effective port: the explicit one, else the scheme default (0 if unknown). */
    bool has_port;  /**< The port was written in the URL. */
    char *path;     /**< Percent-encoded path; "/" when the URL had none. */
    char *query;    /**< Without the '?'; NULL when absent, "" for a bare '?'. */
    char *fragment; /**< Without the '#'; NULL when absent. */
} xx_net_url_t;

/** @brief Put @p url into the empty state. */
XXNET_API void xx_net_url_init(xx_net_url_t *url);

/** @brief Release every component and return @p url to the empty state. */
XXNET_API void xx_net_url_free(xx_net_url_t *url);

/**
 * @brief Parse an absolute URL.
 *
 * @p url is freed first, so a struct may be parsed into repeatedly.
 * @return XX_NET_OK, XX_NET_ERROR_INVALID_URL or XX_NET_ERROR_NO_MEMORY. On
 *         failure @p url is left empty.
 */
XXNET_API xx_net_status_t xx_net_url_parse(const char *text, xx_net_url_t *url);

/** @brief Default port of a scheme ("http" 80, "https" 443, ...), 0 when unknown. */
XXNET_API uint16_t xx_net_url_default_port(const char *scheme);

/** @brief True for "https" and "wss". */
XXNET_API bool xx_net_url_is_secure(const xx_net_url_t *url);

/**
 * @brief Serialise @p url. The default port is omitted.
 * @return Allocation released with xx_net_free(), or NULL on failure.
 */
XXNET_API char *xx_net_url_to_string(const xx_net_url_t *url, bool with_fragment);

/** @brief Origin-form request target, "path[?query]". Release with xx_net_free(). */
XXNET_API char *xx_net_url_request_target(const xx_net_url_t *url);

/**
 * @brief Value for a Host header: host, bracketed when IPv6, plus ":port"
 *        unless it is the scheme default. Release with xx_net_free().
 */
XXNET_API char *xx_net_url_authority(const xx_net_url_t *url);

/** @brief Same scheme, host and effective port. */
XXNET_API bool xx_net_url_same_origin(const xx_net_url_t *a, const xx_net_url_t *b);

/**
 * @brief Resolve @p reference against the absolute URL @p base (RFC 3986 5.2),
 *        removing dot segments. An absolute @p reference is returned
 *        normalised. Release with xx_net_free(); NULL when either is invalid.
 */
XXNET_API char *xx_net_url_resolve(const char *base, const char *reference);

/**
 * @brief Percent-encode @p text.
 *
 * Unreserved characters (ALPHA, DIGIT, "-._~") are kept, as is every byte in
 * @p keep (may be NULL). Everything else becomes %XX with upper-case hex.
 * Release with xx_net_free().
 */
XXNET_API char *xx_net_url_encode(const char *text, const char *keep);

/** @brief Encode a single path segment or query component (keeps nothing extra). */
XXNET_API char *xx_net_url_encode_component(const char *text);

/** @brief Encode a path, keeping '/' separators. */
XXNET_API char *xx_net_url_encode_path(const char *text);

/**
 * @brief Decode %XX escapes; '+' becomes a space when @p plus_as_space.
 *        A '%' not followed by two hex digits is kept literally.
 *        Release with xx_net_free().
 */
XXNET_API char *xx_net_url_decode(const char *text, bool plus_as_space);

/**
 * @brief Append "name=value" to a query string under construction, with a
 *        leading '&' when @p buf is not empty. Both parts are encoded;
 *        a NULL @p value appends the bare name.
 */
XXNET_API bool xx_net_url_append_query(xx_buf_t *buf, const char *name, const char *value);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_URL_H */
