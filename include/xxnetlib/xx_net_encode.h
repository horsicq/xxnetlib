/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/**
 * @file xx_net_encode.h
 * @brief Base64, hex and timestamp conversions used by web APIs.
 */

#ifndef XXNETLIB_XX_NET_ENCODE_H
#define XXNETLIB_XX_NET_ENCODE_H

#include "xxnetlib/xx_net_defs.h"
#include "xxfclib/buf/xx_buf.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Base64-encode @p size bytes (RFC 4648).
 * @param url_safe Use the "-_" alphabet of RFC 4648 section 5 instead of "+/".
 * @param padding Emit trailing '=' characters.
 * @return NUL-terminated text released with xx_net_free(), or NULL.
 */
XXNET_API char *xx_net_base64_encode(const void *data, size_t size, bool url_safe, bool padding);

/**
 * @brief Decode Base64 text in either alphabet, padded or not.
 *
 * ASCII whitespace is skipped. Any other character outside the alphabet, or
 * a length that cannot come from an encoder, fails the call. Decoded bytes
 * are appended to @p out.
 */
XXNET_API bool xx_net_base64_decode(const char *text, size_t length, xx_buf_t *out);

/** @brief Hex-encode @p size bytes. Release with xx_net_free(). */
XXNET_API char *xx_net_hex_encode(const void *data, size_t size, bool upper_case);

/**
 * @brief Parse an RFC 3339 / ISO 8601 timestamp as used by REST APIs:
 *        "YYYY-MM-DDTHH:MM:SS", optional fraction, then "Z" or "+HH:MM".
 *        A missing zone is taken as UTC.
 * @param unix_seconds Seconds since 1970-01-01T00:00:00Z.
 */
XXNET_API bool xx_net_time_parse_iso8601(const char *text, int64_t *unix_seconds);

/**
 * @brief Format @p unix_seconds as "YYYY-MM-DDTHH:MM:SSZ".
 * @param buffer At least 21 bytes for years 0..9999.
 */
XXNET_API bool xx_net_time_format_iso8601(int64_t unix_seconds, char *buffer, size_t buffer_size);

/** @brief Seconds since the Unix epoch, from the system clock. */
XXNET_API int64_t xx_net_time_now(void);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_ENCODE_H */
