/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/**
 * @file xx_net_json.h
 * @brief Path lookups and writers over xxfclib's JSON cursor.
 *
 * Web API responses are read with xx_json, the cursor parser from xxfclib.
 * A cursor reads a document once, front to back, which is the right tool for
 * walking a list but tedious for "give me data.attributes.size". These
 * helpers add that: a lookup starts at a cursor positioned on an object or
 * array, walks a dotted path ("assets.0.name" - numbers index arrays) and
 * hands back a cursor positioned on the value, leaving the original cursor
 * where it was. Lookups only scan the value they start from, so reading a
 * few fields from each element of a long array stays linear.
 *
 * xx_json_integer() refuses negative numbers and fractions on purpose, so
 * the readers here add signed integers and doubles.
 */

#ifndef XXNETLIB_XX_NET_JSON_H
#define XXNETLIB_XX_NET_JSON_H

#include "xxnetlib/xx_net_defs.h"
#include "xxfclib/buf/xx_buf.h"
#include "xxfclib/json/xx_json.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Find @p path below the value at @p json.
 *
 * Segments are separated by '.'; on an array a segment must be a decimal
 * index. An empty path finds the value itself. Keys are compared exactly and
 * the first matching key wins.
 * @param out Receives a cursor positioned on the value.
 */
XXNET_API bool xx_net_json_find(const xx_json *json, const char *path, xx_json *out);

/** @brief String at @p path; release with xx_str_free(). A JSON null fails. */
XXNET_API bool xx_net_json_get_string(const xx_json *json, const char *path, char **out);

/** @brief Signed integer at @p path. Fractions and exponents fail. */
XXNET_API bool xx_net_json_get_int64(const xx_json *json, const char *path, int64_t *out);

/** @brief Any JSON number at @p path. */
XXNET_API bool xx_net_json_get_double(const xx_json *json, const char *path, double *out);

/** @brief true or false at @p path. */
XXNET_API bool xx_net_json_get_bool(const xx_json *json, const char *path, bool *out);

/** @brief Type of the value at @p path, XX_JSON_TYPE_INVALID when absent. */
XXNET_API xx_json_type_t xx_net_json_type(const xx_json *json, const char *path);

/** @brief Consume a signed integer at the cursor. */
XXNET_API bool xx_net_json_read_int64(xx_json *json, int64_t *out);

/** @brief Consume any number at the cursor. */
XXNET_API bool xx_net_json_read_double(xx_json *json, double *out);

/**
 * @brief Consume a string, number, bool or null and return it as text:
 *        strings decoded, numbers verbatim, "true"/"false", NULL for null.
 *        Objects and arrays fail. Release with xx_str_free().
 */
XXNET_API bool xx_net_json_read_scalar(xx_json *json, char **out);

/** @brief Append @p text as a quoted, escaped JSON string; NULL writes null. */
XXNET_API bool xx_net_json_append_string(xx_buf_t *buf, const char *text);

/**
 * @brief Append "key":value to an object under construction, with a
 *        leading comma unless the last byte of @p buf is '{'.
 */
XXNET_API bool xx_net_json_append_member_string(xx_buf_t *buf, const char *key, const char *value);
XXNET_API bool xx_net_json_append_member_int64(xx_buf_t *buf, const char *key, int64_t value);
XXNET_API bool xx_net_json_append_member_bool(xx_buf_t *buf, const char *key, bool value);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_JSON_H */
