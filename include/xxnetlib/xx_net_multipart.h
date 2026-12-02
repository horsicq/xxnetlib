/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/**
 * @file xx_net_multipart.h
 * @brief Streaming multipart/form-data body (RFC 7578).
 *
 * The body is never assembled in memory: the multipart object exposes an
 * xx_io_device that produces boundary lines, part headers and part contents
 * on demand, so a 650 MB upload costs one read buffer. Every part has a known
 * size, so the total length is known before sending and the request goes out
 * with a Content-Length instead of chunked encoding, which some upload
 * endpoints refuse.
 */

#ifndef XXNETLIB_XX_NET_MULTIPART_H
#define XXNETLIB_XX_NET_MULTIPART_H

#include "xxnetlib/xx_net_defs.h"
#include "xxnetlib/xx_net_http.h"
#include "xxfclib/io/xx_io.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xx_net_multipart_s xx_net_multipart_t;

/** @brief Create an empty body with a fresh random boundary, or return NULL on failure. */
XXNET_API xx_net_multipart_t *xx_net_multipart_create(void);

/** @brief Destroy the body, its device and every file it opened. Safe with NULL. */
XXNET_API void xx_net_multipart_destroy(xx_net_multipart_t *multipart);

/** @brief Add a text field. */
XXNET_API bool xx_net_multipart_add_field(xx_net_multipart_t *multipart, const char *name, const char *value);

/** @brief Add a file part whose content is copied from memory. */
XXNET_API bool xx_net_multipart_add_data(xx_net_multipart_t *multipart, const char *name, const char *filename, const char *content_type, const void *data, size_t size);

/**
 * @brief Add a file part read from @p device (borrowed; it must stay open
 *        until the body is destroyed). @p size -1 means up to the device end.
 */
XXNET_API bool xx_net_multipart_add_device(xx_net_multipart_t *multipart, const char *name, const char *filename, const char *content_type, xx_io_device *device,
                                           int64_t offset, int64_t size);

/**
 * @brief Add a file part read from @p path, which is opened now and owned by
 *        the body. @p filename NULL uses the path's file name.
 */
XXNET_API bool xx_net_multipart_add_file(xx_net_multipart_t *multipart, const char *name, const char *path, const char *filename, const char *content_type);

/** @brief The boundary string, without leading dashes. */
XXNET_API const char *xx_net_multipart_boundary(const xx_net_multipart_t *multipart);

/** @brief "multipart/form-data; boundary=...". */
XXNET_API const char *xx_net_multipart_content_type(const xx_net_multipart_t *multipart);

/** @brief Exact encoded size in bytes. */
XXNET_API int64_t xx_net_multipart_size(const xx_net_multipart_t *multipart);

/**
 * @brief The encoded body as a seekable read-only device, owned by the
 *        multipart object. Parts cannot be added once it has been taken.
 */
XXNET_API xx_io_device *xx_net_multipart_device(xx_net_multipart_t *multipart);

/** @brief Use @p multipart as the body of @p request and set its Content-Type. */
XXNET_API bool xx_net_request_set_multipart(xx_net_request_t *request, xx_net_multipart_t *multipart);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_MULTIPART_H */
