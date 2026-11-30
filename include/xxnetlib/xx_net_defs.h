/* Copyright (c) 2026 hors<horsicq@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/**
 * @file xx_net_defs.h
 * @brief Export macro, version and status codes shared by every xxnetlib header.
 */

#ifndef XXNETLIB_XX_NET_DEFS_H
#define XXNETLIB_XX_NET_DEFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && !defined(XXNETLIB_STATIC)
#if defined(XXNETLIB_BUILDING_LIBRARY)
#define XXNET_API __declspec(dllexport)
#else
#define XXNET_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) && defined(XXNETLIB_BUILDING_LIBRARY) && !defined(XXNETLIB_STATIC)
#define XXNET_API __attribute__((visibility("default")))
#else
#define XXNET_API
#endif

#define XXNETLIB_VERSION_MAJOR 0
#define XXNETLIB_VERSION_MINOR 1
#define XXNETLIB_VERSION_PATCH 0
#define XXNETLIB_VERSION_STRING "0.1.0"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Result of a network operation.
 *
 * This is the TRANSPORT outcome. An HTTP exchange that completed with a
 * 404 or a 500 is XX_NET_OK; the HTTP status lives in the response.
 */
typedef enum xx_net_status_e {
    XX_NET_OK = 0,
    XX_NET_ERROR_INVALID_ARGUMENT,   /**< NULL pointer, bad method, malformed header. */
    XX_NET_ERROR_INVALID_URL,        /**< The URL could not be parsed. */
    XX_NET_ERROR_NO_MEMORY,          /**< An allocation failed. */
    XX_NET_ERROR_UNSUPPORTED,        /**< Scheme, backend or feature not available in this build. */
    XX_NET_ERROR_RESOLVE,            /**< Host name could not be resolved. */
    XX_NET_ERROR_CONNECT,            /**< TCP connection failed or was refused. */
    XX_NET_ERROR_TLS,                /**< TLS handshake or certificate verification failed. */
    XX_NET_ERROR_TIMEOUT,            /**< No progress within the configured timeout. */
    XX_NET_ERROR_SEND,               /**< Sending the request failed. */
    XX_NET_ERROR_RECEIVE,            /**< Receiving the response failed or it was truncated. */
    XX_NET_ERROR_PROTOCOL,           /**< The peer sent something that is not valid HTTP. */
    XX_NET_ERROR_TOO_MANY_REDIRECTS, /**< The redirect limit was reached. */
    XX_NET_ERROR_REDIRECT_REFUSED,   /**< A redirect was refused (bad target or HTTPS to HTTP). */
    XX_NET_ERROR_BODY_TOO_LARGE,     /**< The in-memory body limit was exceeded. */
    XX_NET_ERROR_IO,                 /**< Reading the request body or writing the sink failed. */
    XX_NET_ERROR_CANCELLED,          /**< Stopped through the xx_pd_struct. */
    XX_NET_ERROR_BACKEND             /**< Any other failure reported by the backend. */
} xx_net_status_t;

/** @brief Short English description of @p status. Never NULL. */
XXNET_API const char *xx_net_status_string(xx_net_status_t status);

/** @brief Library version, "major.minor.patch". */
XXNET_API const char *xx_net_version(void);

/**
 * @brief Release memory returned by xxnetlib functions that hand out plain
 *        allocations (encoded strings, URLs). Safe with NULL.
 */
XXNET_API void xx_net_free(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_DEFS_H */
