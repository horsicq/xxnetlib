/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/**
 * @file xx_net_socket.h
 * @brief Portable blocking TCP sockets with timeouts.
 *
 * A thin layer over Winsock and BSD sockets: every call that can wait takes a
 * timeout in milliseconds, so a dead peer costs a bounded amount of time.
 * Winsock start-up is reference-counted per socket, so callers never call
 * WSAStartup themselves. Sockets never raise SIGPIPE.
 */

#ifndef XXNETLIB_XX_NET_SOCKET_H
#define XXNETLIB_XX_NET_SOCKET_H

#include "xxnetlib/xx_net_defs.h"
#include "xxfclib/data/xx_pd.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct xx_net_socket_s xx_net_socket_t;

/** @brief Wait forever. */
#define XX_NET_WAIT_INFINITE 0xFFFFFFFFu

/**
 * @brief Resolve @p host and connect to the first address that accepts
 *        within @p timeout_ms (IPv4 and IPv6 are both tried). The timeout
 *        starts after synchronous name resolution completes.
 * @param error_message Optional buffer for a description of a failure.
 */
XXNET_API xx_net_status_t xx_net_tcp_connect(const char *host, uint16_t port, uint32_t timeout_ms, xx_net_socket_t **socket_out, char *error_message,
                                             size_t error_message_size);

/**
 * @brief Listen on @p host ("127.0.0.1", "::1", NULL for any IPv4 address)
 *        and @p port (0 picks a free port; see xx_net_socket_local_port()).
 */
XXNET_API xx_net_status_t xx_net_tcp_listen(const char *host, uint16_t port, int backlog, xx_net_socket_t **socket_out);

/** @brief Accept one connection. XX_NET_ERROR_TIMEOUT when none arrived in time. */
XXNET_API xx_net_status_t xx_net_tcp_accept(xx_net_socket_t *listener, uint32_t timeout_ms, xx_net_socket_t **socket_out);

/** @brief Local port of a bound or connected socket, 0 on error. */
XXNET_API uint16_t xx_net_socket_local_port(const xx_net_socket_t *socket);

/** @brief Send all @p size bytes; @p timeout_ms applies to each wait for buffer space. */
XXNET_API xx_net_status_t xx_net_socket_send_all(xx_net_socket_t *socket, const void *data, size_t size, uint32_t timeout_ms);

/**
 * @brief Receive up to @p size bytes. *received is 0 after an orderly
 *        shutdown by the peer. XX_NET_ERROR_TIMEOUT when nothing arrived.
 */
XXNET_API xx_net_status_t xx_net_socket_recv(xx_net_socket_t *socket, void *buffer, size_t size, uint32_t timeout_ms, size_t *received);

/** @brief Signal end of data to the peer (half close). */
XXNET_API void xx_net_socket_shutdown_write(xx_net_socket_t *socket);

/** @brief Close the socket. Safe with NULL. */
XXNET_API void xx_net_socket_close(xx_net_socket_t *socket);

/** @brief Sleep for @p milliseconds. */
XXNET_API void xx_net_sleep_ms(uint32_t milliseconds);

/**
 * @brief Sleep up to @p milliseconds, waking early once @p pd (may be NULL)
 *        is stopped. Polling loops use it to stay cancellable.
 * @return false when the wait ended because of a stop request.
 */
XXNET_API bool xx_net_wait_ms(uint32_t milliseconds, const xx_pd_struct *pd);

#ifdef __cplusplus
}
#endif

#endif /* XXNETLIB_XX_NET_SOCKET_H */
