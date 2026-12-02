/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#endif

#include "xx_net_internal.h"

#if defined(_WIN32)
typedef SOCKET xx_net_fd_t;
#define XX_NET_BAD_FD INVALID_SOCKET
#else
typedef int xx_net_fd_t;
#define XX_NET_BAD_FD (-1)
#endif

#if !defined(_WIN32) && !defined(MSG_NOSIGNAL)
#define MSG_NOSIGNAL 0
#endif

struct xx_net_socket_s {
    xx_net_fd_t fd;
};

/* --------------------------------------------------------------- errors --- */

static int xx_net_last_error(void)
{
#if defined(_WIN32)
    return WSAGetLastError();
#else
    return errno;
#endif
}

static bool xx_net_would_block(int error)
{
#if defined(_WIN32)
    return (error == WSAEWOULDBLOCK) || (error == WSAEINPROGRESS);
#else
    return (error == EWOULDBLOCK) || (error == EAGAIN) || (error == EINPROGRESS);
#endif
}

static bool xx_net_interrupted(int error)
{
#if defined(_WIN32)
    return error == WSAEINTR;
#else
    return error == EINTR;
#endif
}

static void xx_net_describe_error(int error, char *buffer, size_t size)
{
    if (!buffer || !size) {
        return;
    }

#if defined(_WIN32)
    {
        const char *name = NULL;

        switch (error) {
            case WSAECONNREFUSED: name = "connection refused"; break;
            case WSAETIMEDOUT: name = "connection timed out"; break;
            case WSAENETUNREACH: name = "network unreachable"; break;
            case WSAEHOSTUNREACH: name = "host unreachable"; break;
            case WSAECONNRESET: name = "connection reset by peer"; break;
            case WSAECONNABORTED: name = "connection aborted"; break;
            case WSAEADDRINUSE: name = "address already in use"; break;
            case WSAEADDRNOTAVAIL: name = "address not available"; break;
            case WSAHOST_NOT_FOUND: name = "host not found"; break;
            case WSATRY_AGAIN: name = "temporary name resolution failure"; break;
            case WSANO_DATA: name = "no address for host name"; break;
            default: break;
        }

        if (name) {
            xx_net_format(buffer, size, "%s (WSA error %d)", name, error);
        } else {
            xx_net_format(buffer, size, "WSA error %d", error);
        }
    }
#else
    xx_net_format(buffer, size, "%s (errno %d)", strerror(error), error);
#endif
}

/* --------------------------------------------------------- primitives --- */

static bool xx_net_startup(void)
{
#if defined(_WIN32)
    WSADATA data;

    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
#else
    return true;
#endif
}

static void xx_net_cleanup(void)
{
#if defined(_WIN32)
    WSACleanup();
#endif
}

static void xx_net_close_fd(xx_net_fd_t fd)
{
    if (fd != XX_NET_BAD_FD) {
#if defined(_WIN32)
        closesocket(fd);
#else
        close(fd);
#endif
    }
}

static bool xx_net_set_nonblocking(xx_net_fd_t fd)
{
#if defined(_WIN32)
    u_long enable = 1;

    return ioctlsocket(fd, FIONBIO, &enable) == 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);

    return (flags >= 0) && (fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
#endif
}

static void xx_net_configure(xx_net_fd_t fd)
{
    int enable = 1;

    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&enable, sizeof(enable));
#if defined(SO_NOSIGPIPE)
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (const void *)&enable, sizeof(enable));
#endif
}

/* 1 ready, 0 timed out, -1 error. On Windows a failed non-blocking connect
 * is reported through the exception set, so that counts as ready and the
 * caller reads SO_ERROR. */
static int xx_net_wait_fd(xx_net_fd_t fd, bool for_write, uint32_t timeout_ms)
{
#if defined(_WIN32)
    fd_set set;
    fd_set except;
    struct timeval tv;
    int result;

    FD_ZERO(&set);
    FD_ZERO(&except);
    FD_SET(fd, &set);
    FD_SET(fd, &except);

    tv.tv_sec = (long)(timeout_ms / 1000u);
    tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);

    result = select(0, for_write ? NULL : &set, for_write ? &set : NULL, &except, (timeout_ms == XX_NET_WAIT_INFINITE) ? NULL : &tv);

    if (result == SOCKET_ERROR) {
        return -1;
    }

    return (result > 0) ? 1 : 0;
#else
    long long deadline = (timeout_ms == XX_NET_WAIT_INFINITE) ? 0 : (xx_rt_clock_ms() + timeout_ms);

    for (;;) {
        struct pollfd item;
        int wait = -1;
        int result;

        if (timeout_ms != XX_NET_WAIT_INFINITE) {
            long long left = deadline - xx_rt_clock_ms();

            if (left > INT_MAX) {
                left = INT_MAX;
            }

            wait = (left > 0) ? (int)left : 0;
        }

        item.fd = fd;
        item.events = for_write ? POLLOUT : POLLIN;
        item.revents = 0;
        result = poll(&item, 1, wait);

        if (result < 0) {
            if (errno == EINTR) {
                continue;
            }

            return -1;
        }

        if ((result == 0) && (xx_rt_clock_ms() < deadline)) {
            continue;
        }

        return (result > 0) ? 1 : 0;
    }
#endif
}

static xx_net_socket_t *xx_net_wrap(xx_net_fd_t fd)
{
    xx_net_socket_t *result = (xx_net_socket_t *)xx_mem_alloc(sizeof(xx_net_socket_t));

    if (result) {
        result->fd = fd;
    }

    return result;
}

/* ------------------------------------------------------------------ API --- */

xx_net_status_t xx_net_tcp_connect(const char *host, uint16_t port, uint32_t timeout_ms, xx_net_socket_t **socket_out, char *error_message, size_t error_message_size)
{
    struct addrinfo hints;
    struct addrinfo *list = NULL;
    struct addrinfo *item;
    char service[8];
    long long deadline;
    xx_net_status_t status = XX_NET_ERROR_CONNECT;
    xx_net_fd_t fd = XX_NET_BAD_FD;
    int result;

    if (error_message && error_message_size) {
        error_message[0] = '\0';
    }

    if (!host || !*host || !socket_out) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    *socket_out = NULL;

    if (!xx_net_startup()) {
        xx_net_format(error_message, error_message_size, "Cannot initialise Winsock");
        return XX_NET_ERROR_BACKEND;
    }

    xx_mem_zero(&hints, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    xx_rt_snprintf(service, sizeof(service), "%u", (unsigned)port);

    result = getaddrinfo(host, service, &hints, &list);

    if ((result != 0) || !list) {
#if defined(_WIN32)
        xx_net_describe_error(result ? result : WSAHOST_NOT_FOUND, error_message, error_message_size);
#else
        xx_net_format(error_message, error_message_size, "%s", gai_strerror(result));
#endif
        xx_net_cleanup();
        return XX_NET_ERROR_RESOLVE;
    }

    deadline = xx_rt_clock_ms() + timeout_ms;

    for (item = list; item; item = item->ai_next) {
        int error = 0;
        long long left = deadline - xx_rt_clock_ms();

        if ((timeout_ms != XX_NET_WAIT_INFINITE) && (left <= 0)) {
            status = XX_NET_ERROR_TIMEOUT;
            xx_net_format(error_message, error_message_size, "Connection timed out");
            break;
        }

        fd = socket(item->ai_family, item->ai_socktype, item->ai_protocol);

        if (fd == XX_NET_BAD_FD) {
            xx_net_describe_error(xx_net_last_error(), error_message, error_message_size);
            continue;
        }

        if (!xx_net_set_nonblocking(fd)) {
            xx_net_describe_error(xx_net_last_error(), error_message, error_message_size);
            xx_net_close_fd(fd);
            fd = XX_NET_BAD_FD;
            continue;
        }

        if (connect(fd, item->ai_addr, (int)item->ai_addrlen) != 0) {
            error = xx_net_last_error();

            if (xx_net_would_block(error)) {
                int ready = xx_net_wait_fd(fd, true, (timeout_ms == XX_NET_WAIT_INFINITE) ? XX_NET_WAIT_INFINITE : (uint32_t)left);

                if (ready == 0) {
                    status = XX_NET_ERROR_TIMEOUT;
                    xx_net_format(error_message, error_message_size, "Connection timed out");
                    error = -1;
                } else if (ready < 0) {
                    error = xx_net_last_error();

                    if (error <= 0) {
                        status = XX_NET_ERROR_CONNECT;
                        xx_net_format(error_message, error_message_size, "Waiting for the connection failed");
                        error = -1;
                    }
                } else {
                    socklen_t length = sizeof(error);

                    error = 0;

                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&error, &length) != 0) {
                        error = xx_net_last_error();
                    }
                }
            }
        }

        if (error == 0) {
            break;
        }

        if (error > 0) {
            status = XX_NET_ERROR_CONNECT;
            xx_net_describe_error(error, error_message, error_message_size);
        }

        xx_net_close_fd(fd);
        fd = XX_NET_BAD_FD;
    }

    freeaddrinfo(list);

    if (fd == XX_NET_BAD_FD) {
        xx_net_cleanup();
        return status;
    }

    xx_net_configure(fd);
    *socket_out = xx_net_wrap(fd);

    if (!*socket_out) {
        xx_net_close_fd(fd);
        xx_net_cleanup();
        return XX_NET_ERROR_NO_MEMORY;
    }

    if (error_message && error_message_size) {
        error_message[0] = '\0';
    }

    return XX_NET_OK;
}

xx_net_status_t xx_net_tcp_listen(const char *host, uint16_t port, int backlog, xx_net_socket_t **socket_out)
{
    struct addrinfo hints;
    struct addrinfo *list = NULL;
    char service[8];
    xx_net_fd_t fd;
    int enable = 1;

    if (!socket_out) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    *socket_out = NULL;

    if (!xx_net_startup()) {
        return XX_NET_ERROR_BACKEND;
    }

    xx_mem_zero(&hints, sizeof(hints));
    hints.ai_family = host ? AF_UNSPEC : AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    xx_rt_snprintf(service, sizeof(service), "%u", (unsigned)port);

    if ((getaddrinfo(host, service, &hints, &list) != 0) || !list) {
        xx_net_cleanup();
        return XX_NET_ERROR_RESOLVE;
    }

    fd = socket(list->ai_family, list->ai_socktype, list->ai_protocol);

    if (fd == XX_NET_BAD_FD) {
        freeaddrinfo(list);
        xx_net_cleanup();
        return XX_NET_ERROR_BACKEND;
    }

#if !defined(_WIN32)
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const void *)&enable, sizeof(enable));
#else
    (void)enable;
#endif

    if ((bind(fd, list->ai_addr, (int)list->ai_addrlen) != 0) || (listen(fd, (backlog > 0) ? backlog : 16) != 0) || !xx_net_set_nonblocking(fd)) {
        freeaddrinfo(list);
        xx_net_close_fd(fd);
        xx_net_cleanup();
        return XX_NET_ERROR_CONNECT;
    }

    freeaddrinfo(list);
    *socket_out = xx_net_wrap(fd);

    if (!*socket_out) {
        xx_net_close_fd(fd);
        xx_net_cleanup();
        return XX_NET_ERROR_NO_MEMORY;
    }

    return XX_NET_OK;
}

xx_net_status_t xx_net_tcp_accept(xx_net_socket_t *listener, uint32_t timeout_ms, xx_net_socket_t **socket_out)
{
    xx_net_fd_t fd;
    int ready;

    if (!listener || !socket_out) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    *socket_out = NULL;
    ready = xx_net_wait_fd(listener->fd, false, timeout_ms);

    if (ready == 0) {
        return XX_NET_ERROR_TIMEOUT;
    }

    if (ready < 0) {
        return XX_NET_ERROR_CONNECT;
    }

    fd = accept(listener->fd, NULL, NULL);

    if (fd == XX_NET_BAD_FD) {
        return xx_net_would_block(xx_net_last_error()) ? XX_NET_ERROR_TIMEOUT : XX_NET_ERROR_CONNECT;
    }

    if (!xx_net_startup()) {
        xx_net_close_fd(fd);
        return XX_NET_ERROR_BACKEND;
    }

    if (!xx_net_set_nonblocking(fd)) {
        xx_net_close_fd(fd);
        xx_net_cleanup();
        return XX_NET_ERROR_CONNECT;
    }

    xx_net_configure(fd);
    *socket_out = xx_net_wrap(fd);

    if (!*socket_out) {
        xx_net_close_fd(fd);
        xx_net_cleanup();
        return XX_NET_ERROR_NO_MEMORY;
    }

    return XX_NET_OK;
}

uint16_t xx_net_socket_local_port(const xx_net_socket_t *socket)
{
    struct sockaddr_storage address;
    socklen_t length = sizeof(address);

    if (!socket || (getsockname(socket->fd, (struct sockaddr *)&address, &length) != 0)) {
        return 0;
    }

    if (address.ss_family == AF_INET) {
        return ntohs(((const struct sockaddr_in *)&address)->sin_port);
    }

    if (address.ss_family == AF_INET6) {
        return ntohs(((const struct sockaddr_in6 *)&address)->sin6_port);
    }

    return 0;
}

xx_net_status_t xx_net_socket_send_all_cancellable(xx_net_socket_t *socket, const void *data, size_t size, uint32_t timeout_ms, const xx_pd_struct *pd)
{
    const char *bytes = (const char *)data;
    long long deadline = -1;

    if (!socket || (!data && size)) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    while (size) {
        int chunk = (size > 0x40000000u) ? 0x40000000 : (int)size;
        uint32_t wait = timeout_ms;
        int ready;

        if (pd && xx_pd_is_stopped(pd)) {
            return XX_NET_ERROR_CANCELLED;
        }

#if defined(_WIN32)
        int sent = send(socket->fd, bytes, chunk, 0);
#else
        ssize_t sent = send(socket->fd, bytes, (size_t)chunk, MSG_NOSIGNAL);
#endif

        if (sent > 0) {
            bytes += sent;
            size -= (size_t)sent;
            deadline = -1;
            continue;
        }

        if (sent < 0) {
            int error = xx_net_last_error();

            if (xx_net_interrupted(error)) {
                continue;
            }

            if (!xx_net_would_block(error)) {
                return XX_NET_ERROR_SEND;
            }
        }

        if (pd) {
            wait = XX_NET_CANCEL_POLL_MS;
            if (timeout_ms != XX_NET_WAIT_INFINITE) {
                long long now = xx_rt_clock_ms();

                if (deadline < 0) {
                    deadline = now + timeout_ms;
                }
                if (now >= deadline) {
                    return XX_NET_ERROR_TIMEOUT;
                }
                if (deadline - now < wait) {
                    wait = (uint32_t)(deadline - now);
                }
            }
        }

        ready = xx_net_wait_fd(socket->fd, true, wait);
        if (ready < 0) {
            return XX_NET_ERROR_SEND;
        }
        if (!ready && !pd) {
            return XX_NET_ERROR_TIMEOUT;
        }
    }

    return XX_NET_OK;
}

xx_net_status_t xx_net_socket_send_all(xx_net_socket_t *socket, const void *data, size_t size, uint32_t timeout_ms)
{
    return xx_net_socket_send_all_cancellable(socket, data, size, timeout_ms, NULL);
}

xx_net_status_t xx_net_socket_recv(xx_net_socket_t *socket, void *buffer, size_t size, uint32_t timeout_ms, size_t *received)
{
    if (received) {
        *received = 0;
    }

    if (!socket || !buffer || !received) {
        return XX_NET_ERROR_INVALID_ARGUMENT;
    }

    for (;;) {
        int chunk = (size > 0x40000000u) ? 0x40000000 : (int)size;
#if defined(_WIN32)
        int got = recv(socket->fd, (char *)buffer, chunk, 0);
#else
        ssize_t got = recv(socket->fd, buffer, (size_t)chunk, 0);
#endif

        if (got >= 0) {
            *received = (size_t)got;
            return XX_NET_OK;
        }

        {
            int error = xx_net_last_error();

            if (xx_net_interrupted(error)) {
                continue;
            }

            if (!xx_net_would_block(error)) {
                return XX_NET_ERROR_RECEIVE;
            }
        }

        switch (xx_net_wait_fd(socket->fd, false, timeout_ms)) {
            case 0: return XX_NET_ERROR_TIMEOUT;
            case 1: break;
            default: return XX_NET_ERROR_RECEIVE;
        }
    }
}

void xx_net_socket_shutdown_write(xx_net_socket_t *socket)
{
    if (socket) {
#if defined(_WIN32)
        shutdown(socket->fd, SD_SEND);
#else
        shutdown(socket->fd, SHUT_WR);
#endif
    }
}

void xx_net_socket_close(xx_net_socket_t *socket)
{
    if (socket) {
        xx_net_close_fd(socket->fd);
        xx_mem_free(socket);
        xx_net_cleanup();
    }
}

void xx_net_sleep_ms(uint32_t milliseconds)
{
#if defined(_WIN32)
    Sleep(milliseconds);
#else
    struct timespec request;

    request.tv_sec = (time_t)(milliseconds / 1000u);
    request.tv_nsec = (long)(milliseconds % 1000u) * 1000000L;

    while ((nanosleep(&request, &request) != 0) && (errno == EINTR)) {
    }
#endif
}

bool xx_net_wait_ms(uint32_t milliseconds, const xx_pd_struct *pd)
{
    long long deadline = xx_rt_clock_ms() + milliseconds;

    for (;;) {
        long long left;

        if (xx_pd_is_stopped(pd)) {
            return false;
        }

        left = deadline - xx_rt_clock_ms();

        if (left <= 0) {
            return true;
        }

        xx_net_sleep_ms((left > 50) ? 50u : (uint32_t)left);
    }
}
