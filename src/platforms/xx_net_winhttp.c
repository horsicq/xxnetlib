/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/*
 * Windows backend on WinHTTP: TLS from the system (SChannel and the Windows
 * certificate store), proxies from the user's settings including PAC. Used
 * synchronously, one session per exchange, so exchanges on different threads
 * share nothing. WinHTTP's own redirect handling is switched off; the core
 * follows redirects so that credential stripping is the same everywhere.
 */

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winhttp.h>

#include "../xx_net_internal.h"

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#endif

static bool xx_net_winhttp_available(void)
{
    return true;
}

static wchar_t *xx_net_winhttp_wide(const char *text)
{
    int size;
    wchar_t *result;

    if (!text) {
        return NULL;
    }

    size = MultiByteToWideChar(CP_UTF8, 0, text, -1, NULL, 0);

    if (size <= 0) {
        return NULL;
    }

    result = (wchar_t *)xx_mem_alloc((size_t)size * sizeof(wchar_t));

    if (result && (MultiByteToWideChar(CP_UTF8, 0, text, -1, result, size) <= 0)) {
        xx_mem_free(result);
        result = NULL;
    }

    return result;
}

static char *xx_net_winhttp_narrow(const wchar_t *text, int length)
{
    int size;
    char *result;

    if (!text) {
        return NULL;
    }

    size = WideCharToMultiByte(CP_UTF8, 0, text, length, NULL, 0, NULL, NULL);

    if (size < 0) {
        return NULL;
    }

    result = (char *)xx_mem_alloc((size_t)size + 1);

    if (result) {
        if (size) {
            WideCharToMultiByte(CP_UTF8, 0, text, length, result, size, NULL, NULL);
        }

        result[size] = '\0';
    }

    return result;
}

static xx_net_status_t xx_net_winhttp_map(DWORD error)
{
    switch (error) {
        case ERROR_WINHTTP_TIMEOUT: return XX_NET_ERROR_TIMEOUT;
        case ERROR_WINHTTP_NAME_NOT_RESOLVED: return XX_NET_ERROR_RESOLVE;
        case ERROR_WINHTTP_CANNOT_CONNECT: return XX_NET_ERROR_CONNECT;
        case ERROR_WINHTTP_CONNECTION_ERROR: return XX_NET_ERROR_RECEIVE;
        case ERROR_WINHTTP_OPERATION_CANCELLED: return XX_NET_ERROR_CANCELLED;
        case ERROR_WINHTTP_INVALID_URL:
        case ERROR_WINHTTP_UNRECOGNIZED_SCHEME: return XX_NET_ERROR_INVALID_URL;
        case ERROR_WINHTTP_INVALID_SERVER_RESPONSE:
        case ERROR_WINHTTP_HEADER_NOT_FOUND: return XX_NET_ERROR_PROTOCOL;
        case ERROR_WINHTTP_SECURE_FAILURE:
        case ERROR_WINHTTP_SECURE_CERT_DATE_INVALID:
        case ERROR_WINHTTP_SECURE_CERT_CN_INVALID:
        case ERROR_WINHTTP_SECURE_INVALID_CA:
        case ERROR_WINHTTP_SECURE_CERT_REV_FAILED:
        case ERROR_WINHTTP_SECURE_CHANNEL_ERROR:
        case ERROR_WINHTTP_SECURE_INVALID_CERT:
        case ERROR_WINHTTP_SECURE_CERT_REVOKED:
        case ERROR_WINHTTP_SECURE_CERT_WRONG_USAGE:
        case ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED: return XX_NET_ERROR_TLS;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY: return XX_NET_ERROR_NO_MEMORY;
        default: return XX_NET_ERROR_BACKEND;
    }
}

/* Record GetLastError() of a failed WinHTTP call. */
static xx_net_status_t xx_net_winhttp_fail(xx_net_transfer_t *transfer, const char *what)
{
    DWORD error = GetLastError();
    wchar_t *text = NULL;
    char *message = NULL;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    HMODULE module = GetModuleHandleW(L"winhttp.dll");
    xx_net_status_t status = xx_net_winhttp_map(error);

    /* English first so logs read the same everywhere; fall back to the UI language. */
    if (!FormatMessageW(flags, module, error, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), (LPWSTR)&text, 0, NULL)) {
        FormatMessageW(flags, module, error, 0, (LPWSTR)&text, 0, NULL);
    }

    if (text) {
        message = xx_net_winhttp_narrow(text, -1);
        LocalFree(text);
    }

    if (message) {
        size_t size = xx_str_len(message);

        while (size && ((message[size - 1] == '\r') || (message[size - 1] == '\n') || (message[size - 1] == ' ') || (message[size - 1] == '.'))) {
            message[--size] = '\0';
        }
    }

    status = xx_net_transfer_fail(transfer, status, "%s: WinHTTP error %lu%s%s", what, (unsigned long)error, message ? ": " : "", message ? message : "");
    xx_mem_free(message);

    return status;
}

static DWORD xx_net_winhttp_timeout(uint32_t timeout_ms)
{
    /* WinHTTP waits forever for -1; xxnetlib uses 0 for that. It also counts
     * in whole seconds: measured, 300 and 600 ms never expired at all while
     * 1000 ms did, so anything shorter is raised to one second rather than
     * silently becoming no timeout. */
    if (!timeout_ms) {
        return (DWORD)-1;
    }

    return (timeout_ms < 1000u) ? 1000u : (DWORD)timeout_ms;
}

static HINTERNET xx_net_winhttp_open(const xx_net_exchange_t *exchange, const wchar_t *agent)
{
    HINTERNET session = NULL;

    if (exchange->proxy_mode == XX_NET_PROXY_NONE) {
        session = WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    } else if ((exchange->proxy_mode == XX_NET_PROXY_URL) && exchange->proxy) {
        char *name = xx_net_url_authority(exchange->proxy);
        wchar_t *wide = xx_net_winhttp_wide(name);

        if (wide) {
            session = WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_NAMED_PROXY, wide, WINHTTP_NO_PROXY_BYPASS, 0);
        }

        xx_mem_free(wide);
        xx_mem_free(name);
    } else {
        /* Automatic proxy (Windows 8.1+) honours the same IE/PAC settings
         * as a browser; older systems fall back to the WinHTTP default. */
        session = WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);

        if (!session) {
            session = WinHttpOpen(agent, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        }
    }

    if (session) {
        DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
#if defined(WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3)
        DWORD modern = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;

        /* Windows 7 and 8 default to TLS 1.0 in WinHTTP; ask for 1.2+ and
         * keep the system default if the request is refused. */
        if (!WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &modern, sizeof(modern)))
#endif
        {
            WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
        }

        WinHttpSetTimeouts(session, (int)xx_net_winhttp_timeout(exchange->connect_timeout_ms), (int)xx_net_winhttp_timeout(exchange->connect_timeout_ms),
                           (int)xx_net_winhttp_timeout(exchange->timeout_ms), (int)xx_net_winhttp_timeout(exchange->timeout_ms));
    }

    return session;
}

/* All request fields but User-Agent (passed to WinHttpOpen) as one block. */
static wchar_t *xx_net_winhttp_headers(const xx_net_exchange_t *exchange, bool explicit_length)
{
    xx_buf_t buf;
    char *text;
    wchar_t *wide;

    xx_buf_init(&buf);

    for (size_t i = 0; i < xx_net_headers_count(exchange->headers); i++) {
        const xx_net_header_t *header = xx_net_headers_at(exchange->headers, i);

        if (xx_str_iequals(header->name, "User-Agent")) {
            continue;
        }

        xx_buf_appendf(&buf, "%s: %s\r\n", header->name, header->value);
    }

    if (explicit_length) {
        xx_buf_appendf(&buf, "Content-Length: %llu\r\n", (unsigned long long)exchange->body_size);
    }

    text = xx_buf_detach(&buf, NULL);
    wide = xx_net_winhttp_wide(text);
    xx_mem_free(text);

    return wide;
}

/*
 * Synchronous WinHTTP calls cannot be interrupted, and WinHTTP's own timers
 * are coarse: measured on Windows 11, a 1 s receive timeout expired anywhere
 * between 1.7 s and not at all within 2.5 s. A watchdog thread therefore
 * enforces the timeout and the stop request itself by closing the request
 * handle, which makes the blocked call fail at once.
 *
 * The handle is only ever closed while the exchange thread is inside a call
 * (in_call), and the exchange thread checks under the same lock before every
 * call, so it never touches a handle value that has been closed and possibly
 * reused by somebody else.
 */
typedef struct xx_net_winhttp_guard_s {
    SRWLOCK lock;
    HINTERNET request;
    bool in_call;
    ULONGLONG deadline;  /* GetTickCount64() limit of the current call, 0 = none. */
    uint32_t timeout_ms; /* Inactivity budget, re-armed by progress notifications. */
    uint32_t armed_ms;   /* The budget the current deadline was set from, for messages. */
    xx_net_status_t fired;
    volatile LONG done;
    const xx_pd_struct *pd;
    HANDLE thread;
} xx_net_winhttp_guard_t;

/*
 * WinHttpSendRequest() on a synchronous handle does not return when the
 * request is sent: measured on Windows 11, it returns once the response has
 * arrived, and WinHttpReceiveResponse() then completes at once. The call is
 * therefore started with the connect budget and switched to the inactivity
 * budget when WinHTTP reports the connection and the sent request; these
 * notifications are delivered synchronously on the calling thread.
 */
static void CALLBACK xx_net_winhttp_status(HINTERNET handle, DWORD_PTR context, DWORD status, LPVOID information, DWORD information_size)
{
    xx_net_winhttp_guard_t *guard = (xx_net_winhttp_guard_t *)context;

    (void)handle;
    (void)information;
    (void)information_size;

    if (!guard || ((status != WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER) && (status != WINHTTP_CALLBACK_STATUS_REQUEST_SENT))) {
        return;
    }

    AcquireSRWLockExclusive(&guard->lock);

    if (guard->in_call) {
        guard->deadline = guard->timeout_ms ? (GetTickCount64() + guard->timeout_ms) : 0;
        guard->armed_ms = guard->timeout_ms;
    }

    ReleaseSRWLockExclusive(&guard->lock);
}

static DWORD WINAPI xx_net_winhttp_watchdog(LPVOID parameter)
{
    xx_net_winhttp_guard_t *guard = (xx_net_winhttp_guard_t *)parameter;

    while (!InterlockedCompareExchange(&guard->done, 0, 0)) {
        HINTERNET victim = NULL;

        AcquireSRWLockExclusive(&guard->lock);

        if (guard->in_call && (guard->fired == XX_NET_OK)) {
            if (xx_pd_is_stopped(guard->pd)) {
                guard->fired = XX_NET_ERROR_CANCELLED;
            } else if (guard->deadline && (GetTickCount64() >= guard->deadline)) {
                guard->fired = XX_NET_ERROR_TIMEOUT;
            }

            if (guard->fired != XX_NET_OK) {
                victim = guard->request;
                guard->request = NULL;
            }
        }

        ReleaseSRWLockExclusive(&guard->lock);

        if (victim) {
            WinHttpCloseHandle(victim);
            break;
        }

        Sleep(20);
    }

    return 0;
}

/* Start a blocking call allowed to take @p timeout_ms (0 = no limit). */
static bool xx_net_winhttp_enter(xx_net_winhttp_guard_t *guard, uint32_t timeout_ms)
{
    bool ok;

    AcquireSRWLockExclusive(&guard->lock);
    ok = (guard->fired == XX_NET_OK) && guard->request;

    if (ok) {
        guard->in_call = true;
        guard->deadline = timeout_ms ? (GetTickCount64() + timeout_ms) : 0;
        guard->armed_ms = timeout_ms;
    }

    ReleaseSRWLockExclusive(&guard->lock);

    return ok;
}

/* End the call; true when the watchdog did not interrupt it. */
static bool xx_net_winhttp_leave(xx_net_winhttp_guard_t *guard)
{
    bool ok;

    AcquireSRWLockExclusive(&guard->lock);
    guard->in_call = false;
    ok = guard->fired == XX_NET_OK;
    ReleaseSRWLockExclusive(&guard->lock);

    return ok;
}

/* Report why the watchdog stopped the exchange. */
static xx_net_status_t xx_net_winhttp_interrupted(xx_net_winhttp_guard_t *guard, xx_net_transfer_t *transfer)
{
    xx_net_status_t fired;
    uint32_t timeout_ms;

    AcquireSRWLockExclusive(&guard->lock);
    fired = guard->fired;
    timeout_ms = guard->armed_ms;
    ReleaseSRWLockExclusive(&guard->lock);

    if ((fired == XX_NET_ERROR_CANCELLED) && xx_net_transfer_cancelled(transfer)) {
        return xx_net_transfer_abort_status(transfer);
    }

    if (fired == XX_NET_ERROR_TIMEOUT) {
        return xx_net_transfer_fail(transfer, XX_NET_ERROR_TIMEOUT, "No progress from the server for %u ms", (unsigned)timeout_ms);
    }

    return xx_net_transfer_fail(transfer, XX_NET_ERROR_CANCELLED, "Cancelled");
}

static xx_net_status_t xx_net_winhttp_send(const xx_net_exchange_t *exchange, xx_net_transfer_t *transfer, xx_net_winhttp_guard_t *guard)
{
    /* dwTotalLength is 32-bit: a larger body declares its own length. */
    bool explicit_length = exchange->has_body && (exchange->body_size > 0xFFFFFFFEull);
    DWORD total = exchange->has_body ? (explicit_length ? WINHTTP_IGNORE_REQUEST_TOTAL_LENGTH : (DWORD)exchange->body_size) : 0;
    wchar_t *headers = xx_net_winhttp_headers(exchange, explicit_length);
    HINTERNET request = guard->request;
    /* Until the connection stands; the status callback then re-arms it. */
    uint32_t send_timeout = exchange->connect_timeout_ms;
    uint8_t *buffer;
    uint64_t sent = 0;
    BOOL ok;

    if (!headers) {
        return XX_NET_ERROR_NO_MEMORY;
    }

    ok = !headers[0] || WinHttpAddRequestHeaders(request, headers, (DWORD)-1L, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
    xx_mem_free(headers);

    if (!ok) {
        return xx_net_winhttp_fail(transfer, "Adding request headers failed");
    }

    /* Resolving, connecting, the TLS handshake and the request header. */
    if (!xx_net_winhttp_enter(guard, send_timeout)) {
        return xx_net_winhttp_interrupted(guard, transfer);
    }

    ok = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, total, (DWORD_PTR)guard);

    if (!xx_net_winhttp_leave(guard)) {
        return xx_net_winhttp_interrupted(guard, transfer);
    }

    if (!ok) {
        return xx_net_winhttp_fail(transfer, "Sending the request failed");
    }

    if (!exchange->body_size) {
        return XX_NET_OK;
    }

    buffer = (uint8_t *)xx_mem_alloc(XX_NET_IO_CHUNK);

    if (!buffer) {
        return XX_NET_ERROR_NO_MEMORY;
    }

    while (sent < exchange->body_size) {
        size_t read = 0;
        DWORD written = 0;
        xx_net_status_t status = XX_NET_OK;

        if (!xx_net_transfer_read_body(transfer, buffer, XX_NET_IO_CHUNK, &read)) {
            status = xx_net_transfer_abort_status(transfer);
        } else if (!read) {
            status = xx_net_transfer_fail(transfer, XX_NET_ERROR_IO, "The request body ended early");
        } else if (!xx_net_winhttp_enter(guard, exchange->timeout_ms)) {
            status = xx_net_winhttp_interrupted(guard, transfer);
        } else {
            ok = WinHttpWriteData(request, buffer, (DWORD)read, &written);

            if (!xx_net_winhttp_leave(guard)) {
                status = xx_net_winhttp_interrupted(guard, transfer);
            } else if (!ok || (written != (DWORD)read)) {
                status = xx_net_winhttp_fail(transfer, "Sending the request body failed");
            } else {
                sent += read;

                if (!xx_net_transfer_upload_progress(transfer, sent)) {
                    status = xx_net_transfer_abort_status(transfer);
                }
            }
        }

        if (status != XX_NET_OK) {
            xx_mem_free(buffer);
            return status;
        }
    }

    xx_mem_free(buffer);

    return XX_NET_OK;
}

static xx_net_status_t xx_net_winhttp_receive(const xx_net_exchange_t *exchange, xx_net_transfer_t *transfer, xx_net_winhttp_guard_t *guard)
{
    HINTERNET request = guard->request;
    DWORD code = 0;
    DWORD size = sizeof(code);
    DWORD length = 0;
    wchar_t *raw = NULL;
    char *block = NULL;
    const char *reason = NULL;
    size_t reason_size = 0;
    uint8_t *buffer;
    BOOL ok;

    if (!xx_net_winhttp_enter(guard, exchange->timeout_ms)) {
        return xx_net_winhttp_interrupted(guard, transfer);
    }

    ok = WinHttpReceiveResponse(request, NULL);

    if (!xx_net_winhttp_leave(guard)) {
        return xx_net_winhttp_interrupted(guard, transfer);
    }

    if (!ok) {
        return xx_net_winhttp_fail(transfer, "Receiving the response failed");
    }

    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &size, WINHTTP_NO_HEADER_INDEX)) {
        return xx_net_winhttp_fail(transfer, "Reading the status code failed");
    }

    WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, WINHTTP_NO_OUTPUT_BUFFER, &length, WINHTTP_NO_HEADER_INDEX);

    if (length) {
        raw = (wchar_t *)xx_mem_alloc(length + sizeof(wchar_t));

        if (raw && WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, raw, &length, WINHTTP_NO_HEADER_INDEX)) {
            block = xx_net_winhttp_narrow(raw, (int)(length / sizeof(wchar_t)));
        }

        xx_mem_free(raw);
    }

    if (!block) {
        return XX_NET_ERROR_NO_MEMORY;
    }

    /* "HTTP/1.1 200 OK": the reason follows the second space. */
    {
        const char *space = xx_str_chr(block, ' ');

        if (space) {
            space = xx_str_chr(space + 1, ' ');
        }

        if (space) {
            const char *end = space + 1;

            while (*end && (*end != '\r') && (*end != '\n')) {
                end++;
            }

            reason = space + 1;
            reason_size = (size_t)(end - reason);
        }
    }

    if (!xx_net_transfer_status(transfer, (int)code, reason, reason_size) || !xx_net_transfer_header_block(transfer, block, xx_str_len(block)) ||
        !xx_net_transfer_headers_done(transfer)) {
        xx_mem_free(block);
        return xx_net_transfer_abort_status(transfer);
    }

    xx_mem_free(block);

    if (!xx_net_response_has_body(exchange->is_head, (int)code)) {
        return XX_NET_OK;
    }

    buffer = (uint8_t *)xx_mem_alloc(XX_NET_IO_CHUNK);

    if (!buffer) {
        return XX_NET_ERROR_NO_MEMORY;
    }

    for (;;) {
        DWORD read = 0;
        xx_net_status_t status = XX_NET_OK;

        if (!xx_net_winhttp_enter(guard, exchange->timeout_ms)) {
            status = xx_net_winhttp_interrupted(guard, transfer);
        } else {
            ok = WinHttpReadData(request, buffer, XX_NET_IO_CHUNK, &read);

            if (!xx_net_winhttp_leave(guard)) {
                status = xx_net_winhttp_interrupted(guard, transfer);
            } else if (!ok) {
                status = xx_net_winhttp_fail(transfer, "Reading the response body failed");
            } else if (read && !xx_net_transfer_body(transfer, buffer, read)) {
                status = xx_net_transfer_abort_status(transfer);
            }
        }

        if ((status != XX_NET_OK) || !read) {
            xx_mem_free(buffer);
            return status;
        }
    }
}

static xx_net_status_t xx_net_winhttp_exchange(const xx_net_exchange_t *exchange, xx_net_transfer_t *transfer)
{
    const char *agent_text = xx_net_headers_get(exchange->headers, "User-Agent");
    wchar_t *agent = xx_net_winhttp_wide(agent_text ? agent_text : "");
    wchar_t *host = xx_net_winhttp_wide(exchange->url->host);
    wchar_t *method = xx_net_winhttp_wide(exchange->method);
    wchar_t *target = xx_net_winhttp_wide(exchange->request_target);
    HINTERNET session = NULL;
    HINTERNET connection = NULL;
    xx_net_winhttp_guard_t guard;
    xx_net_status_t status = XX_NET_OK;
    bool secure = xx_net_url_is_secure(exchange->url);

    xx_mem_zero(&guard, sizeof(guard));
    InitializeSRWLock(&guard.lock);
    guard.pd = xx_net_transfer_pd(transfer);

    if (!agent || !host || !method || !target) {
        status = XX_NET_ERROR_NO_MEMORY;
    }

    if (status == XX_NET_OK) {
        session = xx_net_winhttp_open(exchange, agent);

        if (!session) {
            status = xx_net_winhttp_fail(transfer, "Opening a WinHTTP session failed");
        }
    }

    if (status == XX_NET_OK) {
        connection = WinHttpConnect(session, host, (INTERNET_PORT)exchange->url->port, 0);

        if (!connection) {
            status = xx_net_winhttp_fail(transfer, "Connecting failed");
        }
    }

    if (status == XX_NET_OK) {
        guard.request = WinHttpOpenRequest(connection, method, target, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, secure ? WINHTTP_FLAG_SECURE : 0);

        if (!guard.request) {
            status = xx_net_winhttp_fail(transfer, "Opening the request failed");
        }
    }

    if (status == XX_NET_OK) {
        DWORD features = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
        DWORD response_timeout = xx_net_winhttp_timeout(exchange->timeout_ms);

        WinHttpSetOption(guard.request, WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof(features));
        /* WinHttpSetTimeouts does not cover the wait for the response
         * header, which has its own 90 s default. */
        WinHttpSetOption(guard.request, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, &response_timeout, sizeof(response_timeout));

        if (secure && !exchange->verify_tls) {
            DWORD flags =
                SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;

            WinHttpSetOption(guard.request, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
        }

        WinHttpSetStatusCallback(guard.request, xx_net_winhttp_status, WINHTTP_CALLBACK_FLAG_CONNECT_TO_SERVER | WINHTTP_CALLBACK_FLAG_SEND_REQUEST, 0);
        guard.timeout_ms = exchange->timeout_ms;

        /* Without the thread the exchange still works, bounded only by
         * WinHTTP's own timeouts. */
        guard.thread = CreateThread(NULL, 0, xx_net_winhttp_watchdog, &guard, 0, NULL);
        status = xx_net_winhttp_send(exchange, transfer, &guard);
    }

    if (status == XX_NET_OK) {
        status = xx_net_winhttp_receive(exchange, transfer, &guard);
    }

    if (guard.thread) {
        InterlockedExchange(&guard.done, 1);
        WaitForSingleObject(guard.thread, INFINITE);
        CloseHandle(guard.thread);
    }

    if (guard.request) WinHttpCloseHandle(guard.request);
    if (connection) WinHttpCloseHandle(connection);
    if (session) WinHttpCloseHandle(session);

    xx_mem_free(agent);
    xx_mem_free(host);
    xx_mem_free(method);
    xx_mem_free(target);

    return status;
}

const xx_net_backend_ops_t xx_net_backend_winhttp = {XX_NET_BACKEND_WINHTTP, "winhttp", xx_net_winhttp_available, xx_net_winhttp_exchange};

#endif /* _WIN32 */
