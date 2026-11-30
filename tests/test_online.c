/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/* Real HTTPS on every TLS-capable backend. Needs internet access; only
 * registered with -DXXNETLIB_ONLINE_TESTS=ON. */

#include "xx_net_check.h"
#include "xxnetlib/xxnetlib.h"

static void check_backend(xx_net_backend_t backend)
{
    xx_net_request_t request;
    xx_net_response_t response;
    xx_net_status_t status;

    printf("backend %s\n", xx_net_backend_name(backend));
    xx_net_request_init(&request);
    xx_net_response_init(&response);

    xx_net_request_setup(&request, "GET", "https://www.example.com/");
    request.backend = backend;
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 200);
    XX_CHECK(response.body.data && strstr(response.body.data, "Example Domain") != NULL);

    /* GitHub insists on a User-Agent, which the library always sends. */
    xx_net_request_setup(&request, "GET", "https://api.github.com/zen");
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_OK);
    XX_CHECK_INT(response.status_code, 200);
    XX_CHECK(response.body.size > 0);

    /* An http:// URL that redirects to https://. */
    xx_net_request_setup(&request, "GET", "http://github.com/");
    XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_OK);
    XX_CHECK(response.redirect_count >= 1);
    XX_CHECK(response.url && strncmp(response.url, "https://", 8) == 0);

    /* Certificate verification. */
    xx_net_request_setup(&request, "GET", "https://expired.badssl.com/");
    status = xx_net_http_perform(&request, &response);

    if ((status == XX_NET_ERROR_RESOLVE) || (status == XX_NET_ERROR_CONNECT) || (status == XX_NET_ERROR_TIMEOUT)) {
        printf("  badssl.com unreachable (%s), certificate checks skipped\n", xx_net_status_string(status));
    } else {
        XX_CHECK_INT(status, XX_NET_ERROR_TLS);
        printf("  expired certificate: %s\n", response.error_message);

        request.verify_tls = false;
        XX_CHECK_INT(xx_net_http_perform(&request, &response), XX_NET_OK);
        XX_CHECK_INT(response.status_code, 200);
    }

    xx_net_response_free(&response);
    xx_net_request_free(&request);
}

int main(void)
{
    static const xx_net_backend_t backends[] = {XX_NET_BACKEND_WINHTTP, XX_NET_BACKEND_CURL};

    for (size_t i = 0; i < sizeof(backends) / sizeof(backends[0]); i++) {
        if (xx_net_backend_available(backends[i])) {
            check_backend(backends[i]);
        }
    }

    return XX_CHECK_RESULT();
}
