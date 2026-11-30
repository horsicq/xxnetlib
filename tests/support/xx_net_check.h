/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 */

/* Minimal assertion macros shared by the xxnetlib, xxvirustotal and xxgithub
 * test programs. A failed check prints its location and the test continues,
 * so one run reports every failure; main() returns XX_CHECK_RESULT(). */

#ifndef XXNETLIB_XX_NET_CHECK_H
#define XXNETLIB_XX_NET_CHECK_H

#include <stdio.h>
#include <string.h>

static int g_xx_check_failures = 0;
static int g_xx_check_count = 0;

#define XX_CHECK(condition)                                                               \
    do {                                                                                  \
        g_xx_check_count++;                                                               \
        if (!(condition)) {                                                               \
            g_xx_check_failures++;                                                        \
            fprintf(stderr, "%s:%d: CHECK FAILED: %s\n", __FILE__, __LINE__, #condition); \
        }                                                                                 \
    } while (0)

#define XX_CHECK_INT(actual, expected)                                                                                                \
    do {                                                                                                                              \
        long long xx_check_a = (long long)(actual);                                                                                   \
        long long xx_check_e = (long long)(expected);                                                                                 \
        g_xx_check_count++;                                                                                                           \
        if (xx_check_a != xx_check_e) {                                                                                               \
            g_xx_check_failures++;                                                                                                    \
            fprintf(stderr, "%s:%d: CHECK FAILED: %s == %lld, expected %lld\n", __FILE__, __LINE__, #actual, xx_check_a, xx_check_e); \
        }                                                                                                                             \
    } while (0)

#define XX_CHECK_STR(actual, expected)                                                                                                               \
    do {                                                                                                                                             \
        const char *xx_check_a = (actual);                                                                                                           \
        const char *xx_check_e = (expected);                                                                                                         \
        g_xx_check_count++;                                                                                                                          \
        if (!xx_check_a || !xx_check_e || strcmp(xx_check_a, xx_check_e) != 0) {                                                                     \
            g_xx_check_failures++;                                                                                                                   \
            fprintf(stderr, "%s:%d: CHECK FAILED: %s == \"%s\", expected \"%s\"\n", __FILE__, __LINE__, #actual, xx_check_a ? xx_check_a : "(null)", \
                    xx_check_e ? xx_check_e : "(null)");                                                                                             \
        }                                                                                                                                            \
    } while (0)

#define XX_CHECK_RESULT() (printf("%d checks, %d failed\n", g_xx_check_count, g_xx_check_failures), g_xx_check_failures ? 1 : 0)

#endif /* XXNETLIB_XX_NET_CHECK_H */
