/* Minimal test framework: counts checks, prints failures, exit code = failures. */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>

static unsigned long g_checks;
static unsigned long g_failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failures++;                                                              \
            printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond);            \
        }                                                                              \
    } while (0)

#define CHECK_EQ(a, b)                                                                 \
    do {                                                                               \
        const unsigned long va_ = (unsigned long)(a);                                  \
        const unsigned long vb_ = (unsigned long)(b);                                  \
        g_checks++;                                                                    \
        if (va_ != vb_) {                                                              \
            g_failures++;                                                              \
            printf("%s:%d: %s == %s failed (0x%lX != 0x%lX)\n", __FILE__, __LINE__, #a, #b, va_, vb_); \
        }                                                                              \
    } while (0)

#define RUN(test)                                                                      \
    do {                                                                               \
        const unsigned long before_ = g_failures;                                      \
        test();                                                                        \
        printf("%-48s %s\n", #test, (g_failures == before_) ? "ok" : "FAILED");        \
    } while (0)

#define TEST_EXIT()                                                                    \
    do {                                                                               \
        printf("%lu checks, %lu failures\n", g_checks, g_failures);                    \
        return (g_failures == 0u) ? 0 : 1;                                             \
    } while (0)

#endif /* TEST_UTIL_H */
