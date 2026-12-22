/*
 * What scripts/model_check.py's programs share.  Each of them has a model's
 * own source in it, included whole, so that its static functions are in reach,
 * and says a line for each check: "ok" or "no", and what was checked.
 *
 * Copyright (c) 2026, Kara Zajac
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef MODEL_CHECK_H
#define MODEL_CHECK_H

extern int64_t check_now;       /* the virtual clock, for the models to read */

static inline void check(bool ok, const char *what)
{
    printf("%s %s\n", ok ? "ok" : "no", what);
    fflush(stdout);             /* (a memory error ends the program) */
}

/* numbers that look random and are the same in every run (xorshift64*) */
static inline uint32_t check_random(void)
{
    static uint64_t x = 0x9E3779B97F4A7C15ull;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    return (x * 0x2545F4914F6CDD1Dull) >> 32;
}

#endif
