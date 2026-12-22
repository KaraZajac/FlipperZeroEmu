/*
 * The T5577 (qemu/hw/arm/flipper/t5577.c): every configuration of its block 0
 * that says how it modulates.  See scripts/model_check.py.
 *
 * Copyright (c) 2026, Kara Zajac
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "t5577.c"
#include "model_check.h"

#define EDGES 65536

/* FSK the long way: the field clock by field clock, a cycle of the frequency
 * that the bit at its start asks for.  A bit ends after `rate` clocks, the
 * clock at its very end still its own (as fsk_osc has it). */
static bool fsk_as_expected(const T5577 *t, const int32_t *dur, int n)
{
    static const int f[4][2] = { { 5, 8 }, { 10, 8 }, { 8, 5 }, { 8, 10 } };
    uint32_t cfg = t->blk[0];
    int kind = ((cfg >> 12) & 0x1F) - 4, rate = t5577_rate(cfg);
    int nb = ((cfg >> 5) & 7) * 32, at = 0;
    int64_t clock;

    /* the frame loops, from a start that the model picks: the edges have to
     * be those of a whole number of cycles from some bit's start on */
    if (n < 2 || !nb) {
        return false;
    }
    for (int from = 0; from < nb * rate; from++) {
        clock = from;
        for (at = 0; at < n; at++) {
            int bit = (MAX(clock - 1, 0) / rate) % nb;
            bool one = (t->blk[1 + bit / 32] >> (31 - bit % 32)) & 1;
            int p = f[kind][one];

            if (dur[at] != ((at & 1) ? -8 * (p - p / 2) : 8 * (p / 2))) {
                break;
            }
            clock += (at & 1) ? p : 0;
        }
        if (at == n) {
            return true;
        }
    }
    return false;
}

int main(void)
{
    static const uint32_t data[3] = { 0, 0xFFFFFFFF, 0xA5C30F96 };
    int32_t *dur = g_new0(int32_t, EDGES);
    int frames = 0, silent = 0, wrong = 0;
    bool psk;

    /* the X-mode has 64 rates, the basic mode 8; the last block 0, 1 and 7 */
    for (int x = 0; x < 2; x++) {
        for (int c = 0; c < 32 * (x ? 64 : 8) * 3 * 2; c++) {
            T5577 t = { 0 };
            int n, rest = c / 32;

            t.blk[0] = (c % 32) << 12 | (x ? 0x60020000 : 0) |
                       (rest % (x ? 64 : 8)) << 18;
            rest /= x ? 64 : 8;
            t.blk[0] |= (int[]){ 0, 1, 7 }[rest % 3] << 5;
            for (int i = 1; i < 8; i++) {
                t.blk[i] = data[rest / 3 ? 2 : i % 2];
            }
            n = t5577_frame(&t, dur, EDGES, &psk);
            frames += n > 0;
            silent += n <= 0;
        }
    }
    check(frames > 4000 && frames + silent == 13824,
          "every modulation, rate and number of blocks of a T5577 has its "
          "frame, or none, within the model's arrays");

    for (int kind = 4; kind < 8; kind++) {
        for (int rate = 0; rate < 8; rate++) {
            for (int d = 0; d < 3; d++) {
                T5577 t = { 0 };
                int n;

                t.blk[0] = kind << 12 | rate << 18 | 2 << 5;
                t.blk[1] = data[d];
                t.blk[2] = ~data[d] ^ 0x00FF00F0;
                n = t5577_frame(&t, dur, EDGES, &psk);
                wrong += !fsk_as_expected(&t, dur, n);
            }
        }
    }
    check(!wrong, "FSK at every rate, RF/8 with its cycles of RF/10 among "
          "them: the cycles are the ones that the bits ask for");
    return 0;
}
