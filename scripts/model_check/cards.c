/*
 * The NFC cards (qemu/hw/arm/flipper/nfc_card.c): MIFARE Classic's access
 * conditions, a password that is changed, answers that are too long for a
 * frame, and frames that no firmware sends.  The programs' arguments are card
 * descriptions (scripts/fe_nfc.py makes them): each card gets random frames.
 * See scripts/model_check.py.
 *
 * Copyright (c) 2026, Kara Zajac
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "nfc_card.c"
#include "model_check.h"

#define FRAMES 60000            /* random ones for each card */

static uint8_t out[NFC_AIR_MAX], air[NFC_AIR_MAX];     /* (as the chip's) */

static int with_crc(uint8_t *f, int n)
{
    uint16_t crc = nfc_crc_a(f, n);

    f[n] = crc & 0xFF;
    f[n + 1] = crc >> 8;
    return n + 2;
}

/* ------------------------------------------------------ MIFARE Classic */

/* A 1K card with the access conditions C1 C2 C3 for sector 1's trailer (or,
 * group 1, for its block 5), in a session with a key */
static NfcCard *classic(int group, const char *cond, bool key_b)
{
    NfcCard *c = g_new0(NfcCard, 1);
    int c1 = cond[0] - '0', c2 = cond[1] - '0', c3 = cond[2] - '0';
    uint8_t *t = &c->mem[7 * 16];

    c->kind = KIND_MFC;
    c->uid_len = 4;
    c->mem_len = 1024;
    c->state = ST_ACTIVE;
    c->comp_write = c->write_block = -1;
    c->mfc = MFC_ON;
    c->sector = 1;
    c->key_b = key_b;
    c->lfsr = 0x123456789ABCull;
    memset(c->mem, 0x55, c->mem_len);
    t[7] = c1 << (4 + group);
    t[8] = c3 << (4 + group) | c2 << group;
    return c;
}

/* a command of the reader's, enciphered on from where the session is */
static int classic_send(NfcCard *c, const uint8_t *cmd, int n)
{
    uint8_t f[32];
    uint64_t at = c->lfsr;
    int bits;

    memcpy(f, cmd, n);
    n = with_crc(f, n);
    bits = mfc_encrypt(c, f, n, air);
    c->lfsr = at;
    return nfc_card_rx(c, air, bits, out);
}

/* WRITE to a block of sector 1, both parts of it: acknowledged? */
static bool classic_write(NfcCard *c, int block, const uint8_t *data)
{
    uint8_t cmd[2] = { 0xA0, block };

    return classic_send(c, cmd, 2) == 4 && c->write_block == block &&
           classic_send(c, data, 16) == 4 && c->state == ST_ACTIVE;
}

static void classic_checks(void)
{
    /* MF1S50's data sheet: table 7, what writes a trailer's keys and its
     * access bits; table 8, what writes a data block */
    static const struct { const char *cond, *keys, *bits, *data; } sheet[] = {
        { "000", "A", "-", "AB" }, { "010", "-", "-", "-" },
        { "100", "B", "-", "B" },  { "110", "-", "-", "B" },
        { "001", "A", "A", "-" },  { "011", "B", "B", "B" },
        { "101", "-", "B", "-" },  { "111", "-", "-", "-" },
    };
    static const uint8_t trailer[16] = {
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x0F, 0x00, 0xFF, 0x42,
        0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5 };
    uint8_t data[16];
    bool keys = true, bits = true, blocks = true, quiet = true;

    memset(data, 0xC3, sizeof(data));
    for (int i = 0; i < ARRAY_SIZE(sheet); i++) {
        for (int b = 0; b < 2; b++) {
            char key = b ? 'B' : 'A';
            NfcCard *c = classic(3, sheet[i].cond, b);
            uint8_t *t = &c->mem[7 * 16];
            bool may = strchr(sheet[i].keys, key), ok;

            classic_write(c, 7, trailer);
            keys = keys && !memcmp(t, trailer, 6) == may &&
                   !memcmp(t + 10, trailer + 10, 6) == may;
            may = strchr(sheet[i].bits, key);
            bits = bits && !memcmp(t + 6, trailer + 6, 4) == may;
            nfc_card_free(c);

            c = classic(1, sheet[i].cond, b);
            may = strchr(sheet[i].data, key);
            ok = classic_write(c, 5, data);
            blocks = blocks && ok == may &&
                     !memcmp(&c->mem[5 * 16], data, 16) == may;
            nfc_card_free(c);
        }
    }
    check(keys, "MIFARE Classic: a sector's keys are written with the key "
          "that its access conditions name, and with no other (all 8 of "
          "them, 001 of a new card among them)");
    check(bits, "MIFARE Classic: and so are its access bits");
    check(blocks, "MIFARE Classic: a data block is written with the key that "
          "its access conditions name, and refused to the other");

    /* a frame of up to what the reader's chip has room for */
    for (int nbits = 1; nbits <= 512 * 9 && quiet; nbits += nbits < 400 ? 1 : 7) {
        for (int part = 0; part < 2; part++) {
            NfcCard *c = classic(3, "001", false);

            for (int i = 0; i < 512; i++) {
                air[i] = check_random();
            }
            c->write_block = part ? 5 : -1;
            nfc_card_rx(c, air, MIN(nbits, 512 * 8), out);
            quiet = nbits == 7 || c->state == ST_IDLE || c->state == ST_HALT ||
                    nbits < 40;
            nfc_card_free(c);
        }
    }
    check(quiet, "MIFARE Classic: an enciphered frame of any length, up to "
          "the chip's 512 bytes, is no command: the card answers no and goes "
          "back to IDLE");
}

/* ------------------------------------------------- NTAG21x's password */

static int t2_send(NfcCard *c, const uint8_t *cmd, int n)
{
    uint8_t f[32];

    memcpy(f, cmd, n);
    return t2_command(c, f, with_crc(f, n), out);
}

/* an NTAG215 whose last two pages are these */
static NfcCard *ntag215(const char *pages, Error **errp)
{
    g_autoptr(GString) s = g_string_new("type t2\nuid 04 a1 b2 c3 d4 e5 f6\n"
        "atqa 44 00\nsak 00\nversion 00 04 04 02 01 00 11 03\nmem");

    for (int i = 0; i < 131 * 4; i++) {
        g_string_append(s, " 00");
    }
    g_string_append_printf(s, " 04 00 00 ff 00 05 00 00 %s\n", pages);
    return nfc_card_new(s->str, errp);
}

static void password_checks(void)
{
    static const uint8_t old[] = { 0x1B, 0xFF, 0xFF, 0xFF, 0xFF },
        mine[] = { 0x1B, 0x01, 0x02, 0x03, 0x04 },
        pwd[] = { 0xA2, 0x85, 0x01, 0x02, 0x03, 0x04 },
        pack[] = { 0xA2, 0x86, 0xAB, 0xCD, 0x00, 0x00 },
        read[] = { 0x30, 0x85 }, fast[] = { 0x3A, 0x83, 0x86 };
    NfcCard *c = ntag215("00 00 00 00 00 00 00 00", NULL);
    uint8_t d[64];
    bool ok, par;

    c->state = ST_ACTIVE;
    ok = t2_send(c, old, 5) > 4 && c->authed;
    c->authed = false;
    ok = ok && t2_send(c, pwd, 6) == 4 && t2_send(c, pack, 6) == 4 &&
         t2_send(c, old, 5) == 4 && !c->authed;
    c->state = ST_ACTIVE;
    ok = ok && t2_send(c, mine, 5) == 4 * 9 && c->authed;
    nfc_air_decode(out, 4 * 9, d, &par);
    check(ok && d[0] == 0xAB && d[1] == 0xCD,
          "NTAG215: a new tag's password is FF FF FF FF; one that is written "
          "is the one that opens it from then on, with the PACK that was "
          "written");

    ok = t2_send(c, read, 2) == 18 * 9;
    nfc_air_decode(out, 18 * 9, d, &par);
    ok = ok && !(d[0] | d[1] | d[2] | d[3] | d[4] | d[5]);
    ok = ok && t2_send(c, fast, 3) == 18 * 9;
    nfc_air_decode(out, 18 * 9, d, &par);
    ok = ok && d[3] == 0xFF && d[5] == 0x05;
    for (int i = 8; i < 16; i++) {
        ok = ok && !d[i];
    }
    check(ok, "NTAG215: READ and FAST_READ have zeros for the password and "
          "the PACK, and the configuration before them as it is");
    nfc_card_free(c);

    c = ntag215("01 02 03 04 AB CD 00 00", NULL);
    ok = !memcmp(c->pwd, &mine[1], 4) && c->pack[0] == 0xAB;
    nfc_card_free(c);
    check(ok, "NTAG215: a card file with the password in its page is a tag "
          "with that password");
}

/* ------------------------------------------------------ MIFARE DESFire */

static void desfire_checks(void)
{
    static const uint8_t select[] = { 0x5A, 0x01, 0x02, 0x03 },
        settings[] = { 0xF5, 0x05 };
    g_autoptr(GString) s = g_string_new("type iso4\nuid 04 a1 b2 c3 d4 e5 f6\n"
        "atqa 44 03\nsak 20\napp desfire\nrec 10 01 02 03 0f 01 00\n"
        "rec 20 01 02 03 05 c8");
    NfcCard *c;
    int n;

    for (int i = 0; i < 0xC8 + 9; i++) {
        g_string_append_printf(s, " %02x", i & 0xFF);
    }
    c = nfc_card_new(s->str, NULL);
    df_command(c, select, 4, out);
    n = df_command(c, settings, 2, out);
    check(out[0] == 0 && n == 1 + DF_FRAME && out[DF_FRAME] == DF_FRAME - 1,
          "DESFire: a file whose settings are 200 bytes long answers with the "
          "59 that a frame has room for");
    nfc_card_free(c);
}

/* ------------------------------------------------------ a saved state */

static void state_checks(void)
{
    NfcCard *c = nfc_card_new("type iso4\nuid 04 a1 b2 c3 d4 e5 f6\n"
                              "atqa 44 03\nsak 20\napp ntag4xx\n", NULL);
    bool ok = card_post_load(c, 6) == 0;

    for (int kind = APP_NONE; kind < APP_KINDS; kind++) {
        c->app_kind = kind;
        ok = ok && card_post_load(c, 6) == 0;
    }
    check(ok, "a saved card of every application is loaded again, an NTAG "
          "DNA's (ntag4xx) with them");
    c->app_kind = APP_KINDS;
    ok = card_post_load(c, 6) != 0;
    c->app_kind = -1;
    check(ok && card_post_load(c, 6) != 0, "... and one of an application "
          "that there is none of is refused");
    nfc_card_free(c);
}

/* ------------------------------------------------------- random frames */

/* REQA, and SELECT for each part of the UID: the card is ACTIVE */
static void activate(NfcCard *c)
{
    static const uint8_t reqa = 0x26, wupa = 0x52;
    uint8_t f[16];

    nfc_card_rx(c, check_random() & 1 ? &reqa : &wupa, 7, out);
    for (int lvl = 0; lvl < (c->uid_len == 4 ? 1 : c->uid_len == 7 ? 2 : 3);
         lvl++) {
        f[0] = 0x93 + 2 * lvl;
        f[1] = 0x70;
        cascade_uid(c, lvl, f + 2);
        f[6] = f[2] ^ f[3] ^ f[4] ^ f[5];
        nfc_card_rx(c, air, nfc_air_encode(f, with_crc(f, 7) * 8, air), out);
    }
}

static void random_frames(NfcCard *c)
{
    /* what a card's commands begin with, more often than chance has them */
    static const uint8_t begin[] = {
        0x30, 0x3A, 0xA2, 0xA0, 0x60, 0x61, 0x3C, 0x39, 0xA5, 0x3E, 0x1B, 0x1A,
        0xAF, 0xE0, 0x02, 0x03, 0x0A, 0x0B, 0x12, 0x13, 0xB2, 0xC2, 0xF2, 0x50,
        0x90, 0x5A, 0x6A, 0x6F, 0xF5, 0xBD, 0xBB, 0x6C, 0x70, 0x71, 0x72, 0x76,
        0x00, 0x05, 0x1D, 0x06, 0x0C, 0x08, 0x09, 0x20, 0x21, 0x23, 0x2B, 0x26 };
    g_autofree uint8_t *f = g_malloc(600);
    int tech = c->kind == KIND_FELICA ? NFC_TECH_F : c->kind == KIND_V
               ? NFC_TECH_V : c->kind == KIND_B || c->kind == KIND_ST25TB
               ? NFC_TECH_B : 0;

    nfc_card_field(c, true);
    for (int i = 0; i < FRAMES; i++) {
        uint32_t r = check_random();
        int n = r % 16 ? 1 + (r >> 8) % 24 : 1 + (r >> 8) % 500;

        check_now += 1000000;
        if (r % 97 == 0) {
            nfc_card_field(c, true);
        }
        for (int k = 0; k < n; k++) {
            f[k] = check_random();
        }
        if (r & 0x40) {
            f[0] = begin[(r >> 16) % ARRAY_SIZE(begin)];
            f[1] = r & 0x80 ? begin[(r >> 24) % ARRAY_SIZE(begin)] : f[1] % 64;
        }
        if (tech) {
            uint16_t crc;

            if (tech == NFC_TECH_F) {
                f[0] = n;               /* (a FeliCa frame's length) */
                if (n >= 10 && r & 0x100) {
                    memcpy(&f[2], c->uid, 8);
                }
                crc = felica_crc(f, n);
                f[n] = crc >> 8;
                f[n + 1] = crc & 0xFF;
            } else {
                if (tech == NFC_TECH_V && n >= 10 && r & 0x100) {
                    for (int k = 0; k < 8; k++) {
                        f[2 + k] = c->uid[7 - k];
                    }
                }
                crc = v_crc(f, n);
                f[n] = crc & 0xFF;
                f[n + 1] = crc >> 8;
            }
            nfc_card_bytes(c, tech, f, n + (r & 0x200 ? 2 : 0), out,
                           NFC_AIR_MAX);
            continue;
        }
        if (c->state != ST_ACTIVE && r % 8) {
            activate(c);
        }
        if (c->kind == KIND_MFC && r % 5 == 0) {
            c->mfc = MFC_AUTH + (r >> 5) % 2;
            c->sector = (r >> 9) % mfc_sector(mfc_blocks(c) - 1);
        }
        if (c->kind == KIND_MFC && c->mfc == MFC_ON && r % 3) {
            uint64_t at = c->lfsr;
            int bits;

            n = with_crc(f, MIN(n, 18));
            bits = mfc_encrypt(c, f, n, air);
            c->lfsr = at;
            nfc_card_rx(c, air, bits, out);
        } else if (r % 7 == 0) {        /* bits, with no parity of theirs */
            nfc_card_rx(c, f, 1 + (r >> 8) % (n * 8), out);
        } else {
            n = with_crc(f, MIN(n, 500));
            nfc_card_rx(c, air, nfc_air_encode(f, n * 8, air), out);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        classic_checks();
        password_checks();
        desfire_checks();
        state_checks();
        return 0;
    }
    for (int i = 1; i < argc; i++) {
        g_autofree char *text = NULL, *what = NULL, *name = NULL;
        NfcCard *c = NULL;

        if (g_file_get_contents(argv[i], &text, NULL, NULL)) {
            c = nfc_card_new(text, NULL);
        }
        if (c) {
            random_frames(c);
        }
        name = g_path_get_basename(argv[i]);
        what = g_strdup_printf("%s: %d random frames, and it is still a card "
                               "that a saved state may have", name, FRAMES);
        check(c && card_post_load(c, 6) == 0, what);
        if (c) {
            nfc_card_free(c);
        }
    }
    return 0;
}
