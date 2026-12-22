/*
 * The GATT database and the pairing's state of CPU2's BLE stack
 * (qemu/hw/arm/flipper/stm32wb55_ble.c).  See scripts/model_check.py.
 *
 * Copyright (c) 2026, Kara Zajac
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "stm32wb55_ble.c"
#include "model_check.h"

static const uint8_t uuid[2] = { 0x34, 0x12 };

/* the value of a characteristic of a service, filled with a byte / as it is */
static void fill(WB55BleState *b, WB55BleService *svc, uint16_t h, uint8_t v)
{
    WB55BleAttr *a = char_value(b, svc->handle, h);

    memset(&b->values[a->at], v, a->max_len);
}

static bool holds(WB55BleState *b, WB55BleService *svc, uint16_t h, uint8_t v)
{
    WB55BleAttr *a = char_value(b, svc->handle, h);

    for (int i = 0; a && i < a->max_len; i++) {
        if (b->values[a->at + i] != v) {
            return false;
        }
    }
    return a;
}

int main(void)
{
    WB55BleState *b = g_new0(WB55BleState, 1);
    WB55BleService *mine, *svc;
    uint16_t before, first, last = 0, h[3], used;
    int records = 0;
    bool same = true, ok = true;

    gatt_init(b);
    b->mtu = ATT_MTU_MIN;
    mine = svc_new(b, 1, uuid, 1, 12);
    first = char_new(b, mine, 1, uuid, 20, CHAR_PROP_READ, 0, 0, 0);
    fill(b, mine, first, 0x11);
    before = b->values_used;

    /* a service that comes and goes, and one that stays on either side */
    for (int i = 0; i < 3000 && ok; i++) {
        svc = svc_new(b, 1, uuid, 1, 12);
        ok = svc != NULL;
        for (int c = 0; c < 3 && ok; c++) {
            h[c] = char_new(b, svc, 1, uuid, 100 + 71 * c,
                            CHAR_PROP_READ | CHAR_PROP_NOTIFY, 0, 0, c == 1);
            ok = h[c] != 0;
            if (ok) {
                fill(b, svc, h[c], 0x20 + c);
            }
        }
        if (!ok) {
            break;
        }
        if (!i) {                       /* (behind the first one's values) */
            last = char_new(b, mine, 1, uuid, 33, CHAR_PROP_READ, 0, 0, 0);
            fill(b, mine, last, 0x44);
        }
        char_del(b, svc, h[1]);
        same = same && holds(b, svc, h[0], 0x20) && holds(b, svc, h[2], 0x22) &&
               !char_value(b, svc->handle, h[1]) && ble_state_ok(b, 4);
        svc_del(b, svc);
        same = same && holds(b, mine, first, 0x11) &&
               holds(b, mine, last, 0x44) && ble_state_ok(b, 4);
    }
    check(ok, "a service with 513 bytes of values is added and deleted 3000 "
          "times: there is room for it each time");
    check(same && b->values_used == before + 33,
          "the values around it stay what they are as its own come and go, "
          "and the room it had is free again");

    for (int i = 0; i < b->nattrs; i++) {
        records += b->attr[i].kind != WB55_BLE_ATTR_FREE;
    }
    used = b->values_used;
    svc = svc_new(b, 1, uuid, 1, 12);
    ok = !char_new(b, svc, 1, uuid, WB55_BLE_VALUES, CHAR_PROP_READ, 0, 0, 0) &&
         b->values_used == used;
    for (int i = 0; i < b->nattrs; i++) {
        records -= b->attr[i].kind != WB55_BLE_ATTR_FREE;
    }
    check(ok && records == -1,
          "a characteristic that there is no room for is refused whole: no "
          "part of it stays in the database");

    b->conn = 0x0801;
    b->pair_opts = WB55_BLE_PO_REBOND | WB55_BLE_PO_BOND;
    ble_conn_drop(b);
    check(!b->conn && !b->pair_opts,
          "a connection that ends takes the pairing with it that waited for "
          "the firmware's word (aci_gap_allow_rebond)");

    b->attr[1].at = b->values_used;
    b->attr[1].kind = WB55_BLE_ATTR_VALUE;
    b->attr[1].max_len = 1;
    check(!ble_state_ok(b, 4), "a loaded database whose value is outside of "
          "what is used is refused");
    return 0;
}
