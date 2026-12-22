/*
 * What a loaded state may not say: sizes and places that a model indexes
 * with, outside of what it has.  Built once for each model, -DAES, -DSPI,
 * -DUSB, -DIPCC (their names clash).  See scripts/model_check.py.
 *
 * Copyright (c) 2026, Kara Zajac
 * SPDX-License-Identifier: BSD-3-Clause
 */
#if defined(AES)
#include "stm32wb55_aes.c"
#define STATE WB55AesState
#define LOAD wb55_aes_post_load
#elif defined(SPI)
#include "stm32wb55_spi.c"
#define STATE WB55SpiState
#define LOAD wb55_spi_post_load
#elif defined(USB)
#include "stm32wb55_usb.c"
#define STATE WB55UsbState
#define LOAD usb_post_load
#else
#include "stm32wb55_ipcc.c"
#define STATE WB55IpccState
#define LOAD wb55_ipcc_post_load
#endif
#include "model_check.h"

static STATE *s;

/* the state as it is, with one field of another value: loaded? */
#define WITH(field, value) \
    ({ typeof(s->field) was = s->field; int r; \
       s->field = (value); r = LOAD(s, 1); s->field = was; r == 0; })

int main(void)
{
    s = g_new0(STATE, 1);
#if defined(AES)
    check(WITH(nin, 3) && WITH(nout, 4) && !WITH(nin, 4) && !WITH(nin, 200) &&
          !WITH(nout, 5), "AES: a block's words, up to 4 of them");
#elif defined(SPI)
    check(WITH(rxcount, 0) && WITH(rxcount, 4) && !WITH(rxcount, 5) &&
          !WITH(rxcount, -1), "SPI: the bytes that were received, up to 4");
#elif defined(USB)
    check(WITH(ctl.len, 512) && !WITH(ctl.len, 513) && !WITH(ctl.done, 1) &&
          !WITH(ctl.stage, 9), "USB: a control transfer is within its buffer");
    check(WITH(cfg_len, 512) && !WITH(cfg_len, 513) && WITH(nif, 16) &&
          !WITH(nif, 17) && !WITH(enum_step, -1) && !WITH(enum_step, 99) &&
          !WITH(hstate, 7) && !WITH(ep0_mps, 65) &&
          !WITH(port[1].cdc_out_mps, 65), "USB: the configuration's length, "
          "its interfaces, the host's step in reading it, packet sizes");
#else
    s->key[3].type = WB55_FUS_KEY_SIMPLE;
    s->key[3].len = 32;
    check(WITH(key_loaded, 100) && !WITH(key_loaded, 101) &&
          !WITH(key_loaded, 255), "CPU2's key store: the key that is loaded "
          "is one of its 101");
    check(WITH(key[3].len, 16) && !WITH(key[3].len, 33) &&
          !WITH(key[3].len, 0) && !WITH(key[3].type, 9),
          "CPU2's key store: a key of 16 or 32 bytes, of a type there is");
#endif
    return 0;
}
