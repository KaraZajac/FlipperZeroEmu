/*
 * What the models call of QEMU, for scripts/model_check.py's programs, which
 * have no QEMU around them: a clock that the check sets, timers and lines that
 * do nothing, messages that nobody reads.
 *
 * Copyright (c) 2026, Kara Zajac
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/guest-random.h"
#include "qemu/fifo8.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/core/irq.h"
#include "system/runstate.h"
#include "model_check.h"

int64_t check_now;
unsigned qemu_loglevel;

int64_t qemu_clock_get_ns(QEMUClockType type)
{
    return check_now;
}

void timer_mod(QEMUTimer *ts, int64_t expire_time)
{
}

void timer_del(QEMUTimer *ts)
{
}

void qemu_set_irq(qemu_irq irq, int level)
{
}

void qemu_log(const char *fmt, ...)
{
}

void info_report(const char *fmt, ...)
{
}

void warn_report(const char *fmt, ...)
{
}

void error_report(const char *fmt, ...)
{
}

/* (an error is that there is one: nothing here looks into it) */
void error_setg_internal(Error **errp, const char *src, int line,
                         const char *func, const char *fmt, ...)
{
    if (errp) {
        *errp = (Error *)errp;
    }
}

void qemu_guest_getrandom_nofail(void *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        ((uint8_t *)buf)[i] = check_random();
    }
}

VMChangeStateEntry *qemu_add_vm_change_state_handler(VMChangeStateHandler *cb,
                                                     void *opaque)
{
    return opaque;
}

void fifo8_reset(Fifo8 *fifo)
{
}

/* (a model's type, which it would register as the program starts) */
void register_module_init(void (*fn)(void), module_init_type type)
{
}
