/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_SELFTEST_H
#define HACK_SELFTEST_H

/* Schedule background selftest kthread (fires 5 s after call, results in dmesg). */
void selftest_schedule(void);
void selftest_cancel(void);

#endif
