/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_KALLSYM_H
#define HACK_KALLSYM_H
#include <linux/types.h>
int kallsym_init(void);
unsigned long kallsym_lookup(const char *name);
unsigned long kallsym_lookup_or_die(const char *name);
int kallsym_disable_kprobe_blacklist(void);
#endif
