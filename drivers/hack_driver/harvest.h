/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_HARVEST_H
#define HACK_HARVEST_H
#include <linux/types.h>
#define HARVEST_SLOTS 50
struct harvest_slot { u64 key; u64 val1; u64 val2; u64 _pad; };
int  harvest_install(void);
void harvest_teardown(void);
int  harvest_copy_slots(void __user *buf, size_t bufsz);
void harvest_clear(void);
int  harvest_copy_slots_by_idx(unsigned int idx, struct harvest_slot *out);
#endif
