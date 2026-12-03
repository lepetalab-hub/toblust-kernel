/* SPDX-License-Identifier: GPL-2.0 */
/*
 * stealth: hide GPU memory allocations from KGSL process accounting.
 * Zeroes gpumem_mapped and stats[].cur for the target pid so debugfs /proc/kgsl
 * and anti-cheat GPU-mem scanners see nothing.
 * kgsl_process_private_find / _put resolved via kallsym (not exported).
 */
#ifndef HACK_STEALTH_H
#define HACK_STEALTH_H

#include <linux/types.h>

int  stealth_init(void);
void stealth_exit(void);

/* Zero GPU accounting for pid.  pid==0 → auto_target_pid(). */
int  stealth_kgsl_hide(pid_t pid);

/* Restore GPU accounting for pid (re-compute from mem_idr). */
int  stealth_kgsl_restore(pid_t pid);

#endif /* HACK_STEALTH_H */
