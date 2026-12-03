// SPDX-License-Identifier: GPL-2.0
/*
 * stealth: hide GPU memory allocations from KGSL process accounting.
 *
 * kgsl_process_private_find() and kgsl_process_private_put() are not
 * EXPORT_SYMBOL'd in this kernel, so we resolve them via kallsym at init.
 *
 * hide:    zeroes gpumem_mapped + all stats[].cur for the target process.
 * restore: recomputes stats from the live mem_idr (best-effort).
 */
#include <linux/atomic.h>
#include <linux/idr.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/pid.h>
#include "auto_target.h"
#include "kallsym.h"
#include "log.h"
#include "stealth.h"

#include "../gpu/msm/kgsl_device.h"
#include "../gpu/msm/kgsl_sharedmem.h"

#ifndef KGSL_MEM_ENTRY_MAX
#define KGSL_MEM_ENTRY_MAX 8
#endif

typedef struct kgsl_process_private *(*fn_find_t)(pid_t);
typedef void (*fn_put_t)(struct kgsl_process_private *);

static fn_find_t drv_kgsl_find;
static fn_put_t  drv_kgsl_put;

int stealth_init(void)
{
	drv_kgsl_find = (fn_find_t)kallsym_get_func("kgsl_process_private_find");
	drv_kgsl_put  = (fn_put_t) kallsym_get_func("kgsl_process_private_put");
	if (!drv_kgsl_find || !drv_kgsl_put) {
		LOGE("stealth: kgsl symbols not found (find=%p put=%p)\n",
		     drv_kgsl_find, drv_kgsl_put);
		return -ENOENT;
	}
	LOGN("stealth: kgsl symbols resolved\n");
	return 0;
}

void stealth_exit(void)
{
	drv_kgsl_find = NULL;
	drv_kgsl_put  = NULL;
}

int stealth_kgsl_hide(pid_t pid)
{
	struct kgsl_process_private *priv;
	unsigned int i;

	if (!drv_kgsl_find)
		return -ENOENT;

	if (pid == 0)
		pid = auto_target_pid();
	if (pid <= 0)
		return -ESRCH;

	priv = drv_kgsl_find(pid);
	if (!priv)
		return -ESRCH;

	for (i = 0; i < KGSL_MEM_ENTRY_MAX; i++)
		atomic_long_set(&priv->stats[i].cur, 0);
	atomic_long_set(&priv->gpumem_mapped, 0);

	drv_kgsl_put(priv);
	LOGN("stealth: hid kgsl accounting for pid %d\n", pid);
	return 0;
}

int stealth_kgsl_restore(pid_t pid)
{
	struct kgsl_process_private *priv;
	struct kgsl_mem_entry *entry;
	unsigned long flags;
	unsigned int i;
	int id = 0;

	if (!drv_kgsl_find)
		return -ENOENT;

	if (pid == 0)
		pid = auto_target_pid();
	if (pid <= 0)
		return -ESRCH;

	priv = drv_kgsl_find(pid);
	if (!priv)
		return -ESRCH;

	for (i = 0; i < KGSL_MEM_ENTRY_MAX; i++)
		atomic_long_set(&priv->stats[i].cur, 0);
	atomic_long_set(&priv->gpumem_mapped, 0);

	spin_lock_irqsave(&priv->mem_lock, flags);
	idr_for_each_entry(&priv->mem_idr, entry, id) {
		unsigned int memtype = kgsl_memdesc_usermem_type(&entry->memdesc);
		uint64_t sz = entry->memdesc.size;
		if (memtype < KGSL_MEM_ENTRY_MAX)
			atomic_long_add(sz, &priv->stats[memtype].cur);
		if (atomic_read(&entry->map_count) > 0)
			atomic_long_add(sz, &priv->gpumem_mapped);
	}
	spin_unlock_irqrestore(&priv->mem_lock, flags);

	drv_kgsl_put(priv);
	LOGN("stealth: restored kgsl accounting for pid %d\n", pid);
	return 0;
}
