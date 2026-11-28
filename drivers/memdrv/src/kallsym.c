// SPDX-License-Identifier: GPL-2.0-only
// kallsyms_lookup_name shim and kprobe-blacklist neutralizer.
//
// Porting note (4.19): kallsyms_lookup_name() is not EXPORT_SYMBOL'd in this
// tree. We resolve it at init time via kprobe for ALL kernel versions, since
// the kprobe path is reliable across the whole 4.19–6.12 range and costs
// nothing at runtime (kprobe unregistered immediately after addr capture).

#include <linux/bug.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/types.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0)
#include <linux/cfi.h>
#endif

#ifndef __nocfi
#define __nocfi
#endif

#include "kallsym.h"
#include "log.h"

typedef unsigned long (*kallsyms_lookup_name_fn_t)(const char *name);
static kallsyms_lookup_name_fn_t kallsym_lookup_name_ptr;

/* CFI-safe trampoline for indirect calls through kallsyms-resolved pointers. */
static __nocfi unsigned long kallsym_call_resolved(kallsyms_lookup_name_fn_t fn,
						   const char *name)
{
	return fn(name);
}

int kallsym_init(void)
{
	struct kprobe kp = {
		.symbol_name = "kallsyms_lookup_name",
	};
	int ret;

	if (kallsym_lookup_name_ptr)
		return 0;

	ret = register_kprobe(&kp);
	if (ret < 0) {
		LOGE("kallsym_init: register_kprobe(kallsyms_lookup_name) failed: %d\n",
		     ret);
		return ret;
	}

	kallsym_lookup_name_ptr = (kallsyms_lookup_name_fn_t)kp.addr;
	unregister_kprobe(&kp);

	if (!kallsym_lookup_name_ptr) {
		LOGE("kallsym_init: kp.addr NULL after register_kprobe\n");
		return -ENOSYS;
	}

	LOGI("kallsym_init: kallsyms_lookup_name at %p\n",
	     kallsym_lookup_name_ptr);
	return 0;
}

unsigned long kallsym_lookup(const char *name)
{
	if (!name)
		return 0;

	if (!kallsym_lookup_name_ptr) {
		if (kallsym_init())
			return 0;
	}

	return kallsym_call_resolved(kallsym_lookup_name_ptr, name);
}

unsigned long kallsym_lookup_or_die(const char *name)
{
	unsigned long addr = kallsym_lookup(name);

	if (!addr) {
		LOGE("kallsym_lookup_or_die: required symbol \"%s\" not found\n",
		     name ? name : "(null)");
		WARN_ON(1);
	}

	return addr;
}

struct drv_kprobe_blacklist_entry {
	struct list_head list;
	unsigned long start_addr;
	unsigned long end_addr;
};

int kallsym_disable_kprobe_blacklist(void)
{
	struct list_head *kprobe_blacklist;
	struct drv_kprobe_blacklist_entry *ent;
	int count = 0;

	kprobe_blacklist =
		(struct list_head *)kallsym_lookup("kprobe_blacklist");
	if (!kprobe_blacklist) {
		LOGE("kallsym_disable_kprobe_blacklist: symbol not found\n");
		return -ENOENT;
	}

	list_for_each_entry(ent, kprobe_blacklist, list) {
		if (!ent || !ent->start_addr || !ent->end_addr)
			continue;
		ent->start_addr = 0;
		ent->end_addr = 0;
		count++;
	}

	LOGI("kallsym_disable_kprobe_blacklist: disabled %d entries\n", count);
	return 0;
}
