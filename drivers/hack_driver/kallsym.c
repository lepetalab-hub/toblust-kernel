// SPDX-License-Identifier: GPL-2.0
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/types.h>
#include <linux/version.h>
#include "kallsym.h"
#include "log.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0)
typedef unsigned long (*kallsyms_lookup_name_fn_t)(const char *name);
static kallsyms_lookup_name_fn_t kallsym_lookup_name_ptr;

int kallsym_init(void) {
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int ret;
	if (kallsym_lookup_name_ptr) return 0;
	ret = register_kprobe(&kp);
	if (ret < 0) { LOGE("kallsym_init: kprobe failed: %d\n", ret); return ret; }
	kallsym_lookup_name_ptr = (kallsyms_lookup_name_fn_t)kp.addr;
	unregister_kprobe(&kp);
	if (!kallsym_lookup_name_ptr) { LOGE("kallsym_init: addr NULL\n"); return -ENOSYS; }
	return 0;
}

unsigned long kallsym_lookup(const char *name) {
	if (!name) return 0;
	if (!kallsym_lookup_name_ptr) {
		if (kallsym_init()) return 0;
	}
	return kallsym_lookup_name_ptr(name);
}
#else
/* 4.19: kallsyms_lookup_name still exported */
int kallsym_init(void) { return 0; }
unsigned long kallsym_lookup(const char *name) {
	if (!name) return 0;
	return kallsyms_lookup_name(name);
}
#endif

unsigned long kallsym_lookup_or_die(const char *name) {
	unsigned long addr = kallsym_lookup(name);
	if (!addr) { LOGE("required symbol \"%s\" not found\n", name ? name : "(null)"); WARN_ON(1); }
	return addr;
}

struct drv_kprobe_blacklist_entry {
	struct list_head list;
	unsigned long start_addr;
	unsigned long end_addr;
};

int kallsym_disable_kprobe_blacklist(void) {
	struct list_head *kprobe_blacklist;
	struct drv_kprobe_blacklist_entry *ent;
	int count = 0;
	kprobe_blacklist = (struct list_head *)kallsym_lookup("kprobe_blacklist");
	if (!kprobe_blacklist) { LOGE("kprobe_blacklist not found\n"); return -ENOENT; }
	list_for_each_entry(ent, kprobe_blacklist, list) {
		if (!ent || !ent->start_addr || !ent->end_addr) continue;
		ent->start_addr = 0;
		ent->end_addr = 0;
		count++;
	}
	LOGI("kprobe_blacklist: disabled %d entries\n", count);
	return 0;
}
