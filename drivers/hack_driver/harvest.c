// SPDX-License-Identifier: GPL-2.0
/*
 * harvest: kprobe on do_mem_abort + force_sig_fault.
 * Catches game-anti-cheat ESR faults (DFSC == 0x1F4) in the auto-target
 * process, records (X9, X8, X2) tuples for userspace harvest.
 * Port from Ghopp3r/Android-Memory-Kernel-Driver, adapted for 4.19:
 *   - force_sig_fault() replaces arm64_force_sig_fault()
 *   - target matched by auto_target_pid() instead of compiled package name
 */
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include "auto_target.h"
#include "harvest.h"
#include "kallsym.h"
#include "log.h"

#define ESR_DFSC_MASK     0xFFFu
#define ESR_DFSC_HARVEST  0x1F4u

static struct harvest_slot harvest_data[HARVEST_SLOTS];
static DEFINE_SPINLOCK(harvest_lock);
static bool kp_memabort_armed;
static bool kp_sigsegv_armed;

static bool harvest_match_current(void) {
	pid_t tgt = auto_target_pid();
	return tgt > 0 && task_tgid_vnr(current) == tgt;
}

static void harvest_record(u64 key, u64 v1, u64 v2) {
	unsigned long flags;
	unsigned int i;
	spin_lock_irqsave(&harvest_lock, flags);
	for (i = 0; i < HARVEST_SLOTS; i++) {
		if (harvest_data[i].key == key) {
			harvest_data[i].val1 = v1;
			harvest_data[i].val2 = v2;
			goto out;
		}
	}
	for (i = 0; i < HARVEST_SLOTS; i++) {
		if (!harvest_data[i].key) {
			harvest_data[i].key  = key;
			harvest_data[i].val1 = v1;
			harvest_data[i].val2 = v2;
			goto out;
		}
	}
	/* full — evict oldest (slot 0), shift down */
	memmove(&harvest_data[0], &harvest_data[1],
		sizeof(harvest_data) - sizeof(harvest_data[0]));
	harvest_data[HARVEST_SLOTS - 1].key  = key;
	harvest_data[HARVEST_SLOTS - 1].val1 = v1;
	harvest_data[HARVEST_SLOTS - 1].val2 = v2;
out:
	spin_unlock_irqrestore(&harvest_lock, flags);
}

/* do_mem_abort(unsigned long addr, unsigned int esr, struct pt_regs *regs)
 *   kprobe regs:  X0=addr, X1=esr, X2=pt_regs* of faulting task (kernel ptr) */
static int mem_abort_pre(struct kprobe *p, struct pt_regs *regs) {
	struct pt_regs *inner;
	u64 x2, x8, x9;
	(void)p;
	if (!harvest_match_current()) return 0;
	if ((regs->regs[1] & ESR_DFSC_MASK) != ESR_DFSC_HARVEST) return 0;
	inner = (struct pt_regs *)(uintptr_t)regs->regs[2];
	if (!inner) return 0;
	x2 = inner->regs[2];
	x8 = inner->regs[8];
	x9 = inner->regs[9];
	if (!x8 || !x2 || !(u32)(x9 >> 32)) return 0;
	harvest_record(x9, x8, x2);
	return 0;
}
NOKPROBE_SYMBOL(mem_abort_pre);

/* force_sig_fault hook — suppress SIGSEGV in target process */
static int force_sig_pre(struct kprobe *p, struct pt_regs *regs) {
	(void)p;
	if (!harvest_match_current()) return 0;
	/* skip the signal by returning to next instruction */
	instruction_pointer_set(regs, instruction_pointer(regs) + 4);
	return 1; /* 1 = kprobe consumed, don't call original */
}
NOKPROBE_SYMBOL(force_sig_pre);

static struct kprobe kp_memabort = {
	.symbol_name = "do_mem_abort_hook",
	.pre_handler = mem_abort_pre,
};

static struct kprobe kp_sigsegv = {
	.symbol_name = "force_sig_fault",
	.pre_handler = force_sig_pre,
};

int harvest_install(void) {
	int ret;
	if (kp_memabort_armed) return 0;
	kallsym_disable_kprobe_blacklist();
	ret = register_kprobe(&kp_memabort);
	if (ret) { LOGE("harvest: do_mem_abort kprobe: %d\n", ret); return ret; }
	kp_memabort_armed = true;
	ret = register_kprobe(&kp_sigsegv);
	if (ret) LOGN("harvest: force_sig_fault kprobe: %d (non-fatal)\n", ret);
	else kp_sigsegv_armed = true;
	LOGN("harvest: armed\n");
	return 0;
}

void harvest_teardown(void) {
	if (kp_sigsegv_armed)  { unregister_kprobe(&kp_sigsegv);  kp_sigsegv_armed  = false; }
	if (kp_memabort_armed) { unregister_kprobe(&kp_memabort); kp_memabort_armed = false; }
	LOGN("harvest: disarmed\n");
}

int harvest_copy_slots(void __user *buf, size_t bufsz) {
	unsigned long flags;
	size_t copy = min(bufsz, sizeof(harvest_data));
	spin_lock_irqsave(&harvest_lock, flags);
	if (copy_to_user(buf, harvest_data, copy)) {
		spin_unlock_irqrestore(&harvest_lock, flags);
		return -EFAULT;
	}
	spin_unlock_irqrestore(&harvest_lock, flags);
	return (int)copy;
}

int harvest_copy_slots_by_idx(unsigned int idx, struct harvest_slot *out) {
	unsigned long flags;
	if (idx >= HARVEST_SLOTS || !out) return -EINVAL;
	spin_lock_irqsave(&harvest_lock, flags);
	*out = harvest_data[idx];
	spin_unlock_irqrestore(&harvest_lock, flags);
	return 0;
}

void harvest_clear(void) {
	unsigned long flags;
	spin_lock_irqsave(&harvest_lock, flags);
	memset(harvest_data, 0, sizeof(harvest_data));
	spin_unlock_irqrestore(&harvest_lock, flags);
}
