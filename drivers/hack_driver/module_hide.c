// SPDX-License-Identifier: GPL-2.0
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/seq_file.h>
#include <linux/types.h>
#include "kallsym.h"
#include "log.h"
#include "module_hide.h"

static struct kprobe kp_m_show;
static bool armed;

static int m_show_pre(struct kprobe *p, struct pt_regs *regs) {
	struct list_head *lh;
	struct module *mod;
	(void)p;
	if (!regs) return 0;
	lh = (struct list_head *)regs->regs[1];
	if (!lh) return 0;
	mod = list_entry(lh, struct module, list);
	if (mod != THIS_MODULE) return 0;
	regs->regs[0] = 0;
	instruction_pointer_set(regs, procedure_link_pointer(regs));
	return 1;
}

int module_hide_arm(void) {
	unsigned long addr;
	int rc;
	if (armed) return 0;
	addr = kallsym_lookup("m_show");
	if (!addr) addr = kallsym_lookup("s_show");
	if (!addr) { LOGN("module_hide: m_show/s_show not found\n"); return -ENOENT; }
	memset(&kp_m_show, 0, sizeof(kp_m_show));
	kp_m_show.addr = (kprobe_opcode_t *)addr;
	kp_m_show.pre_handler = m_show_pre;
	rc = register_kprobe(&kp_m_show);
	if (rc) { LOGE("module_hide: register_kprobe failed: %d\n", rc); return rc; }
	armed = true;
	LOGI("module_hide: armed @ %px\n", (void *)addr);
	return 0;
}

void module_hide_disarm(void) {
	if (!armed) return;
	unregister_kprobe(&kp_m_show);
	armed = false;
}
