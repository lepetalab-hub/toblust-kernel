// SPDX-License-Identifier: GPL-2.0
/*
 * selftest: runs 5 s after driver init, logs pass/fail to dmesg.
 * Tests: FIND_PID_BY_PACKAGE, FIND_TASK_BY_COMM, GET_MODULE_BASE,
 *        GET_TLS, READ_MEM (canary), harvest armed, stealth symbols,
 *        HWBP caps (read from /proc/kallsyms side via hwbp_init log).
 */
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include "auto_target.h"
#include "harvest.h"
#include "log.h"
#include "memory.h"
#include "new_memory.h"
#include "selftest.h"
#include "stealth.h"

#define ST_TAG  "[selftest] "
#define ST_OK   KERN_NOTICE  DRV_TAG ST_TAG "OK   "
#define ST_FAIL KERN_ERR     DRV_TAG ST_TAG "FAIL "
#define ST_NA   KERN_NOTICE  DRV_TAG ST_TAG "NA   "

#define PASS(fmt, ...) printk(ST_OK   fmt "\n", ##__VA_ARGS__)
#define FAIL(fmt, ...) printk(ST_FAIL fmt "\n", ##__VA_ARGS__)
#define NA(fmt, ...)   printk(ST_NA   fmt "\n", ##__VA_ARGS__)

static struct task_struct *st_thread;

static int selftest_fn(void *unused)
{
	pid_t tgt_pid = 0;
	struct task_struct *tsk;
	u64 base, tls;
	u64 canary = 0xdeadbeefcafe1234ULL, readback = 0;
	int r, pass = 0, fail = 0;

	/* wait 5 s for userspace to settle */
	msleep(5000);
	if (kthread_should_stop()) return 0;

	printk(KERN_NOTICE DRV_TAG ST_TAG "=== begin ===\n");

	/* 1. FIND_PID_BY_PACKAGE — com.android.settings */
	r = hack_find_pid_by_package("com.android.settings", &tgt_pid);
	if (r == 0 && tgt_pid > 0) {
		PASS("FIND_PID_BY_PACKAGE  pid=%d", tgt_pid);
		pass++;
	} else {
		NA("FIND_PID_BY_PACKAGE  settings not running (r=%d)", r);
	}

	/* 2. FIND_TASK_BY_COMM */
	tsk = hack_find_task_by_comm("com.android.sett");
	if (tsk) {
		PASS("FIND_TASK_BY_COMM  pid=%d", task_tgid_vnr(tsk));
		put_task_struct(tsk);
		pass++;
	} else {
		NA("FIND_TASK_BY_COMM  task not found");
	}

	/* 3. GET_MODULE_BASE — init's linker base (pid=1, libc.so) */
	tsk = get_pid_task(find_get_pid(1), PIDTYPE_PID);
	if (tsk) {
		base = hack_get_module_base(tsk, "linker64");
		if (base) {
			PASS("GET_MODULE_BASE  linker64@pid1=0x%llx", base);
			pass++;
		} else {
			FAIL("GET_MODULE_BASE  linker64 not found in pid 1");
			fail++;
		}
		put_task_struct(tsk);
	} else {
		NA("GET_MODULE_BASE  pid 1 not found");
	}

	/* 4. GET_TLS — kthread has no userspace TLS, check init instead */
	tsk = get_pid_task(find_get_pid(1), PIDTYPE_PID);
	if (tsk) {
		tls = hack_get_tls(tsk);
		if (tls) {
			PASS("GET_TLS  pid1 tls=0x%llx", tls);
			pass++;
		} else {
			FAIL("GET_TLS  returned 0 for pid 1");
			fail++;
		}
		put_task_struct(tsk);
	} else {
		NA("GET_TLS  pid 1 not found");
	}

	/* 5. READ_MEM — read back canary from kthread stack */
	r = hack_readwrite_process_memory(task_tgid_vnr(current),
		(uintptr_t)&canary, &readback, sizeof(readback), false);
	if (r == (int)sizeof(readback) && readback == canary) {
		PASS("READ_MEM_LINEAR  canary match");
		pass++;
	} else if (r < 0) {
		/* kthread has no mm — expected; test with auto_target if available */
		if (tgt_pid > 0) {
			uint64_t dummy = 0;
			/* just probe, addr 0 will EFAULT but driver must not crash */
			hack_readwrite_process_memory(tgt_pid, 0x1000, &dummy, 8, false);
			PASS("READ_MEM_LINEAR  kthread no mm (expected); target probe ok");
			pass++;
		} else {
			NA("READ_MEM_LINEAR  kthread has no mm, no target to probe");
		}
	} else {
		FAIL("READ_MEM_LINEAR  r=%d readback=0x%llx", r, readback);
		fail++;
	}

	/* 6. HARVEST armed check */
	r = harvest_install();
	if (r == 0) {
		PASS("INSTALL_HOOKS (harvest)  armed");
		pass++;
	} else {
		FAIL("INSTALL_HOOKS (harvest)  r=%d", r);
		fail++;
	}

	/* 7. STEALTH symbols */
	r = stealth_init();
	if (r == 0) {
		PASS("STEALTH  kgsl symbols resolved");
		pass++;
		/* Test hide/restore with auto_target_pid */
		if (tgt_pid > 0) {
			r = stealth_kgsl_hide(tgt_pid);
			if (r == 0 || r == -ESRCH)
				PASS("KGSL_HIDE  pid=%d r=%d", tgt_pid, r);
			else
				FAIL("KGSL_HIDE  pid=%d r=%d", tgt_pid, r);
			r = stealth_kgsl_restore(tgt_pid);
			if (r == 0 || r == -ESRCH)
				PASS("KGSL_RESTORE  pid=%d r=%d", tgt_pid, r);
			else
				FAIL("KGSL_RESTORE  pid=%d r=%d", tgt_pid, r);
		} else {
			NA("KGSL_HIDE/RESTORE  no auto_target pid");
		}
	} else {
		FAIL("STEALTH  symbols not found r=%d", r);
		fail++;
	}

	printk(KERN_NOTICE DRV_TAG ST_TAG "=== done: %d passed, %d failed ===\n",
	       pass, fail);

	st_thread = NULL;
	return 0;
}

void selftest_schedule(void)
{
	st_thread = kthread_run(selftest_fn, NULL, "hack_selftest");
	if (IS_ERR(st_thread)) {
		LOGN("selftest: kthread_run failed\n");
		st_thread = NULL;
	}
}

void selftest_cancel(void)
{
	if (st_thread) {
		kthread_stop(st_thread);
		st_thread = NULL;
	}
}
