// SPDX-License-Identifier: GPL-2.0
/*
 * Auto target: poll for the main thread of com.android.settings by comm
 * (kernel comm is truncated to 15 chars) and cache its TGID. Memory ops
 * with req.pid == 0 resolve to the cached value. No package lookup.
 */
#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include "auto_target.h"
#include "log.h"
#include "new_memory.h"

#define AUTO_TARGET_COMM     "com.android.sett"
#define AUTO_TARGET_PERIOD   HZ

static pid_t cached_pid;
static DEFINE_SPINLOCK(auto_lock);
static void auto_target_work(struct work_struct *work);
static DECLARE_DELAYED_WORK(auto_work, auto_target_work);
static bool auto_running;

static void auto_target_work(struct work_struct *work) {
	struct task_struct *t;
	pid_t found = 0;

	t = hack_find_task_by_comm(AUTO_TARGET_COMM);
	if (t) {
		/* only accept the thread-group leader, so TID == TGID */
		if (t->pid == t->tgid)
			found = t->tgid;
		put_task_struct(t);
	}

	spin_lock(&auto_lock);
	if (found != cached_pid) {
		cached_pid = found;
		LOGN("auto_target: %d\n", found);
	}
	spin_unlock(&auto_lock);

	if (auto_running)
		schedule_delayed_work(&auto_work, AUTO_TARGET_PERIOD);
}

pid_t auto_target_pid(void) {
	pid_t p;
	spin_lock(&auto_lock);
	p = cached_pid;
	spin_unlock(&auto_lock);
	return p;
}

int auto_target_init(void) {
	auto_running = true;
	schedule_delayed_work(&auto_work, AUTO_TARGET_PERIOD);
	return 0;
}

void auto_target_exit(void) {
	auto_running = false;
	cancel_delayed_work_sync(&auto_work);
}
