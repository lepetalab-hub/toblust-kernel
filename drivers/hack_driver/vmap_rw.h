/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_VMAP_RW_H
#define HACK_VMAP_RW_H
#include <linux/sched.h>
#include <linux/mm_types.h>
#include <linux/types.h>
#include <linux/uaccess.h>
int hack_vmap_rw(struct task_struct *task, struct mm_struct *mm,
		 u64 addr, void __user *buf, size_t size, bool write);
#endif
