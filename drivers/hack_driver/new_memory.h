/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_NEW_MEMORY_H
#define HACK_NEW_MEMORY_H
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/types.h>

int hack_multi_read(struct mm_struct *mm, void __user *descs, unsigned int count);
u64 hack_get_module_base(struct task_struct *task, const char *name);
struct task_struct *hack_find_task_by_comm(const char *comm);
int hack_find_pid_by_package(const char *package, pid_t *out_pid);
int hack_process_maps(struct task_struct *task, void __user *u_buf, size_t cap);
u64 hack_get_tls(struct task_struct *task);
#endif
