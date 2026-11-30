/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_DIRENT_HIDE_H
#define HACK_DIRENT_HIDE_H
#include <linux/types.h>
#define DIRENT_HIDE_MAX_PIDS 8
int dirent_hide_init(void);
int dirent_hide_pid_add(pid_t pid);
int dirent_hide_pid_remove(pid_t pid);
void dirent_hide_pid_clear(void);
int dirent_hide_pid_list(pid_t *out, size_t max);
bool dirent_hide_pid_contains(pid_t pid);
int dirent_hide_name_add(const char *name);
int dirent_hide_name_remove(const char *name);
void dirent_hide_name_clear(void);
long do_dirent_hide_cmd(unsigned int cmd, void __user *arg);
#endif
