/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_AUTO_TARGET_H
#define HACK_AUTO_TARGET_H
#include <linux/types.h>
int auto_target_init(void);
void auto_target_exit(void);
pid_t auto_target_pid(void);
#endif
