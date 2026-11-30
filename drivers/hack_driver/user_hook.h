/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_USER_HOOK_H
#define HACK_USER_HOOK_H
#include <linux/types.h>
int user_hook_init(void);
long do_pte_hook_cmd(unsigned int cmd, void __user *arg);
#endif
