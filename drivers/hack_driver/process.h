#ifndef HACK_PROCESS_H
#define HACK_PROCESS_H

#include <linux/kernel.h>
#include <linux/sched.h>

#define ARC_PATH_MAX 256

uintptr_t proc_get_module_base(pid_t pid, char *name);

#endif
