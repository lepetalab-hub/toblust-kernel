#ifndef HACK_MEM_H
#define HACK_MEM_H

#include <linux/kernel.h>
#include <linux/sched.h>

ssize_t hack_readwrite_process_memory(pid_t pid, uintptr_t addr, void *buffer, size_t size, bool iswrite);

#endif
