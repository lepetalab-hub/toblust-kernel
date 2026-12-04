#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/mm.h>
#include "comm.h"
#include "memory.h"
#include "process.h"

#define OP_CMD_READ 601
#define OP_CMD_WRITE 602
#define OP_CMD_BASE 603

static int handler_ioctl_pre(struct kprobe *p, struct pt_regs *kregs)
{
	unsigned int cmd = (unsigned int)kregs->regs[1];
	unsigned long arg = (unsigned long)kregs->regs[2];
	static COPY_MEMORY cm;
	static MODULE_BASE mb;
	static char name[0x100] = {0};

	if (cmd >= OP_CMD_READ && cmd <= OP_CMD_BASE) {
		switch (cmd) {
		case OP_CMD_READ:
			if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)) != 0)
				return 0;
			read_process_memory(cm.pid, cm.addr, cm.buffer, cm.size);
			break;
		case OP_CMD_WRITE:
			if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)) != 0)
				return 0;
			write_process_memory(cm.pid, cm.addr, cm.buffer, cm.size);
			break;
		case OP_CMD_BASE:
			if (copy_from_user(&mb, (void __user *)arg, sizeof(mb)) != 0 ||
			    copy_from_user(name, (void __user *)mb.name, sizeof(name) - 1) != 0)
				return 0;
			mb.base = get_module_base(mb.pid, name);
			copy_to_user((void __user *)arg, &mb, sizeof(mb));
			break;
		default:
			break;
		}
	}
	return 0;
}

static struct kprobe kp = {
	.symbol_name = "inet_ioctl",
	.pre_handler = handler_ioctl_pre,
};

static int __init hook_ioctl_init(void)
{
	if (register_kprobe(&kp) < 0) {
		pr_err("hook_ioctl: kprobe register failed\n");
		return -1;
	}
	pr_info("hook_ioctl: loaded\n");
	return 0;
}

static void __exit hook_ioctl_exit(void)
{
	unregister_kprobe(&kp);
	pr_info("hook_ioctl: unloaded\n");
}

module_init(hook_ioctl_init);
module_exit(hook_ioctl_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ioctl kprobe memory bridge");
