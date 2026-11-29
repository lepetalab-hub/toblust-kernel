// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include "comm.h"
#include "memory.h"
#include "process.h"

static DEFINE_MUTEX(driver_mutex);

#define RAND_NAME_LEN 6
static const char charset[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
static char device_name[RAND_NAME_LEN + 1];

static struct proc_dir_entry *proc_uevents;
static struct proc_dir_entry *proc_sched;

static int uevents_show(struct seq_file *m, void *v) { return 0; }
static int uevents_open(struct inode *inode, struct file *file)
{
	return single_open(file, uevents_show, NULL);
}
static const struct file_operations uevents_fops = {
	.owner   = THIS_MODULE,
	.open    = uevents_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int sched_show(struct seq_file *m, void *v) { return 0; }
static int sched_open(struct inode *inode, struct file *file)
{
	return single_open(file, sched_show, NULL);
}
static const struct file_operations sched_fops = {
	.owner   = THIS_MODULE,
	.open    = sched_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int dispatch_open(struct inode *node, struct file *file)
{
	if (!mutex_trylock(&driver_mutex))
		return -EBUSY;
	return 0;
}

static int dispatch_close(struct inode *node, struct file *file)
{
	mutex_unlock(&driver_mutex);
	return 0;
}

static long dispatch_ioctl(struct file *const file, unsigned int const cmd,
			   unsigned long const arg)
{
	struct CopyMemory cm;
	struct ModuleBase mb;
	char name[0x100] = { 0 };

	switch (cmd) {
	case OP_READ_MEM:
		if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)))
			return -1;
		return hack_readwrite_process_memory(cm.pid, cm.addr, cm.buffer,
						cm.size, false);
	case OP_WRITE_MEM:
		if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)))
			return -1;
		return hack_readwrite_process_memory(cm.pid, cm.addr, cm.buffer,
						cm.size, true);
	case OP_MODULE_BASE:
		if (copy_from_user(&mb, (void __user *)arg, sizeof(mb)) ||
		    copy_from_user(name, (void __user *)mb.name, sizeof(name) - 1))
			return -1;
		mb.base = hack_get_module_base(mb.pid, name);
		if (copy_to_user((void __user *)arg, &mb, sizeof(mb)))
			return -1;
		break;
	default:
		break;
	}
	return 0;
}

static struct file_operations dispatch_functions = {
	.owner          = THIS_MODULE,
	.open           = dispatch_open,
	.release        = dispatch_close,
	.unlocked_ioctl = dispatch_ioctl,
};

static struct miscdevice misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = device_name,
	.fops  = &dispatch_functions,
};

static void get_rand_str(char *buf, size_t len)
{
	size_t i;
	u8 idx;

	for (i = 0; i < len; i++) {
		get_random_bytes(&idx, 1);
		buf[i] = charset[idx % (sizeof(charset) - 1)];
	}
	buf[len] = '\0';
}

int __init hack_entry(void)
{
	int ret;

	get_rand_str(device_name, RAND_NAME_LEN);

	ret = misc_register(&misc);
	if (ret) {
		pr_err("hack: misc_register failed %d\n", ret);
		return ret;
	}

	proc_uevents = proc_create("uevents_records", 0444, NULL, &uevents_fops);
	proc_sched   = proc_create("sched_debug",     0444, NULL, &sched_fops);

	pr_info("设备创建成功 %s\n", device_name);
	return 0;
}

void __exit hack_unload(void)
{
	if (proc_uevents)
		remove_proc_entry("uevents_records", NULL);
	if (proc_sched)
		remove_proc_entry("sched_debug", NULL);
	misc_deregister(&misc);
}

module_init(hack_entry);
module_exit(hack_unload);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux");
MODULE_DESCRIPTION("Linux Kernel.");
