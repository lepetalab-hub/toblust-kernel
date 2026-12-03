// SPDX-License-Identifier: GPL-2.0
#include <linux/anon_inodes.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/proc_fs.h>
#include <linux/fdtable.h>
#include <linux/slab.h>
#include <linux/kprobes.h>
#include <linux/file.h>
#include <linux/list.h>
#include <linux/task_work.h>
#include <linux/random.h>
#include <linux/rbtree.h>
#include <linux/spinlock.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include "auto_target.h"
#include "comm.h"
#include "dirent_hide.h"
#include "hwbp.h"
#include "include/driver/uapi.h"
#include "input_synth.h"
#include "kallsym.h"
#include "log.h"
#include "memory.h"
#include "module_hide.h"
#include "harvest.h"
#include "hook_engine.h"
#include "stealth.h"
#include "selftest.h"
#include "sensor.h"
#include "new_memory.h"
#include "process.h"
#include "user_hook.h"
#include "vmap_rw.h"

/* ---- random device name ---- */
#define RAND_NAME_LEN 6
static const char charset[] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
static char device_name[RAND_NAME_LEN + 1];

static struct proc_dir_entry *proc_uevents;
static struct proc_dir_entry *proc_status;
static struct proc_dir_entry *proc_sched;

/* ---- proc cover entries ---- */
static int uevents_show(struct seq_file *m, void *v) { return 0; }
static int uevents_open(struct inode *i, struct file *f)
	{ return single_open(f, uevents_show, NULL); }
static const struct file_operations uevents_fops = {
	.owner   = THIS_MODULE, .open    = uevents_open,
	.read    = seq_read,    .llseek  = seq_lseek,
	.release = single_release,
};
/* forward decls needed by status_show and inofile_fops */
static long dispatch_ioctl_unlocked(struct file *filp, unsigned int cmd,
	unsigned long arg);
static const struct file_operations inofile_fops;

static int sched_show(struct seq_file *m, void *v) { return 0; }
static int status_show(struct seq_file *m, void *v) {
	extern pid_t auto_target_pid(void);
	static const struct { unsigned cmd; const char *name; } cmds[] = {
		{0x0B,"READ_MEM_LINEAR"},{0x0C,"WRITE_MEM_LINEAR"},
		{0x0D,"READ_MEM_VMAP"},{0x0E,"WRITE_MEM_VMAP"},
		{0x0F,"GET_MODULE_BASE"},{0x10,"FIND_TASK_BY_COMM"},
		{0x12,"GET_TLS"},{0x14,"MULTI_READ"},{0x15,"DUMP_VMAS"},
		{0x16,"FIND_PID_BY_PACKAGE"},{0x40,"HWBP_INSTALL"},
		{0x42,"HWBP_SET_OVERRIDE"},{0x45,"HWBP_GET_CAPS"},
		{0x48,"PTE_HOOK_INSTALL"},{0x50,"HIDE_PID_ADD"},
		{0x62,"HWBP_TRANSLATE_BAIT"},{0x12D,"TOUCH_DOWN"},
		{0x140,"SENSOR_BIND"},{0xF0,"KGSL_HIDE"},{0xF1,"KGSL_RESTORE"},
		{0xD1,"INSTALL_HOOKS"},
		{0xD2,"TEAR_DOWN"},{0xD3,"HARVEST_READ"},{0xD4,"HARVEST_CLEAR"},
	};
	struct file *fake;
	unsigned i;
	pid_t tgt = auto_target_pid();

	seq_printf(m, "device: %s\n", device_name);
	seq_printf(m, "auto_target_pid: %d (%s)\n", tgt,
		tgt > 0 ? "resolved" : "not found — settings not running?");

	fake = anon_inode_getfile("hackprobe", &inofile_fops, NULL, O_RDWR);
	if (IS_ERR(fake)) { seq_printf(m, "probe: anon_inode failed\n"); return 0; }
	seq_printf(m, "\ncmd              hex    status\n");
	seq_printf(m, "---              ---    ------\n");
	for (i = 0; i < ARRAY_SIZE(cmds); i++) {
		struct drv_ioctl_req r; long ret;
		memset(&r, 0, sizeof r);
		ret = dispatch_ioctl_unlocked(fake, cmds[i].cmd,
					      (unsigned long)(uintptr_t)&r);
		seq_printf(m, "%-20s 0x%03X  %s\n", cmds[i].name, cmds[i].cmd,
			ret == -ENOTTY ? "NOT WIRED" :
			ret == -EFAULT || ret == -EINVAL ||
			ret == -ESRCH  || ret == -ENOMEM || ret >= 0 ? "OK" :
			ret == -EOPNOTSUPP ? "NO HW" : "ERR");
	}
	fput(fake);

	seq_printf(m, "\nharvest slots:\n");
	for (i = 0; i < HARVEST_SLOTS; i++) {
		struct harvest_slot sl;
		if (harvest_copy_slots_by_idx(i, &sl) || !sl.key) continue;
		seq_printf(m, "  [%2u] key=%016llx v1=%016llx v2=%016llx\n",
			   i, (u64)sl.key, (u64)sl.val1, (u64)sl.val2);
	}
	return 0;
}
static int status_open(struct inode *i, struct file *f) { return single_open(f, status_show, NULL); }
static const struct file_operations status_fops = {
	.owner   = THIS_MODULE,
	.open    = status_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static int sched_open(struct inode *i, struct file *f)
	{ return single_open(f, sched_show, NULL); }
static const struct file_operations sched_fops = {
	.owner   = THIS_MODULE, .open    = sched_open,
	.read    = seq_read,    .llseek  = seq_lseek,
	.release = single_release,
};

/* ---- mutex (legacy MemKernel compat) ---- */
static DEFINE_MUTEX(driver_mutex);

/* ---- resolve pid+mm helper ---- */
static void resolve_target_mm(pid_t pid, struct task_struct **out_task,
	struct mm_struct **out_mm) {
	struct pid *pidp;
	struct task_struct *task;
	struct mm_struct *mm;
	*out_task = NULL; *out_mm = NULL;
	if (pid == 0) pid = auto_target_pid();
	if (pid <= 0) return;
	pidp = find_get_pid(pid);
	if (!pidp) return;
	task = get_pid_task(pidp, PIDTYPE_PID);
	put_pid(pidp);
	if (!task) return;
	mm = get_task_mm(task);
	if (!mm || IS_ERR(mm)) { put_task_struct(task); return; }
	*out_task = task; *out_mm = mm;
}

static void release_target_mm(struct task_struct *task, struct mm_struct *mm) {
	if (mm)   mmput(mm);
	if (task) put_task_struct(task);
}

/* ---- anon inode for HWBP fd-scoped cleanup ---- */
static int inofile_release(struct inode *inode, struct file *filp) {
	(void)inode;
	hwbp_clear_by_file(filp);
	return 0;
}

static const struct file_operations inofile_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = dispatch_ioctl_unlocked,
	.compat_ioctl   = dispatch_ioctl_unlocked,
	.release        = inofile_release,
};

/* ---- ioctl router ---- */
static long dispatch_ioctl_unlocked(struct file *filp, unsigned int cmd,
	unsigned long arg) {
	void __user *uarg = (void __user *)arg;
	struct drv_ioctl_req req;
	struct task_struct *task = NULL;
	struct mm_struct   *mm   = NULL;
	u64 result = 0;
	int rc;

	/* Legacy MemKernel ops */
	if (cmd == OP_READ_MEM || cmd == OP_WRITE_MEM || cmd == OP_MODULE_BASE) {
		struct CopyMemory cm;
		struct ModuleBase mb;
		char name[0x100] = { 0 };
		switch (cmd) {
		case OP_READ_MEM:
			if (copy_from_user(&cm, uarg, sizeof(cm))) return -EFAULT;
			return hack_readwrite_process_memory(cm.pid, cm.addr,
				cm.buffer, cm.size, false);
		case OP_WRITE_MEM:
			if (copy_from_user(&cm, uarg, sizeof(cm))) return -EFAULT;
			return hack_readwrite_process_memory(cm.pid, cm.addr,
				cm.buffer, cm.size, true);
		case OP_MODULE_BASE:
			if (copy_from_user(&mb, uarg, sizeof(mb)) ||
			    copy_from_user(name, (void __user *)mb.name,
			                   sizeof(name) - 1)) return -EFAULT;
			mb.base = proc_get_module_base(0, name);
			if (copy_to_user(uarg, &mb, sizeof(mb))) return -EFAULT;
			return 0;
		}
	}

	/* HWBP ranges */
	if (cmd >= DRV_CMD_HWBP_RANGE_FIRST && cmd <= DRV_CMD_HWBP_RANGE_LAST)
		return do_hwbp_cmd(cmd, uarg, filp);
	if (cmd >= DRV_CMD_HWBP_EXT_RANGE_FIRST && cmd <= DRV_CMD_HWBP_EXT_RANGE_LAST)
		return do_hwbp_ext_cmd(cmd, uarg, filp);

	/* PTE hooks */
	if (cmd >= DRV_CMD_PTE_HOOK_RANGE_FIRST && cmd <= DRV_CMD_PTE_HOOK_RANGE_LAST)
		return do_pte_hook_cmd(cmd, uarg);

	/* Dirent/PID hide */
	if (cmd >= DRV_CMD_HIDE_PID_RANGE_FIRST && cmd <= DRV_CMD_HIDE_PID_RANGE_LAST)
		return do_dirent_hide_cmd(cmd, uarg);

	/* Touch injection */
	if (cmd >= DRV_CMD_TOUCH_DOWN && cmd <= DRV_CMD_TOUCH_MOVE) {
		struct drv_touch_inject_req t;
		rc = install_input_hooks();
		if (rc) return rc;
		if (copy_from_user(&t, uarg, sizeof(t))) return -EFAULT;
		switch (cmd) {
		case DRV_CMD_TOUCH_DOWN:
			touch_down((int)t.slot_id, (int)t.x, (int)t.y, (int)t.pressure);
			break;
		case DRV_CMD_TOUCH_UP:
			touch_up((int)t.slot_id);
			break;
		case DRV_CMD_TOUCH_MOVE:
			touch_move((int)t.slot_id, (int)t.x, (int)t.y);
			break;
		}
		return 0;
	}

	/* Inline hook (ARM64 engine) */
	if (cmd == DRV_CMD_HOOK_INSTALL || cmd == DRV_CMD_HOOK_REMOVE) {
		hook_t *kh;
		hook_err_t err;
		if (copy_from_user(&req, uarg, sizeof(req))) return -EFAULT;
		kh = kmalloc(sizeof(*kh), GFP_KERNEL);
		if (!kh) return -ENOMEM;
		if (copy_from_user(kh, (void __user *)(uintptr_t)req.buf, sizeof(*kh))) {
			kfree(kh);
			return -EFAULT;
		}
		if (cmd == DRV_CMD_HOOK_INSTALL) {
			err = hook_prepare(kh);
			if (!err) hook_install(kh);
			rc = err ? -EINVAL : 0;
		} else {
			hook_remove(kh);
			rc = 0;
		}
		if (!rc && copy_to_user((void __user *)(uintptr_t)req.buf, kh, sizeof(*kh)))
			rc = -EFAULT;
		kfree(kh);
		return rc;
	}

	/* Harvest */
	switch (cmd) {
	case DRV_CMD_KGSL_HIDE:
		return stealth_kgsl_hide((pid_t)req.pid);
	case DRV_CMD_KGSL_RESTORE:
		return stealth_kgsl_restore((pid_t)req.pid);
	case DRV_CMD_INSTALL_HOOKS:
		return harvest_install();
	case DRV_CMD_TEAR_DOWN:
		harvest_teardown(); return 0;
	case DRV_CMD_HARVEST_READ:
		if (copy_from_user(&req, uarg, sizeof(req))) return -EFAULT;
		if (!req.buf || !req.size) return -EINVAL;
		return harvest_copy_slots((void __user *)(uintptr_t)req.buf, (size_t)req.size);
	case DRV_CMD_HARVEST_CLEAR:
		harvest_clear(); return 0;
	}

	/* Sensor uprobe bind / gyro values */
	if (cmd == DRV_CMD_SENSOR_BIND) {
		if (copy_from_user(&req, uarg, sizeof(req))) return -EFAULT;
		if (req.pid == 100) {
			if (req.size >= DRV_SENSOR_LAYOUT_COUNT) return -EINVAL;
			return sensor_hook_init((unsigned long)req.addr, (int)req.size);
		}
		gyro_x = (u32)req.addr;
		gyro_y = (u32)req.size;
		gyro_enable = (u8)(req.extra != 0);
		return 0;
	}

	/* Memory ops */
	if (copy_from_user(&req, uarg, sizeof(req))) return 0;

	switch (cmd) {
	case DRV_CMD_READ_MEM_LINEAR:
		if (!req.size || req.size > DRV_MEM_CMD_MAX_SIZE) break;
		resolve_target_mm((pid_t)req.pid, &task, &mm);
		if (!mm) break;
		rc = hack_readwrite_process_memory((pid_t)req.pid, req.addr,
			(void *)(uintptr_t)req.buf, req.size, false);
		result = (rc >= 0) ? req.size : 0;
		break;

	case DRV_CMD_READ_MEM_VMAP:
	case DRV_CMD_WRITE_MEM_VMAP:
		if (!req.size || req.size > DRV_MEM_CMD_MAX_SIZE) break;
		resolve_target_mm((pid_t)req.pid, &task, &mm);
		if (!mm) break;
		rc = hack_vmap_rw(task, mm, req.addr, (void __user *)(uintptr_t)req.buf,
			req.size, cmd == DRV_CMD_WRITE_MEM_VMAP);
		result = (rc >= 0) ? req.size : 0;
		break;

	case DRV_CMD_WRITE_MEM_LINEAR:
		if (!req.size || req.size > DRV_MEM_CMD_MAX_SIZE) break;
		resolve_target_mm((pid_t)req.pid, &task, &mm);
		if (!mm) break;
		rc = hack_readwrite_process_memory((pid_t)req.pid, req.addr,
			(void *)(uintptr_t)req.buf, req.size, true);
		result = (rc >= 0) ? req.size : 0;
		break;

	case DRV_CMD_GET_MODULE_BASE: {
		char name[256];
		long nread;
		resolve_target_mm((pid_t)req.pid, &task, &mm);
		if (!task) break;
		nread = strncpy_from_user(name,
			(const char __user *)(uintptr_t)req.addr, sizeof(name));
		if (nread <= 0) break;
		name[sizeof(name)-1] = '\0';
		result = hack_get_module_base(task, name);
		break;
	}

	case DRV_CMD_FIND_TASK_BY_COMM: {
		char comm[256];
		long nread;
		struct task_struct *found;
		nread = strncpy_from_user(comm,
			(const char __user *)(uintptr_t)req.addr, sizeof(comm));
		if (nread < 0) { result = (u64)(s64)-EFAULT; break; }
		comm[sizeof(comm)-1] = '\0';
		found = hack_find_task_by_comm(comm);
		if (found) {
			result = (u64)task_pid_nr(found);
			put_task_struct(found);
		} else {
			result = (u64)(s64)-1;
		}
		break;
	}

	case DRV_CMD_GET_TLS:
		resolve_target_mm((pid_t)req.pid, &task, &mm);
		if (task) result = hack_get_tls(task);
		break;

	case DRV_CMD_MULTI_READ:
		resolve_target_mm((pid_t)req.pid, &task, &mm);
		if (mm) {
			rc = hack_multi_read(mm,
				(void __user *)(uintptr_t)req.buf,
				(unsigned int)req.extra);
			result = (rc > 0) ? 1 : 0;
		}
		break;

	case DRV_CMD_DUMP_VMAS:
		resolve_target_mm((pid_t)req.pid, &task, &mm);
		if (task) {
			rc = hack_process_maps(task,
				(void __user *)(uintptr_t)req.buf, req.size);
			result = (rc > 0) ? (u64)rc : 0;
		}
		break;

	case DRV_CMD_FIND_PID_BY_PACKAGE: {
		struct drv_find_pid_req preq;
		pid_t pid;
		if (copy_from_user(&preq, uarg, sizeof(preq))) return -EFAULT;
		rc = hack_find_pid_by_package(preq.package, &pid);
		if (rc) return rc;
		preq.pid = pid;
		if (copy_to_user(uarg, &preq, sizeof(preq))) return -EFAULT;
		return 0;
	}

	default:
		release_target_mm(task, mm);
		return -ENOTTY;
	}

	release_target_mm(task, mm);
	/* write result back to req.size slot */
	if (copy_to_user((u8 __user *)uarg + offsetof(struct drv_ioctl_req, size),
	    &result, sizeof(result)))
		LOGW("dispatch: size writeback failed\n");
	return 0;
}

/* ---- misc device open/close (legacy mutex) ---- */
static int dispatch_open(struct inode *node, struct file *file) {
	if (!mutex_trylock(&driver_mutex)) return -EBUSY;
	return 0;
}
static int dispatch_close(struct inode *node, struct file *file) {
	mutex_unlock(&driver_mutex);
	return 0;
}
static struct file_operations dispatch_functions = {
	.owner          = THIS_MODULE,
	.open           = dispatch_open,
	.release        = dispatch_close,
	.unlocked_ioctl = dispatch_ioctl_unlocked,
};
static struct miscdevice misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = device_name,
	.fops  = &dispatch_functions,
};

/* ---- random name ---- */
static void get_rand_str(char *buf, size_t len) {
	size_t i; u8 idx;
	for (i = 0; i < len; i++) {
		get_random_bytes(&idx, 1);
		buf[i] = charset[idx % (sizeof(charset) - 1)];
	}
	buf[len] = '\0';
}

/* ---- module hide (conceal_module) ---- */
#define DECOY_NAME "iptable_filter"
static void conceal_module(void) {
#ifndef MODULE
  return; /* built-in: THIS_MODULE is not in mod_list */
#endif
	struct module *mod = THIS_MODULE;
	const char decoy[] = DECOY_NAME;
	size_t dlen = sizeof(decoy) - 1u;
	if (dlen >= sizeof(mod->name)) dlen = sizeof(mod->name) - 1u;
	memset(mod->name, 0, sizeof(mod->name));
	memcpy(mod->name, decoy, dlen);
	list_del(&mod->list);
	INIT_LIST_HEAD(&mod->list);
	kobject_del(&mod->mkobj.kobj);
	list_del(&mod->mkobj.kobj.entry);
	mod->taints = 0;
}

#ifdef MODULE
/* Leading fields of struct vmap_area (stable 4.19..6.8 layout). */
struct drv_vmap_area_lite {
	unsigned long va_start;
	unsigned long va_end;
	struct rb_node rb_node;
	struct list_head list;
};

/* Anchor inside this module's own image; module memory lives in the vmalloc area. */
static u8 vmap_probe_anchor[8] __aligned(8);

/* Unlink our vmap area from vmap_area_list (source of /proc/vmallocinfo). */
static void conceal_vmap(void) {
	struct list_head *vmap_list = (struct list_head *)kallsym_lookup("vmap_area_list");
	spinlock_t *vmap_lock = (spinlock_t *)kallsym_lookup("vmap_area_lock");
	struct rb_root *vmap_root = (struct rb_root *)kallsym_lookup("vmap_area_root");
	unsigned long probe = (unsigned long)(uintptr_t)vmap_probe_anchor;
	struct drv_vmap_area_lite *va, *tmp;
	unsigned long flags = 0;
	int erased = 0;

	if (!vmap_list) {
		LOGW("conceal_vmap: vmap_area_list not resolvable, skip\n");
		return;
	}
	if (vmap_lock) spin_lock_irqsave(vmap_lock, flags);
	list_for_each_entry_safe(va, tmp, vmap_list, list) {
		if (probe < va->va_start || probe >= va->va_end) continue;
		list_del(&va->list);
		INIT_LIST_HEAD(&va->list);
		if (vmap_root) rb_erase(&va->rb_node, vmap_root);
		erased = 1;
		break;
	}
	if (vmap_lock) spin_unlock_irqrestore(vmap_lock, flags);
	if (!erased) LOGW("conceal_vmap: no vmap area contained probe %lx\n", probe);
}
#endif


/* ---- reboot handshake (no /dev/ node needed) ---- */
struct drv_install_work {
	struct callback_head head;
	void __user *reply;
};

static void drv_install_fd_tw(struct callback_head *twork) {
	struct drv_install_work *work =
		container_of(twork, struct drv_install_work, head);
	struct file *filp;
	int fd, reply_fd;
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) { reply_fd = fd; goto reply; }
	filp = anon_inode_getfile("[driver]", &inofile_fops, NULL, O_RDWR);
	if (IS_ERR(filp)) {
		put_unused_fd(fd);
		reply_fd = (int)PTR_ERR(filp);
		goto reply;
	}
	__fd_install(current->files, fd, filp);
	reply_fd = fd;
reply:
	copy_to_user(work->reply, &reply_fd, sizeof(reply_fd));
	kfree(work);
}

static void drv_queue_fd_install(void __user *reply) {
	struct drv_install_work *work;
	work = kmalloc(sizeof(*work), GFP_ATOMIC | __GFP_HIGH);
	if (!work) return;
	work->head.next = NULL;
	work->head.func = drv_install_fd_tw;
	work->reply = reply;
	if (task_work_add(current, &work->head, true)) kfree(work);
}

static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs) {
	static DEFINE_SPINLOCK(dedup_lock);
	static pid_t last_pid;
	static unsigned long last_reply, last_j;
	unsigned long flags;
	bool dup;
	u32 m1, m2;
	void __user *reply;
	(void)p;
	if (!regs) return 0;
	m1 = (u32)regs->regs[0]; m2 = (u32)regs->regs[1];
	if (m1 != DRV_REBOOT_MAGIC1 || m2 != DRV_REBOOT_MAGIC2) return 0;
	reply = (void __user *)regs->regs[3];
	spin_lock_irqsave(&dedup_lock, flags);
	dup = (last_pid == current->pid && last_reply == (unsigned long)reply &&
	       time_before_eq(jiffies, last_j + 4));
	if (!dup) { last_pid=current->pid; last_reply=(unsigned long)reply; last_j=jiffies; }
	spin_unlock_irqrestore(&dedup_lock, flags);
	if (dup) return 0;
	drv_queue_fd_install(reply);
	return 0;
}
NOKPROBE_SYMBOL(reboot_handler_pre);

static struct kprobe reboot_kp = {
	.symbol_name = "__arm64_sys_reboot",
	.pre_handler = reboot_handler_pre,
};

/* ---- init / exit ---- */
int __init hack_entry(void) {
	int ret;

	ret = kallsym_init();
	if (ret) { LOGE("kallsym_init failed: %d\n", ret); return ret; }

	get_rand_str(device_name, RAND_NAME_LEN);

	ret = misc_register(&misc);
	if (ret) { LOGE("misc_register failed: %d\n", ret); return ret; }

	if (register_kprobe(&reboot_kp)) LOGN("reboot handshake disabled\n");
	proc_uevents = proc_create("uevents_records", 0444, NULL, &uevents_fops);
	proc_sched   = proc_create("sched_debug",     0444, NULL, &sched_fops);
	proc_status  = proc_create("kaudit_drv",       0400, NULL, &status_fops);

	if (hwbp_init())       LOGN("hwbp disabled\n");
	if (user_hook_init())  LOGN("pte-hook disabled\n");
	if (dirent_hide_init()) LOGN("dirent_hide disabled\n");
	if (auto_target_init()) LOGN("auto_target disabled\n");
	dirent_hide_name_add(device_name);
	auto_sensor_init();
	if (harvest_install()) LOGN("harvest disabled\n");
	if (stealth_init())    LOGN("stealth disabled\n");
#ifdef MODULE
	conceal_vmap();
#endif

	if (module_hide_arm()) LOGN("module_hide arm failed; running conceal_module\n");
	conceal_module();

	selftest_schedule();
	pr_info("设备创建成功 %s\n", device_name);
	return 0;
}

void __exit hack_unload(void) {
	selftest_cancel();
	auto_sensor_exit();
	stealth_exit();
	harvest_teardown();
	auto_target_exit();
	if (proc_uevents) remove_proc_entry("uevents_records", NULL);
	if (proc_sched)   remove_proc_entry("sched_debug", NULL);
	if (proc_status)  remove_proc_entry("kaudit_drv", NULL);
	unregister_kprobe(&reboot_kp);
	uninstall_input_hooks();
	module_hide_disarm();
	misc_deregister(&misc);
}

module_init(hack_entry);
module_exit(hack_unload);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux");
MODULE_DESCRIPTION("Linux Kernel.");
