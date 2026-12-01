// SPDX-License-Identifier: GPL-2.0
// AArch64 hardware breakpoint/watchpoint — 4.19 compat port.
// 4.19 uses down_read(&mm->mmap_sem) instead of mmap_read_lock().
// register_user_hw_breakpoint() signature: (attr, handler, ctx, task).
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/ktime.h>
#include <linux/sched/mm.h>
#include <linux/fs.h>
#include <linux/hw_breakpoint.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <asm/cputype.h>
#include <asm/sysreg.h>
#include "include/driver/uapi.h"
#include "hwbp.h"
#include "kallsym.h"
#include "log.h"
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 1, 0)
#define kernel_siginfo siginfo
#endif

/* 4.19 uses mmap_sem; 5.8+ uses mmap_lock. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/mmap_lock.h>
#define DRV_MMAP_READ_LOCK(mm)   mmap_read_lock(mm)
#define DRV_MMAP_READ_UNLOCK(mm) mmap_read_unlock(mm)
#else
#define DRV_MMAP_READ_LOCK(mm)   down_read(&(mm)->mmap_sem)
#define DRV_MMAP_READ_UNLOCK(mm) up_read(&(mm)->mmap_sem)
#endif

typedef struct perf_event *(*drv_reg_bp_fn_t)(struct perf_event_attr *attr,
	perf_overflow_handler_t handler, void *context,
	struct task_struct *task);
typedef void (*drv_unreg_bp_fn_t)(struct perf_event *bp);
typedef int (*drv_modify_bp_fn_t)(struct perf_event *bp,
	struct perf_event_attr *attr);
typedef int (*drv_access_remote_vm_fn_t)(struct mm_struct *mm,
	unsigned long addr, void *buf, int len, unsigned int gup_flags);

static drv_reg_bp_fn_t    drv_reg_bp_ptr;
static drv_unreg_bp_fn_t  drv_unreg_bp_ptr;
static drv_modify_bp_fn_t drv_modify_bp_ptr;
static drv_access_remote_vm_fn_t drv_access_remote_vm_ptr;
static bool hwbp_initialized;
static bool hwbp_ready;

static struct perf_event *drv_reg_bp(struct perf_event_attr *attr,
	perf_overflow_handler_t handler, void *ctx, struct task_struct *task) {
	return drv_reg_bp_ptr(attr, handler, ctx, task);
}
static void drv_unreg_bp(struct perf_event *bp) { drv_unreg_bp_ptr(bp); }
static int drv_modify_bp(struct perf_event *bp, struct perf_event_attr *attr) {
	return drv_modify_bp_ptr(bp, attr); }

struct hwbp_tracker {
	struct list_head node;
	struct pid       *pid_ref;
	struct mm_struct *mm;
	struct perf_event *bp;
	u64   addr;
	u32   bp_len;
	u32   bp_type;
	u32   pass_through;
	u32   orphaned;
	u32   flags;
	struct file *owner_file;
	spinlock_t   override_lock;
	u32   override_count;
	struct drv_hwbp_reg_override overrides[DRV_HWBP_MAX_OVERRIDES];
	spinlock_t   ring_lock;
	struct drv_hwbp_hit ring[DRV_HWBP_HIT_RING_SLOTS];
	u32   ring_head;
	u32   ring_tail;
	u32   ring_count;
	u64   ring_tail_seq;
	u32   tracker_id;
	u32   sample_every;
	u32   sample_counter;
	u32   has_condition;
	u32   cond_op;
	u32   cond_reg;
	u64   cond_value;
	s32   bypass_pid;
	raw_spinlock_t notify_lock;
	struct pid *notify_pid_ref;
	int   notify_signal;
	u32   notify_in_flight;
	u32   wp_disable_pending;
};

#define HWBP_DEFAULT_SIGNAL 43

static LIST_HEAD(hwbp_trackers);
static DEFINE_MUTEX(hwbp_mutex);
static atomic_t hwbp_tracker_id_seq = ATOMIC_INIT(1);
static u32 hwbp_num_brps;
static u32 hwbp_num_wrps;

struct hwbp_notify_work {
	struct work_struct work;
	struct pid *pid;
	int signal_no;
	int bp_id;
};

struct hwbp_disable_work {
	struct work_struct work;
	u32 tracker_id;
};

static void hwbp_tracker_free(struct hwbp_tracker *tr) {
	if (!tr) return;
	if (tr->mm) mmdrop(tr->mm);
	if (tr->pid_ref) put_pid(tr->pid_ref);
	if (tr->notify_pid_ref) put_pid(tr->notify_pid_ref);
	kfree(tr);
}

static void hwbp_unregister_and_free(struct hwbp_tracker *tr) {
	if (tr->bp) drv_unreg_bp(tr->bp);
	hwbp_tracker_free(tr);
}

static struct hwbp_tracker *hwbp_lookup_locked(struct pid *pid_ref, u64 addr,
	struct file *owner) {
	struct hwbp_tracker *tr;
	list_for_each_entry(tr, &hwbp_trackers, node) {
		if (tr->pid_ref != pid_ref || tr->addr != addr) continue;
		if (owner && tr->owner_file != owner) continue;
		return tr;
	}
	return NULL;
}

static void hwbp_ring_push(struct hwbp_tracker *tr, const struct pt_regs *regs) {
	struct drv_hwbp_hit *hit;
	unsigned long flags;
	u32 i;
	spin_lock_irqsave(&tr->ring_lock, flags);
	hit = &tr->ring[tr->ring_head];
	memset(hit, 0, sizeof(*hit));
	hit->timestamp_ns = ktime_get_boot_ns();
	hit->pc    = regs->pc;
	hit->sp    = regs->sp;
	hit->pstate = regs->pstate;
	for (i = 0; i < 31; i++) hit->x[i] = regs->regs[i];
	tr->ring_head = (tr->ring_head + 1u) % DRV_HWBP_HIT_RING_SLOTS;
	if (tr->ring_count < DRV_HWBP_HIT_RING_SLOTS) {
		tr->ring_count++;
	} else {
		tr->ring_tail = (tr->ring_tail + 1u) % DRV_HWBP_HIT_RING_SLOTS;
		tr->ring_tail_seq++;
	}
	spin_unlock_irqrestore(&tr->ring_lock, flags);
}

static bool hwbp_condition_matches(struct hwbp_tracker *tr,
	const struct pt_regs *regs) {
	unsigned long flags;
	u32 active, reg, op;
	u64 want, v;
	spin_lock_irqsave(&tr->override_lock, flags);
	active = tr->has_condition;
	reg    = tr->cond_reg;
	op     = tr->cond_op;
	want   = tr->cond_value;
	spin_unlock_irqrestore(&tr->override_lock, flags);
	if (!active) return true;
	if (reg > 30u) return true;
	v = regs->regs[reg];
	switch (op) {
	case DRV_HWBP_COND_EQ: return v == want;
	case DRV_HWBP_COND_NE: return v != want;
	case DRV_HWBP_COND_LT: return (s64)v < (s64)want;
	case DRV_HWBP_COND_LE: return (s64)v <= (s64)want;
	case DRV_HWBP_COND_GT: return (s64)v > (s64)want;
	case DRV_HWBP_COND_GE: return (s64)v >= (s64)want;
	default: return true;
	}
}

static void hwbp_apply_gp(struct pt_regs *regs,
	const struct drv_hwbp_reg_override *ov, u32 count) {
	u32 i;
	for (i = 0; i < count; i++) {
		if (ov[i].kind == DRV_HWBP_REG_X && ov[i].index <= 30u)
			regs->regs[ov[i].index] = ov[i].value;
		else if (ov[i].kind == DRV_HWBP_REG_PC)
			regs->pc = ov[i].value;
	}
}

static void hwbp_notify_worker(struct work_struct *w) {
	struct hwbp_notify_work *nw = container_of(w, struct hwbp_notify_work, work);
	struct task_struct *leader, *t, *chosen = NULL;
	struct kernel_siginfo info;
	int rc = -ESRCH;
	if (!nw->pid) goto out;
	memset(&info, 0, sizeof(info));
	info.si_signo = nw->signal_no;
	info.si_code  = SI_QUEUE;
	info.si_int   = nw->bp_id;
	leader = get_pid_task(nw->pid, PIDTYPE_TGID);
	if (!leader) leader = get_pid_task(nw->pid, PIDTYPE_PID);
	if (leader) {
		rcu_read_lock();
		for_each_thread(leader, t) {
			if (!sigismember(&t->blocked, nw->signal_no)) { chosen = t; break; }
		}
		if (!chosen) chosen = leader;
		get_task_struct(chosen);
		rcu_read_unlock();
		rc = send_sig_info(nw->signal_no, &info, chosen);
		put_task_struct(chosen);
		put_task_struct(leader);
	}
	if (rc) LOGW_RL("hwbp: notify deliver sig=%d rc=%d\n", nw->signal_no, rc);
	{ struct hwbp_tracker *tr;
	  mutex_lock(&hwbp_mutex);
	  list_for_each_entry(tr, &hwbp_trackers, node) {
		if ((int)tr->tracker_id == nw->bp_id) { WRITE_ONCE(tr->notify_in_flight, 0u); break; }
	  }
	  mutex_unlock(&hwbp_mutex); }
	put_pid(nw->pid);
out:
	kfree(nw);
}

static void hwbp_wp_disable_worker(struct work_struct *w) {
	struct hwbp_disable_work *dw = container_of(w, struct hwbp_disable_work, work);
	struct hwbp_tracker *tr;
	mutex_lock(&hwbp_mutex);
	list_for_each_entry(tr, &hwbp_trackers, node) {
		if (tr->tracker_id != dw->tracker_id) continue;
		if (!READ_ONCE(tr->wp_disable_pending)) break;
		if (tr->bp && !READ_ONCE(tr->orphaned)) {
			struct perf_event_attr attr = tr->bp->attr;
			WRITE_ONCE(tr->orphaned, 1u);
			attr.disabled = 1;
			drv_modify_bp(tr->bp, &attr);
		}
		WRITE_ONCE(tr->wp_disable_pending, 0u);
		break;
	}
	mutex_unlock(&hwbp_mutex);
	kfree(dw);
}

static void hwbp_maybe_notify(struct hwbp_tracker *tr) {
	struct hwbp_notify_work *nw;
	struct pid *pid_ref = NULL;
	int signal_no;
	unsigned long flags;
	if (!(tr->flags & DRV_HWBP_FLAG_NOTIFY)) return;
	if (cmpxchg(&tr->notify_in_flight, 0u, 1u) != 0u) return;
	raw_spin_lock_irqsave(&tr->notify_lock, flags);
	if (tr->notify_pid_ref) pid_ref = get_pid(tr->notify_pid_ref);
	signal_no = tr->notify_signal;
	raw_spin_unlock_irqrestore(&tr->notify_lock, flags);
	if (!pid_ref) { WRITE_ONCE(tr->notify_in_flight, 0u); return; }
	nw = kmalloc(sizeof(*nw), GFP_ATOMIC);
	if (!nw) { put_pid(pid_ref); WRITE_ONCE(tr->notify_in_flight, 0u); return; }
	nw->pid = pid_ref;
	nw->signal_no = signal_no ? signal_no : HWBP_DEFAULT_SIGNAL;
	nw->bp_id = (int)tr->tracker_id;
	INIT_WORK(&nw->work, hwbp_notify_worker);
	queue_work(system_wq, &nw->work);
}

static void hwbp_wp_schedule_disable(struct hwbp_tracker *tr) {
	struct hwbp_disable_work *dw;
	if (cmpxchg(&tr->wp_disable_pending, 0u, 1u) != 0u) return;
	dw = kmalloc(sizeof(*dw), GFP_ATOMIC);
	if (!dw) { WRITE_ONCE(tr->wp_disable_pending, 0u); return; }
	dw->tracker_id = tr->tracker_id;
	INIT_WORK(&dw->work, hwbp_wp_disable_worker);
	queue_work(system_wq, &dw->work);
}

static void hwbp_handler(struct perf_event *bp, struct perf_sample_data *data,
	struct pt_regs *regs) {
	struct hwbp_tracker *tr;
	struct drv_hwbp_reg_override ov[DRV_HWBP_MAX_OVERRIDES];
	unsigned long flags;
	u32 count;
	(void)data;
	if (!bp || !regs) return;
	tr = bp->overflow_handler_context;
	if (!tr) return;
	if (unlikely(READ_ONCE(tr->orphaned) || current->mm != tr->mm)) {
		WRITE_ONCE(tr->orphaned, 1u);
		{ struct perf_event_attr a = bp->attr; a.disabled = 1; drv_modify_bp(bp, &a); }
		return;
	}
	{ s32 by = READ_ONCE(tr->bypass_pid);
	  if (by && by == (s32)current->tgid) { cmpxchg(&tr->bypass_pid, by, 0); return; } }
	{ u32 every = READ_ONCE(tr->sample_every);
	  if (every && (++tr->sample_counter % every != 0)) return; }
	if (!hwbp_condition_matches(tr, regs)) return;
	spin_lock_irqsave(&tr->override_lock, flags);
	count = tr->override_count;
	memcpy(ov, tr->overrides, sizeof(ov));
	spin_unlock_irqrestore(&tr->override_lock, flags);
	if (!(tr->flags & DRV_HWBP_FLAG_TIMING_BYPASS)) {
		hwbp_ring_push(tr, regs);
		hwbp_maybe_notify(tr);
	}
	hwbp_apply_gp(regs, ov, count);
	if (tr->bp_type != DRV_HWBP_TYPE_X) { hwbp_wp_schedule_disable(tr); return; }
	if (!tr->pass_through) {
		bool has_pc = false;
		u32 i;
		for (i = 0; i < count; i++) if (ov[i].kind == DRV_HWBP_REG_PC) { has_pc = true; break; }
		if (!has_pc) regs->pc = regs->regs[30];
	}
}
NOKPROBE_SYMBOL(hwbp_handler);

static int hwbp_validate_address(struct mm_struct *mm, unsigned long addr,
	u32 bp_type, u32 bp_len) {
	struct vm_area_struct *vma;
	int rc = 0;
	u32 align = (bp_type == DRV_HWBP_TYPE_X) ? 4u : bp_len;
	if (!addr || (addr & (align - 1u))) return -EINVAL;
	DRV_MMAP_READ_LOCK(mm);
	vma = find_vma(mm, addr);
	if (!vma || addr < vma->vm_start || addr + bp_len > vma->vm_end ||
	    (vma->vm_flags & (VM_IO | VM_PFNMAP)))
		rc = -EFAULT;
	else if (bp_type == DRV_HWBP_TYPE_X && !(vma->vm_flags & VM_EXEC))
		rc = -EFAULT;
	DRV_MMAP_READ_UNLOCK(mm);
	return rc;
}

static long hwbp_install(void __user *arg, struct file *owner) {
	struct drv_hwbp_install_req req;
	struct hwbp_tracker *tr, *existing;
	struct perf_event_attr attr;
	struct task_struct *task;
	struct mm_struct *mm;
	struct pid *pid_ref;
	int rc;

	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0) return -EINVAL;
	if (!req.bp_type) req.bp_type = DRV_HWBP_TYPE_X;
	if (!req.bp_len)  req.bp_len  = DRV_HWBP_LEN_4;

	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	task = get_pid_task(pid_ref, PIDTYPE_PID);
	if (!task) { put_pid(pid_ref); return -ESRCH; }
	mm = get_task_mm(task);
	if (!mm) { put_task_struct(task); put_pid(pid_ref); return -ESRCH; }

	rc = hwbp_validate_address(mm, (unsigned long)req.addr, req.bp_type, req.bp_len);
	if (rc) goto out_mm;

	mutex_lock(&hwbp_mutex);
	existing = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (existing) {
		existing->flags = req.flags;
		existing->sample_counter = 0;
		WRITE_ONCE(existing->wp_disable_pending, 0u);
		if (existing->bp && READ_ONCE(existing->orphaned)) {
			struct perf_event_attr a = existing->bp->attr;
			a.disabled = 0;
			drv_modify_bp(existing->bp, &a);
			WRITE_ONCE(existing->orphaned, 0u);
		}
		rc = 0;
		mutex_unlock(&hwbp_mutex);
		goto out_mm;
	}

	tr = kzalloc(sizeof(*tr), GFP_KERNEL);
	if (!tr) { rc = -ENOMEM; mutex_unlock(&hwbp_mutex); goto out_mm; }
	INIT_LIST_HEAD(&tr->node);
	spin_lock_init(&tr->override_lock);
	spin_lock_init(&tr->ring_lock);
	raw_spin_lock_init(&tr->notify_lock);
	tr->pid_ref    = get_pid(pid_ref);
	tr->mm         = mm; mmgrab(mm);
	tr->addr       = req.addr;
	tr->bp_len     = req.bp_len;
	tr->bp_type    = req.bp_type;
	tr->pass_through = req.pass_through;
	tr->flags      = req.flags;
	tr->tracker_id = (u32)atomic_inc_return(&hwbp_tracker_id_seq);
	tr->owner_file = owner;
	tr->override_count = req.override_count < DRV_HWBP_MAX_OVERRIDES ? req.override_count : DRV_HWBP_MAX_OVERRIDES;
	memcpy(tr->overrides, req.overrides, tr->override_count * sizeof(tr->overrides[0]));

	hw_breakpoint_init(&attr);
	attr.bp_addr    = req.addr;
	attr.bp_len     = req.bp_len;
	attr.bp_type    = req.bp_type;
	attr.sample_period = 1;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	tr->bp = drv_reg_bp(&attr, hwbp_handler, tr, task);
	if (IS_ERR_OR_NULL(tr->bp)) {
		rc = tr->bp ? PTR_ERR(tr->bp) : -EIO;
		tr->bp = NULL;
		hwbp_tracker_free(tr);
		mutex_unlock(&hwbp_mutex);
		goto out_mm;
	}
	list_add_tail(&tr->node, &hwbp_trackers);
	rc = 0;
	mutex_unlock(&hwbp_mutex);
	LOGI("hwbp: installed pid=%d addr=%llx type=%u\n", req.pid, (u64)req.addr, req.bp_type);

out_mm:
	mmput(mm);
	put_task_struct(task);
	put_pid(pid_ref);
	return rc;
}

static long hwbp_remove(void __user *arg, struct file *owner) {
	struct drv_ioctl_req req;
	struct hwbp_tracker *tr;
	struct pid *pid_ref;
	int rc;
	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	mutex_lock(&hwbp_mutex);
	tr = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (!tr) { rc = -ENOENT; goto out; }
	list_del(&tr->node);
	hwbp_unregister_and_free(tr);
	rc = 0;
out:
	mutex_unlock(&hwbp_mutex);
	put_pid(pid_ref);
	return rc;
}

static long hwbp_get_hits(void __user *arg, struct file *owner) {
	struct drv_ioctl_req req;
	struct hwbp_tracker *tr;
	struct drv_hwbp_hit *hits;
	struct pid *pid_ref;
	unsigned long flags;
	u64 start_tail_seq, written;
	u32 capacity, count, i;
	int rc;
	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (!req.buf || req.size < sizeof(*hits)) return -EINVAL;
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	capacity = min_t(u64, req.size / sizeof(*hits), DRV_HWBP_HIT_RING_SLOTS);
	hits = kcalloc(capacity, sizeof(*hits), GFP_KERNEL);
	if (!hits) { put_pid(pid_ref); return -ENOMEM; }
	mutex_lock(&hwbp_mutex);
	tr = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (!tr) { rc = -ENOENT; goto out_unlock; }
	spin_lock_irqsave(&tr->ring_lock, flags);
	count = min(tr->ring_count, capacity);
	start_tail_seq = tr->ring_tail_seq;
	for (i = 0; i < count; i++)
		hits[i] = tr->ring[(tr->ring_tail + i) % DRV_HWBP_HIT_RING_SLOTS];
	spin_unlock_irqrestore(&tr->ring_lock, flags);
	written = (u64)count * sizeof(*hits);
	if (count && copy_to_user((void __user *)(uintptr_t)req.buf, hits, written)) { rc = -EFAULT; goto out_unlock; }
	if (copy_to_user((u8 __user *)arg + offsetof(struct drv_ioctl_req, size), &written, sizeof(written))) { rc = -EFAULT; goto out_unlock; }
	spin_lock_irqsave(&tr->ring_lock, flags);
	if (tr->ring_tail_seq != start_tail_seq || tr->ring_count < count) { spin_unlock_irqrestore(&tr->ring_lock, flags); rc = -EAGAIN; goto out_unlock; }
	tr->ring_tail = (tr->ring_tail + count) % DRV_HWBP_HIT_RING_SLOTS;
	tr->ring_count -= count;
	tr->ring_tail_seq += count;
	WRITE_ONCE(tr->notify_in_flight, 0u);
	spin_unlock_irqrestore(&tr->ring_lock, flags);
	rc = 0;
out_unlock:
	mutex_unlock(&hwbp_mutex);
	kfree(hits);
	put_pid(pid_ref);
	return rc;
}

static long hwbp_clear_all(struct file *owner) {
	struct hwbp_tracker *tr, *next;
	mutex_lock(&hwbp_mutex);
	list_for_each_entry_safe(tr, next, &hwbp_trackers, node) {
		if (owner && tr->owner_file != owner) continue;
		list_del(&tr->node);
		hwbp_unregister_and_free(tr);
	}
	mutex_unlock(&hwbp_mutex);
	return 0;
}

void hwbp_clear_by_file(struct file *f) {
	struct hwbp_tracker *tr, *next;
	if (!f) return;
	mutex_lock(&hwbp_mutex);
	list_for_each_entry_safe(tr, next, &hwbp_trackers, node) {
		if (tr->owner_file == f) { list_del(&tr->node); hwbp_unregister_and_free(tr); }
	}
	mutex_unlock(&hwbp_mutex);
}

static long hwbp_get_caps(void __user *arg) {
	struct drv_hwbp_caps caps;
	memset(&caps, 0, sizeof(caps));
	caps.num_brps = hwbp_num_brps;
	caps.num_wrps = hwbp_num_wrps;
	caps.ring_slots = DRV_HWBP_HIT_RING_SLOTS;
	caps.max_overrides = DRV_HWBP_MAX_OVERRIDES;
	caps.hit_bytes = sizeof(struct drv_hwbp_hit);
	caps.install_req_bytes = sizeof(struct drv_hwbp_install_req);
	caps.flags_supported = (DRV_HWBP_FLAG_NOTIFY | DRV_HWBP_FLAG_TIMING_BYPASS) |
		((DRV_HWBP_ABI_GENERATION & DRV_HWBP_ABI_GEN_MASK) << DRV_HWBP_ABI_GEN_SHIFT);
	caps.fp_ready = 0;
	if (copy_to_user(arg, &caps, sizeof(caps))) return -EFAULT;
	return 0;
}

static long hwbp_set_sample(void __user *arg, struct file *owner) {
	struct drv_hwbp_sample_req req;
	struct hwbp_tracker *tr;
	struct pid *pid_ref;
	long rc;
	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0) return -EINVAL;
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	mutex_lock(&hwbp_mutex);
	tr = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (!tr) { rc = -ENOENT; goto out; }
	WRITE_ONCE(tr->sample_every, req.every);
	WRITE_ONCE(tr->sample_counter, 0);
	rc = 0;
out:
	mutex_unlock(&hwbp_mutex);
	put_pid(pid_ref);
	return rc;
}

static long hwbp_set_override(void __user *arg, struct file *owner) {
	struct drv_hwbp_install_req req;
	struct hwbp_tracker *tr;
	struct pid *pid_ref;
	unsigned long flags;
	u32 n;
	long rc;

	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0) return -EINVAL;
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	n = req.override_count < DRV_HWBP_MAX_OVERRIDES ? req.override_count : DRV_HWBP_MAX_OVERRIDES;
	mutex_lock(&hwbp_mutex);
	tr = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (!tr) { rc = -ENOENT; goto out; }
	spin_lock_irqsave(&tr->override_lock, flags);
	memcpy(tr->overrides, req.overrides, n * sizeof(tr->overrides[0]));
	tr->override_count = n;
	spin_unlock_irqrestore(&tr->override_lock, flags);
	rc = 0;
out:
	mutex_unlock(&hwbp_mutex);
	put_pid(pid_ref);
	return rc;
}

static long hwbp_set_condition(void __user *arg, struct file *owner) {
	struct drv_hwbp_condition_req req;
	struct hwbp_tracker *tr;
	struct pid *pid_ref;
	unsigned long flags;
	long rc;
	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0 || req.cond_reg > 30u || req.cond_op > DRV_HWBP_COND_GE) return -EINVAL;
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	mutex_lock(&hwbp_mutex);
	tr = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (!tr) { rc = -ENOENT; goto out; }
	spin_lock_irqsave(&tr->override_lock, flags);
	tr->cond_reg   = req.cond_reg;
	tr->cond_op    = req.cond_op;
	tr->cond_value = req.cond_value;
	tr->has_condition = (req.cond_op == DRV_HWBP_COND_NONE) ? 0u : 1u;
	spin_unlock_irqrestore(&tr->override_lock, flags);
	rc = 0;
out:
	mutex_unlock(&hwbp_mutex);
	put_pid(pid_ref);
	return rc;
}

static long hwbp_set_bypass_pid(void __user *arg, struct file *owner) {
	struct drv_hwbp_bypass_req req;
	struct hwbp_tracker *tr;
	struct pid *pid_ref;
	long rc;
	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0) return -EINVAL;
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	mutex_lock(&hwbp_mutex);
	tr = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (!tr) { rc = -ENOENT; goto out; }
	WRITE_ONCE(tr->bypass_pid, req.bypass_pid);
	rc = 0;
out:
	mutex_unlock(&hwbp_mutex);
	put_pid(pid_ref);
	return rc;
}

static long hwbp_set_notify(void __user *arg, struct file *owner) {
	struct drv_hwbp_notify_req req;
	struct hwbp_tracker *tr;
	struct pid *pid_ref, *new_notify = NULL, *old_notify;
	unsigned long flags;
	long rc;
	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0) return -EINVAL;
	if (req.notify_pid > 0) { new_notify = find_get_pid(req.notify_pid); if (!new_notify) return -ESRCH; }
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) { if (new_notify) put_pid(new_notify); return -ESRCH; }
	mutex_lock(&hwbp_mutex);
	tr = hwbp_lookup_locked(pid_ref, req.addr, owner);
	if (!tr) { rc = -ENOENT; goto out; }
	raw_spin_lock_irqsave(&tr->notify_lock, flags);
	old_notify = tr->notify_pid_ref;
	tr->notify_pid_ref = new_notify;
	tr->notify_signal  = req.signal_no;
	if (tr->notify_pid_ref) tr->flags |= DRV_HWBP_FLAG_NOTIFY;
	else tr->flags &= ~DRV_HWBP_FLAG_NOTIFY;
	WRITE_ONCE(tr->notify_in_flight, 0u);
	raw_spin_unlock_irqrestore(&tr->notify_lock, flags);
	new_notify = old_notify;
	rc = 0;
out:
	mutex_unlock(&hwbp_mutex);
	put_pid(pid_ref);
	if (new_notify) put_pid(new_notify);
	return rc;
}

int hwbp_init(void) {
	u64 dfr0;
	if (hwbp_initialized) return hwbp_ready ? 0 : -EOPNOTSUPP;
	hwbp_initialized = true;
	dfr0 = read_sysreg_s(SYS_ID_AA64DFR0_EL1);
	hwbp_num_brps = (u32)(((dfr0 >> 12) & 0xFu) + 1u);
	hwbp_num_wrps = (u32)(((dfr0 >> 20) & 0xFu) + 1u);
	LOGI("hwbp: brps=%u wrps=%u\n", hwbp_num_brps, hwbp_num_wrps);
	drv_reg_bp_ptr   = (drv_reg_bp_fn_t)kallsym_lookup("register_user_hw_breakpoint");
	drv_unreg_bp_ptr = (drv_unreg_bp_fn_t)kallsym_lookup("unregister_hw_breakpoint");
	drv_modify_bp_ptr = (drv_modify_bp_fn_t)kallsym_lookup("modify_user_hw_breakpoint");
	drv_access_remote_vm_ptr = (drv_access_remote_vm_fn_t)kallsym_lookup("access_remote_vm");
	if (!drv_reg_bp_ptr || !drv_unreg_bp_ptr || !drv_modify_bp_ptr) {
		LOGN("hwbp: symbols unavailable, disabled\n");
		return -EOPNOTSUPP;
	}
	hwbp_ready = true;
	return 0;
}

long do_hwbp_cmd(unsigned int cmd, void __user *arg, struct file *owner) {
	if (!hwbp_ready) return -EOPNOTSUPP;
	switch (cmd) {
	case DRV_CMD_HWBP_INSTALL:       return hwbp_install(arg, owner);
	case DRV_CMD_HWBP_REMOVE:        return hwbp_remove(arg, owner);
	case DRV_CMD_HWBP_CLEAR_ALL:     return hwbp_clear_all(owner);
	case DRV_CMD_HWBP_GET_CAPS:      return hwbp_get_caps(arg);
	case DRV_CMD_HWBP_SET_SAMPLE:    return hwbp_set_sample(arg, owner);
	case DRV_CMD_HWBP_SET_CONDITION: return hwbp_set_condition(arg, owner);
	case DRV_CMD_HWBP_SET_OVERRIDE:  return hwbp_set_override(arg, owner);
	default: return -ENOTTY;
	}
}

/* TRANSLATE_BAIT (0x62): map addr to the start of the largest contiguous VMA
 * cluster sharing addr's file basename. Read-only, installs nothing. */
static bool bait_basename_eq(const struct file *f, const char *want, char *scratch) {
	char *p, *slash;
	if (!f) return false;
	p = d_path(&f->f_path, scratch, PATH_MAX);
	if (IS_ERR(p)) return false;
	slash = strrchr(p, '/');
	return strcmp(slash ? slash + 1 : p, want) == 0;
}

static unsigned long hwbp_translate_bait_addr(struct mm_struct *mm, unsigned long addr) {
	struct vm_area_struct *vma;
	unsigned long src_start = 0, cur_start = 0, cur_end = 0;
	unsigned long best_start = 0, best_end = 0;
	unsigned long new_addr;
	char *pathbuf, *namebuf, *p, *slash;

	if (!mm || !addr) return addr;
	pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	namebuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!pathbuf || !namebuf) goto out;

	DRV_MMAP_READ_LOCK(mm);
	vma = find_vma(mm, addr);
	if (!vma || addr < vma->vm_start || !vma->vm_file) {
		DRV_MMAP_READ_UNLOCK(mm);
		goto out;
	}
	p = d_path(&vma->vm_file->f_path, pathbuf, PATH_MAX);
	if (IS_ERR(p)) {
		DRV_MMAP_READ_UNLOCK(mm);
		goto out;
	}
	slash = strrchr(p, '/');
	strlcpy(namebuf, slash ? slash + 1 : p, PATH_MAX);
	src_start = vma->vm_start;

	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (!bait_basename_eq(vma->vm_file, namebuf, pathbuf))
			continue;
		if (cur_end == 0 || vma->vm_start > cur_end + (12UL * 1024UL)) {
			if (cur_end - cur_start > best_end - best_start) {
				best_start = cur_start;
				best_end = cur_end;
			}
			cur_start = vma->vm_start;
		}
		cur_end = vma->vm_end;
	}
	if (cur_end - cur_start > best_end - best_start) {
		best_start = cur_start;
		best_end = cur_end;
	}
	DRV_MMAP_READ_UNLOCK(mm);

	if (best_start && best_start != src_start) {
		new_addr = best_start + (addr - src_start);
		if (new_addr < best_end) {
			kfree(pathbuf);
			kfree(namebuf);
			return new_addr;
		}
	}
out:
	kfree(pathbuf);
	kfree(namebuf);
	return addr;
}

static long hwbp_translate_bait(void __user *arg) {
	struct drv_hwbp_bait_req req;
	struct task_struct *task;
	struct mm_struct *mm;
	struct pid *pid_ref;
	long rc = 0;

	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0) return -EINVAL;
	pid_ref = find_get_pid((pid_t)req.pid);
	if (!pid_ref) return -ESRCH;
	task = get_pid_task(pid_ref, PIDTYPE_PID);
	if (!task) { put_pid(pid_ref); return -ESRCH; }
	mm = get_task_mm(task);
	if (!mm) {
		rc = -ESRCH;
	} else {
		req.real_addr = hwbp_translate_bait_addr(mm, (unsigned long)req.addr);
		mmput(mm);
		if (copy_to_user(arg, &req, sizeof(req))) rc = -EFAULT;
	}
	put_task_struct(task);
	put_pid(pid_ref);
	return rc;
}

long do_hwbp_ext_cmd(unsigned int cmd, void __user *arg, struct file *owner) {
	if (!hwbp_ready) return -EOPNOTSUPP;
	switch (cmd) {
	case DRV_CMD_HWBP_SET_BYPASS_PID: return hwbp_set_bypass_pid(arg, owner);
	case DRV_CMD_HWBP_SET_NOTIFY:     return hwbp_set_notify(arg, owner);
	case DRV_CMD_HWBP_GET_HITS:       return hwbp_get_hits(arg, owner);
	case DRV_CMD_HWBP_TRANSLATE_BAIT: return hwbp_translate_bait(arg);
	default: return -ENOTTY;
	}
}
