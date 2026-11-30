// SPDX-License-Identifier: GPL-2.0
// ARM64 user-code constant-return PTE hooks — 4.19 compat.
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/page.h>
#include "include/driver/uapi.h"
#include "kallsym.h"
#include "log.h"
#include "user_hook.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/mmap_lock.h>
#define UH_MMAP_READ_LOCK(mm)   mmap_read_lock(mm)
#define UH_MMAP_READ_UNLOCK(mm) mmap_read_unlock(mm)
#else
#define UH_MMAP_READ_LOCK(mm)   down_read(&(mm)->mmap_sem)
#define UH_MMAP_READ_UNLOCK(mm) up_read(&(mm)->mmap_sem)
#endif

#define USER_HOOK_PATCH_BYTES 32u
#define USER_HOOK_MAX_INSNS   (USER_HOOK_PATCH_BYTES / sizeof(u32))
#define ARM64_BTI_C    0xD503245Fu
#define ARM64_NOP      0xD503201Fu
#define ARM64_RET_X30  0xD65F03C0u

typedef int (*access_remote_vm_fn_t)(struct mm_struct *mm, unsigned long addr,
	void *buf, int len, unsigned int gup_flags);

struct user_hook_slot {
	struct list_head node;
	struct pid       *pid;
	struct mm_struct *mm;
	pid_t  display_pid;
	unsigned long addr;
	u32 original[USER_HOOK_MAX_INSNS];
	u32 expected[USER_HOOK_MAX_INSNS];
	bool expected_valid;
};

static LIST_HEAD(slots);
static DEFINE_MUTEX(slots_lock);
static access_remote_vm_fn_t access_remote_vm_ptr;
static bool user_hook_initialized;
static bool user_hook_ready;

static inline u32 arm64_movz(u32 rd, u16 imm, u32 hw)   { return 0xD2800000u|(hw<<21)|((u32)imm<<5)|rd; }
static inline u32 arm64_movk(u32 rd, u16 imm, u32 hw)   { return 0xF2800000u|(hw<<21)|((u32)imm<<5)|rd; }
static inline u32 arm64_movz_w(u32 rd, u16 imm, u32 hw) { return 0x52800000u|(hw<<21)|((u32)imm<<5)|rd; }
static inline u32 arm64_movk_w(u32 rd, u16 imm, u32 hw) { return 0x72800000u|(hw<<21)|((u32)imm<<5)|rd; }
static inline u32 arm64_fmov_s_w(u32 sd, u32 wn) { return 0x1E270000u|(wn<<5)|sd; }
static inline u32 arm64_fmov_d_x(u32 dd, u32 xn) { return 0x9E670000u|(xn<<5)|dd; }

static int emit_mov_x(u32 *out, u32 rd, u64 val) {
	int n = 0;
	out[n++] = arm64_movz(rd, (u16)(val & 0xFFFF), 0);
	if ((val>>16)&0xFFFF) out[n++] = arm64_movk(rd, (u16)((val>>16)&0xFFFF), 1);
	if ((val>>32)&0xFFFF) out[n++] = arm64_movk(rd, (u16)((val>>32)&0xFFFF), 2);
	if ((val>>48)&0xFFFF) out[n++] = arm64_movk(rd, (u16)((val>>48)&0xFFFF), 3);
	return n;
}

static int emit_mov_w(u32 *out, u32 rd, u32 val) {
	int n = 0;
	out[n++] = arm64_movz_w(rd, (u16)(val & 0xFFFF), 0);
	if ((val>>16)&0xFFFF) out[n++] = arm64_movk_w(rd, (u16)((val>>16)&0xFFFF), 1);
	return n;
}

static bool is_bti(u32 insn) { return (insn & 0xFFFFFF1Fu) == 0xD503241Fu; }

static bool kind_supported(u32 kind) {
	return kind == DRV_PTE_HOOK_CONST_U64 || kind == DRV_PTE_HOOK_CONST_FLOAT ||
	       kind == DRV_PTE_HOOK_CONST_DOUBLE || kind == DRV_PTE_HOOK_VOID_RET;
}

static int build_patch(u32 out[USER_HOOK_MAX_INSNS],
	const u32 orig[USER_HOOK_MAX_INSNS], u32 kind, u64 val) {
	int n = 0;
	if (!kind_supported(kind)) return -EOPNOTSUPP;
	memcpy(out, orig, USER_HOOK_PATCH_BYTES);
	out[n++] = is_bti(orig[0]) ? orig[0] : ARM64_BTI_C;
	switch (kind) {
	case DRV_PTE_HOOK_CONST_U64:
		n += emit_mov_x(&out[n], 0, val);
		out[n++] = ARM64_RET_X30;
		break;
	case DRV_PTE_HOOK_CONST_FLOAT:
		n += emit_mov_w(&out[n], 1, (u32)val);
		out[n++] = arm64_fmov_s_w(0, 1);
		out[n++] = ARM64_RET_X30;
		break;
	case DRV_PTE_HOOK_CONST_DOUBLE:
		n += emit_mov_x(&out[n], 1, val);
		out[n++] = arm64_fmov_d_x(0, 1);
		out[n++] = ARM64_RET_X30;
		break;
	case DRV_PTE_HOOK_VOID_RET:
		out[n++] = ARM64_RET_X30;
		break;
	default: return -EOPNOTSUPP;
	}
	if (n > (int)USER_HOOK_MAX_INSNS) return -E2BIG;
	while (n < (int)USER_HOOK_MAX_INSNS) out[n++] = ARM64_NOP;
	return 0;
}

static int copy_remote(struct mm_struct *mm, unsigned long addr, void *buf, bool write) {
	unsigned int flags = FOLL_FORCE;
	int copied;
	if (!access_remote_vm_ptr) return -EOPNOTSUPP;
	if (write) flags |= FOLL_WRITE;
	copied = access_remote_vm_ptr(mm, addr, buf, USER_HOOK_PATCH_BYTES, flags);
	return (copied == USER_HOOK_PATCH_BYTES) ? 0 : (copied < 0 ? copied : -EFAULT);
}

static struct user_hook_slot *slot_lookup(struct pid *pid, unsigned long addr) {
	struct user_hook_slot *s;
	list_for_each_entry(s, &slots, node) {
		if (s->pid == pid && s->addr == addr) return s;
	}
	return NULL;
}

static void free_slot(struct user_hook_slot *s) {
	put_pid(s->pid); mmdrop(s->mm); kfree(s);
}

static long do_install(void __user *arg) {
	struct drv_pte_hook_install_req req;
	struct task_struct *task;
	struct mm_struct *mm;
	struct pid *pid;
	struct user_hook_slot *slot, *dup;
	struct vm_area_struct *vma;
	unsigned long addr;
	u32 next[USER_HOOK_MAX_INSNS];
	int rc;

	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	if (req.pid <= 0 || !kind_supported(req.kind)) return -EINVAL;
	addr = (unsigned long)req.addr;
	if (!addr || (addr & 3u) || offset_in_page(addr) > PAGE_SIZE - USER_HOOK_PATCH_BYTES)
		return -EINVAL;

	pid  = find_get_pid((pid_t)req.pid);
	if (!pid) return -ESRCH;
	task = get_pid_task(pid, PIDTYPE_PID);
	if (!task) { put_pid(pid); return -ESRCH; }
	mm   = get_task_mm(task);
	if (!mm) { put_task_struct(task); put_pid(pid); return -ESRCH; }

	UH_MMAP_READ_LOCK(mm);
	vma = find_vma(mm, addr);
	if (!vma || addr < vma->vm_start ||
	    addr + USER_HOOK_PATCH_BYTES > vma->vm_end ||
	    !(vma->vm_flags & VM_EXEC)) {
		UH_MMAP_READ_UNLOCK(mm);
		rc = -EFAULT; goto out_mm;
	}
	UH_MMAP_READ_UNLOCK(mm);

	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot) { rc = -ENOMEM; goto out_mm; }

	mutex_lock(&slots_lock);
	dup = slot_lookup(pid, addr);
	if (dup) {
		rc = build_patch(next, dup->original, req.kind, req.ret_value);
		if (!rc) rc = copy_remote(dup->mm, addr, next, true);
		if (!rc) { memcpy(dup->expected, next, USER_HOOK_PATCH_BYTES); dup->expected_valid = true; }
		kfree(slot);
		goto out_unlock;
	}

	INIT_LIST_HEAD(&slot->node);
	slot->pid = pid; pid = NULL;
	slot->mm  = mm;  mmgrab(mm);
	slot->display_pid = req.pid;
	slot->addr = addr;
	rc = copy_remote(mm, addr, slot->original, false);
	if (rc) { free_slot(slot); goto out_unlock; }
	rc = build_patch(slot->expected, slot->original, req.kind, req.ret_value);
	if (rc) { free_slot(slot); goto out_unlock; }
	slot->expected_valid = true;
	list_add_tail(&slot->node, &slots);
	rc = copy_remote(mm, addr, slot->expected, true);
	if (rc) { list_del(&slot->node); free_slot(slot); }
	else LOGI("pte_hook: installed pid=%d addr=0x%lx\n", req.pid, addr);

out_unlock:
	mutex_unlock(&slots_lock);
	if (pid) put_pid(pid);
out_mm:
	mmput(mm);
	put_task_struct(task);
	return rc;
}

static long do_remove(void __user *arg) {
	struct drv_ioctl_req req;
	struct user_hook_slot *slot;
	struct pid *pid;
	unsigned long addr;
	int rc;
	if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
	addr = (unsigned long)req.addr;
	pid  = find_get_pid((pid_t)req.pid);
	if (!pid) return -ESRCH;
	mutex_lock(&slots_lock);
	slot = slot_lookup(pid, addr);
	if (!slot) { rc = -ENOENT; goto out; }
	if (slot->expected_valid && mmget_not_zero(slot->mm)) {
		copy_remote(slot->mm, addr, slot->original, true);
		mmput(slot->mm);
	}
	list_del(&slot->node);
	free_slot(slot);
	rc = 0;
out:
	mutex_unlock(&slots_lock);
	put_pid(pid);
	return rc;
}

static long do_clear_all(void) {
	struct user_hook_slot *slot, *next;
	mutex_lock(&slots_lock);
	list_for_each_entry_safe(slot, next, &slots, node) {
		if (slot->expected_valid && mmget_not_zero(slot->mm)) {
			copy_remote(slot->mm, slot->addr, slot->original, true);
			mmput(slot->mm);
		}
		list_del(&slot->node);
		free_slot(slot);
	}
	mutex_unlock(&slots_lock);
	return 0;
}

long do_pte_hook_cmd(unsigned int cmd, void __user *arg) {
	if (!user_hook_ready) return -EOPNOTSUPP;
	switch (cmd) {
	case DRV_CMD_PTE_HOOK_INSTALL:   return do_install(arg);
	case DRV_CMD_PTE_HOOK_REMOVE:    return do_remove(arg);
	case DRV_CMD_PTE_HOOK_CLEAR_ALL: return do_clear_all();
	default: return -ENOTTY;
	}
}

int user_hook_init(void) {
	if (user_hook_initialized) return user_hook_ready ? 0 : -EOPNOTSUPP;
	user_hook_initialized = true;
	access_remote_vm_ptr = (access_remote_vm_fn_t)kallsym_lookup("access_remote_vm");
	if (!access_remote_vm_ptr) { LOGN("pte_hook: access_remote_vm not found\n"); return -EOPNOTSUPP; }
	user_hook_ready = true;
	return 0;
}
