// SPDX-License-Identifier: GPL-2.0
// New memory ops ported from Ghopp3r — 4.19 compat.
#include <linux/dcache.h>
#include <linux/sched/signal.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/pgtable.h>
#include <asm/page.h>
#include "include/driver/uapi.h"
#include "log.h"
#include "new_memory.h"

/* 4.19 uses mmap_sem */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/mmap_lock.h>
#define MM_READ_LOCK(mm)   mmap_read_lock(mm)
#define MM_READ_UNLOCK(mm) mmap_read_unlock(mm)
#else
#define MM_READ_LOCK(mm)   down_read(&(mm)->mmap_sem)
#define MM_READ_UNLOCK(mm) up_read(&(mm)->mmap_sem)
#endif

/* translate VA -> PA via page table walk */
static int vaddr_to_phys(struct mm_struct *mm, u64 va, u64 *out_phys) {
	pgd_t *pgdp; pud_t *pudp; pmd_t *pmdp; pte_t *ptep;
	pgd_t pgd; pud_t pud; pmd_t pmd; pte_t pte;
	unsigned long addr = (unsigned long)va;
	unsigned long pfn;

	if (!mm || !out_phys) return -EFAULT;
	pgdp = pgd_offset(mm, addr);
	pgd  = READ_ONCE(*pgdp);
	if (pgd_none(pgd) || pgd_bad(pgd)) return -EFAULT;
	pudp = pud_offset(pgdp, addr);
	pud  = READ_ONCE(*pudp);
	if (pud_none(pud) || pud_bad(pud)) return -EFAULT;
	pmdp = pmd_offset(pudp, addr);
	pmd  = READ_ONCE(*pmdp);
	if (pmd_none(pmd) || pmd_bad(pmd)) return -EFAULT;
	ptep = pte_offset_kernel(pmdp, addr);
	if (!ptep) return -EFAULT;
	pte = READ_ONCE(*ptep);
	if (!pte_present(pte)) return -EFAULT;
	pfn = pte_pfn(pte);
	if (!pfn_valid(pfn)) return -EOPNOTSUPP;
	*out_phys = ((u64)pfn << PAGE_SHIFT) | offset_in_page(va);
	return 0;
}

#define DRV_MULTI_READ_MAX_COUNT 4096u

int hack_multi_read(struct mm_struct *mm, void __user *descs, unsigned int count) {
	struct drv_multi_read_req *staging;
	size_t bytes;
	unsigned int i;

	if (!mm || !descs || !count || count > DRV_MULTI_READ_MAX_COUNT)
		return -EINVAL;
	bytes   = (size_t)count * sizeof(*staging);
	staging = kvmalloc(bytes, GFP_KERNEL);
	if (!staging) return -ENOMEM;
	if (copy_from_user(staging, descs, bytes)) { kvfree(staging); return -EFAULT; }

	MM_READ_LOCK(mm);
	for (i = 0; i < count; i++) {
		u64 src_va   = staging[i].src_va;
		u64 user_dst = staging[i].user_dst;
		size_t len   = staging[i].len;
		size_t remain = len;
		while (remain) {
			u64 phys, lm_va;
			size_t off   = offset_in_page(src_va);
			size_t chunk = min_t(size_t, remain, PAGE_SIZE - off);
			if (vaddr_to_phys(mm, src_va, &phys)) goto next;
			lm_va = (u64)(uintptr_t)phys_to_virt(phys & PAGE_MASK);
			(void)copy_to_user((void __user *)(uintptr_t)user_dst,
				(const void *)(uintptr_t)(lm_va + off), chunk);
next:
			remain   -= chunk;
			src_va   += chunk;
			user_dst += chunk;
		}
	}
	MM_READ_UNLOCK(mm);
	kvfree(staging);
	return 1;
}

u64 hack_get_module_base(struct task_struct *task, const char *name) {
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	u64 result = 0;

	if (!task || !name || !name[0]) return 0;
	mm = get_task_mm(task);
	if (!mm) return 0;
	MM_READ_LOCK(mm);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		if (!vma->vm_file || !vma->vm_file->f_path.dentry) continue;
		if (strcmp(vma->vm_file->f_path.dentry->d_name.name, name) == 0) {
			result = (u64)vma->vm_start;
			break;
		}
	}
	MM_READ_UNLOCK(mm);
	mmput(mm);
	return result;
}

struct task_struct *hack_find_task_by_comm(const char *comm) {
	struct task_struct *p, *t;
	if (!comm || !comm[0]) return NULL;
	rcu_read_lock();
	for_each_process(p) {
		for_each_thread(p, t) {
			if (strncmp(t->comm, comm, sizeof(t->comm)) == 0) {
				get_task_struct(t);
				rcu_read_unlock();
				return t;
			}
		}
	}
	rcu_read_unlock();
	return NULL;
}

/* get_cmdline is not exported on 4.19; use /proc/pid/cmdline approach via task->mm->arg_start */
static int read_task_cmdline(struct task_struct *task, char *buf, int buflen) {
	struct mm_struct *mm;
	unsigned long arg_start, arg_end;
	int len, nread;

	mm = get_task_mm(task);
	if (!mm) return 0;
	down_read(&mm->mmap_sem);
	arg_start = mm->arg_start;
	arg_end   = mm->arg_end;
	up_read(&mm->mmap_sem);

	len = min_t(int, (int)(arg_end - arg_start), buflen - 1);
	if (len <= 0) { mmput(mm); return 0; }
	nread = access_process_vm(task, arg_start, buf, len, FOLL_FORCE);
	mmput(mm);
	if (nread <= 0) return 0;
	buf[nread] = '\0';
	return nread;
}

int hack_find_pid_by_package(const char *package, pid_t *out_pid) {
	struct task_struct *p;
	char cmdline[DRV_PACKAGE_NAME_MAX + 1];
	size_t pkg_len;
	pid_t best = 0;

	if (!package || !out_pid) return -EINVAL;
	*out_pid = 0;
	pkg_len = strnlen(package, DRV_PACKAGE_NAME_MAX + 1);
	if (!pkg_len || pkg_len > DRV_PACKAGE_NAME_MAX) return -EINVAL;

	rcu_read_lock();
	for_each_process(p) {
		int n;
		pid_t pid;
		get_task_struct(p);
		rcu_read_unlock();

		n = read_task_cmdline(p, cmdline, sizeof(cmdline));
		if (n > 0) {
			size_t argv0_len = strnlen(cmdline, (size_t)n);
			if (argv0_len == pkg_len && memcmp(cmdline, package, pkg_len) == 0) {
				pid = task_tgid_nr(p);
				if (pid > 0 && (!best || pid < best))
					best = pid;
			}
		}
		put_task_struct(p);
		rcu_read_lock();
	}
	rcu_read_unlock();

	if (!best) return -ESRCH;
	*out_pid = best;
	return 0;
}

int hack_process_maps(struct task_struct *task, void __user *u_buf, size_t cap) {
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	u64 __user *u_ptr = u_buf;
	size_t emitted = 0;
	int rc = 0;

	if (!task || !u_buf || !cap) return -EINVAL;
	mm = get_task_mm(task);
	if (!mm) return -ESRCH;
	MM_READ_LOCK(mm);
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
		struct { u64 start; u64 end; } rec;
		if (!vma->vm_file) continue;
		if (!(vma->vm_flags & VM_READ)) continue;
		if (vma->vm_pgoff != 0) continue;
		if (vma->vm_start <= mm->start_code && vma->vm_end >= mm->end_code) continue;
		if (emitted + sizeof(rec) > cap) break;
		rec.start = (u64)vma->vm_start;
		rec.end   = (u64)vma->vm_end;
		if (copy_to_user((void __user *)u_ptr, &rec, sizeof(rec))) { rc = -EFAULT; break; }
		u_ptr   += 2;
		emitted += sizeof(rec);
	}
	MM_READ_UNLOCK(mm);
	mmput(mm);
	return rc < 0 ? rc : (int)emitted;
}

u64 hack_get_tls(struct task_struct *task) {
	if (!task) return 0;
	return (u64)task->thread.uw.tp_value;
}
