// SPDX-License-Identifier: GPL-2.0
/*
 * VMAP read/write: pin each target page with get_user_pages_remote(),
 * map it into kernel VA with vmap(), copy, unmap, release.
 * 4.19 API: get_user_pages_remote(tsk, mm, start, nr, flags, pages, vmas, locked).
 */
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/highmem.h>
#include <linux/rwsem.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include "log.h"
#include "vmap_rw.h"

int hack_vmap_rw(struct task_struct *task, struct mm_struct *mm,
		 u64 addr, void __user *buf, size_t size, bool write)
{
	struct page *page;
	void *va;
	size_t done = 0;
	int pinned, rc = 0;
	unsigned int gup = FOLL_FORCE | (write ? FOLL_WRITE : 0);

	if (!mm || !buf || !size)
		return -EINVAL;

	while (done < size) {
		unsigned long cur = addr + done;
		size_t off = cur & ~PAGE_MASK;
		size_t chunk = min_t(size_t, PAGE_SIZE - off, size - done);

		down_read(&mm->mmap_sem);
		pinned = get_user_pages_remote(task, mm, cur & PAGE_MASK, 1,
					       gup, &page, NULL, NULL);
		up_read(&mm->mmap_sem);
		if (pinned != 1) {
			rc = pinned < 0 ? pinned : -EFAULT;
			break;
		}

		va = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
		if (!va) {
			put_page(page);
			rc = -ENOMEM;
			break;
		}

		if (write) {
			if (copy_from_user((char *)va + off, (char __user *)buf + done, chunk))
				rc = -EFAULT;
			else
				set_page_dirty_lock(page);
		} else {
			if (copy_to_user((char __user *)buf + done, (char *)va + off, chunk))
				rc = -EFAULT;
		}

		vunmap(va);
		put_page(page);
		if (rc)
			break;
		done += chunk;
	}

	return rc;
}
