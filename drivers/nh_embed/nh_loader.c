// SPDX-License-Identifier: GPL-2.0
/*
 * nh_loader: embed nh.ko binary into the kernel image and load it
 * automatically at late_initcall via kallsyms-resolved load_module.
 *
 * load_module() is static in kernel/module.c, so we resolve it at runtime
 * the same way hack_driver resolves unexported symbols.
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/kallsyms.h>

/* ---- embedded binary ---- */
/* nh.ko is linked in via nh_ko.S as __nh_ko_start / __nh_ko_end */
extern const char __nh_ko_start[];
extern const char __nh_ko_end[];

/* ---- load_module ABI (4.19) ---- */
struct load_info; /* opaque — we only need the pointer */

typedef int (*fn_load_module_t)(struct load_info *info,
				const char __user *uargs, int flags);

/* flags from kernel/module.c */
#define MODULE_INIT_IGNORE_MODVERSIONS	1
#define MODULE_INIT_IGNORE_VERMAGIC	2

/* kernel/module.c internal: load_module takes a load_info* pre-filled.
 * We cannot call it directly because load_info setup is internal.
 * Instead, use the syscall path via init_module with a kernel buffer. */

typedef long (*fn_init_module_t)(void __user *umod, unsigned long len,
				 const char __user *uargs);

static fn_init_module_t drv_init_module;

static int __init nh_loader_init(void)
{
	const char *ko_start = __nh_ko_start;
	size_t ko_size = __nh_ko_end - __nh_ko_start;
	void *buf;
	long ret;

	if (ko_size == 0) {
		pr_err("nh_loader: embedded nh.ko is empty\n");
		return -ENODATA;
	}

	drv_init_module = (fn_init_module_t)kallsyms_lookup_name("__do_sys_init_module");
	if (!drv_init_module)
		drv_init_module = (fn_init_module_t)kallsyms_lookup_name("sys_init_module");
	if (!drv_init_module) {
		pr_err("nh_loader: cannot resolve init_module syscall\n");
		return -ENOENT;
	}

	/* vmalloc a user-accessible copy — init_module expects __user ptr
	 * but since we are in kernel context with set_fs(KERNEL_DS) semantics,
	 * a vmalloc buf works on 4.19 (no UACCESS enforcement). */
	buf = vmalloc(ko_size);
	if (!buf)
		return -ENOMEM;

	memcpy(buf, ko_start, ko_size);

	pr_info("nh_loader: loading embedded nh.ko (%zu bytes)\n", ko_size);
	ret = drv_init_module((void __user *)buf, (unsigned long)ko_size,
			      (const char __user *)"");
	vfree(buf);

	if (ret == 0 || ret == -EEXIST) {
		pr_info("nh_loader: nh.ko loaded (ret=%ld)\n", ret);
		return 0;
	}

	pr_err("nh_loader: nh.ko load failed: %ld\n", ret);
	return (int)ret;
}

late_initcall(nh_loader_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("nh.ko embedded loader");
