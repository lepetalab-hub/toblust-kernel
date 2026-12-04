// SPDX-License-Identifier: GPL-2.0
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/uaccess.h>
#include <linux/module.h>
#include <linux/slab.h>

extern const unsigned char __nh_ko_data[];
extern const unsigned int __nh_ko_data_len;

#define MODULE_INIT_IGNORE_MODVERSIONS	1
#define MODULE_INIT_IGNORE_VERMAGIC	2

struct load_info;

typedef int (*fn_load_module_t)(struct load_info *info,
				const char __user *uargs, int flags);
typedef int (*fn_setup_load_info_t)(struct load_info *info, int flags);

/*
 * Minimal load_info mirror — only the first two fields matter for
 * setup_load_info: hdr pointer and len. The rest is filled by the kernel.
 * We allocate enough space to match the real struct size (safe upper bound).
 */
#define LOAD_INFO_SIZE 512

static int __init nh_loader_init(void)
{
	size_t ko_size = __nh_ko_data_len;
	void *buf;
	fn_load_module_t fn_load;
	fn_setup_load_info_t fn_setup;
	void *info;
	int ret;

	pr_err("nh_loader: ENTRY ko_size=%zu\n", ko_size);

	fn_load  = (fn_load_module_t) kallsyms_lookup_name("load_module");
	fn_setup = (fn_setup_load_info_t) kallsyms_lookup_name("setup_load_info");

	pr_err("nh_loader: load_module=%p setup_load_info=%p\n",
	       fn_load, fn_setup);

	if (!fn_load || !fn_setup) {
		pr_err("nh_loader: symbols not found, skipping\n");
		return 0;
	}

	buf = vmalloc(ko_size);
	if (!buf)
		return 0;
	memcpy(buf, __nh_ko_data, ko_size);

	/* Allocate zeroed load_info and set hdr/len manually */
	info = kzalloc(LOAD_INFO_SIZE, GFP_KERNEL);
	if (!info) {
		vfree(buf);
		return 0;
	}

	/* load_info->hdr is first field (ptr), load_info->len is second */
	*(void **)info = buf;
	*((unsigned long *)info + 1) = ko_size;

	ret = fn_setup(info, MODULE_INIT_IGNORE_MODVERSIONS |
			     MODULE_INIT_IGNORE_VERMAGIC);
	pr_err("nh_loader: setup_load_info ret=%d\n", ret);

	if (ret == 0) {
		ret = fn_load(info,
			      (const char __user *)"",
			      MODULE_INIT_IGNORE_MODVERSIONS |
			      MODULE_INIT_IGNORE_VERMAGIC);
		pr_err("nh_loader: load_module ret=%d\n", ret);
	}

	kfree(info);
	vfree(buf);
	pr_err("nh_loader: done ret=%d\n", ret);
	return 0;
}

late_initcall(nh_loader_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("nh.ko embedded loader");
