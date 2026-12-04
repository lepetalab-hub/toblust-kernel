// SPDX-License-Identifier: GPL-2.0
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/slab.h>

extern const unsigned char __nh_ko_data[];
extern const unsigned int __nh_ko_data_len;

#define NH_TMP_PATH "/data/local/tmp/nh.ko"

typedef long (*fn_sys_init_module_t)(void __user *, unsigned long,
				     const char __user *);

static int try_load_via_syscall(const void *buf, size_t size)
{
	fn_sys_init_module_t fn;
	mm_segment_t old_fs;
	long ret;

	fn = (fn_sys_init_module_t)kallsyms_lookup_name("__arm64_sys_init_module");
	if (!fn)
		fn = (fn_sys_init_module_t)kallsyms_lookup_name("sys_init_module");
	if (!fn) {
		pr_err("nh_loader: sys_init_module not found\n");
		return -ENOENT;
	}

	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = fn((void __user *)buf, (unsigned long)size,
		 (const char __user *)"");
	set_fs(old_fs);
	return (int)ret;
}

static int write_ko_to_tmp(void)
{
	struct file *f;
	loff_t pos = 0;
	size_t size = __nh_ko_data_len;
	ssize_t written;

	f = filp_open(NH_TMP_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (IS_ERR(f)) {
		pr_err("nh_loader: open %s failed: %ld\n", NH_TMP_PATH,
		       PTR_ERR(f));
		return PTR_ERR(f);
	}
	written = kernel_write(f, __nh_ko_data, size, &pos);
	filp_close(f, NULL);
	if (written != (ssize_t)size) {
		pr_err("nh_loader: write failed: %zd\n", written);
		return -EIO;
	}
	return 0;
}

static int try_load_via_insmod(void)
{
	char *argv[] = { "/system/bin/insmod", NH_TMP_PATH, NULL };
	char *envp[] = { "PATH=/sbin:/system/bin:/system/xbin", NULL };
	int ret;

	ret = write_ko_to_tmp();
	if (ret)
		return ret;
	ret = call_usermodehelper(argv[0], argv, envp, UMH_WAIT_PROC);
	if (ret)
		pr_err("nh_loader: insmod failed: %d\n", ret);
	else
		pr_err("nh_loader: loaded via insmod\n");
	return ret;
}

static int __init nh_loader_init(void)
{
	size_t ko_size = __nh_ko_data_len;
	void *buf;
	int ret;

	pr_err("nh_loader: ENTRY ko_size=%zu\n", ko_size);

	if (ko_size == 0) {
		pr_err("nh_loader: empty\n");
		return -ENODATA;
	}

	buf = vmalloc(ko_size);
	if (!buf)
		return -ENOMEM;
	memcpy(buf, __nh_ko_data, ko_size);

	ret = try_load_via_syscall(buf, ko_size);
	vfree(buf);

	if (ret == 0 || ret == -EEXIST) {
		pr_err("nh_loader: loaded via syscall ret=%d\n", ret);
		return 0;
	}

	pr_err("nh_loader: syscall failed %d, trying insmod\n", ret);
	ret = try_load_via_insmod();
	if (ret == 0 || ret == -EEXIST)
		return 0;

	pr_err("nh_loader: all methods failed %d\n", ret);
	return ret;
}

late_initcall(nh_loader_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("nh.ko embedded loader");
