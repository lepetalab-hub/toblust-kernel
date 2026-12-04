// SPDX-License-Identifier: GPL-2.0
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/kallsyms.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/syscalls.h>
#include <linux/slab.h>

extern const unsigned char __nh_ko_data[];
extern const unsigned int __nh_ko_data_len;

/* flags from kernel/module.c */
#define MODULE_INIT_IGNORE_MODVERSIONS	1
#define MODULE_INIT_IGNORE_VERMAGIC	2

typedef long (*fn_finit_module_t)(int fd, const char __user *uargs, int flags);
typedef long (*fn_sys_init_module_t)(void __user *umod, unsigned long len,
				     const char __user *uargs);

/* Write to tmpfs and load via finit_module with IGNORE flags */
static int try_finit_via_tmpfile(size_t size)
{
	fn_finit_module_t fn;
	struct file *f;
	loff_t pos = 0;
	ssize_t written;
	int fd, ret;
	mm_segment_t old_fs;
	char *paths[] = { "/dev/nh_tmp.ko", "/tmp/nh.ko", NULL };
	int i;

	fn = (fn_finit_module_t)kallsyms_lookup_name("__arm64_sys_finit_module");
	if (!fn)
		fn = (fn_finit_module_t)kallsyms_lookup_name("sys_finit_module");
	if (!fn) {
		pr_err("nh_loader: finit_module not found\n");
		return -ENOENT;
	}

	for (i = 0; paths[i]; i++) {
		f = filp_open(paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (!IS_ERR(f))
			break;
	}
	if (IS_ERR(f)) {
		pr_err("nh_loader: cannot write tmpfile\n");
		return PTR_ERR(f);
	}

	written = kernel_write(f, __nh_ko_data, size, &pos);
	fd = get_unused_fd_flags(O_RDONLY);
	if (fd >= 0)
		fd_install(fd, f);
	else
		filp_close(f, NULL);

	if (written != (ssize_t)size || fd < 0) {
		pr_err("nh_loader: tmpfile write failed written=%zd fd=%d\n",
		       written, fd);
		if (fd >= 0) ksys_close(fd);
		return -EIO;
	}

	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = (int)fn(fd, (const char __user *)"",
		      MODULE_INIT_IGNORE_MODVERSIONS |
		      MODULE_INIT_IGNORE_VERMAGIC);
	set_fs(old_fs);
	ksys_close(fd);

	pr_err("nh_loader: finit_module ret=%d\n", ret);
	return ret;
}

/* Direct init_module with KERNEL_DS */
static int try_init_module_direct(const void *buf, size_t size)
{
	fn_sys_init_module_t fn;
	mm_segment_t old_fs;
	long ret;

	fn = (fn_sys_init_module_t)kallsyms_lookup_name("__arm64_sys_init_module");
	if (!fn)
		fn = (fn_sys_init_module_t)kallsyms_lookup_name("sys_init_module");
	if (!fn)
		return -ENOENT;

	old_fs = get_fs();
	set_fs(KERNEL_DS);
	ret = fn((void __user *)buf, (unsigned long)size,
		 (const char __user *)"");
	set_fs(old_fs);
	pr_err("nh_loader: init_module ret=%ld\n", ret);
	return (int)ret;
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

	ret = try_init_module_direct(buf, ko_size);
	vfree(buf);

	if (ret == 0 || ret == -EEXIST) {
		pr_err("nh_loader: OK via init_module\n");
		return 0;
	}

	ret = try_finit_via_tmpfile(ko_size);
	if (ret == 0 || ret == -EEXIST) {
		pr_err("nh_loader: OK via finit_module\n");
		return 0;
	}

	pr_err("nh_loader: all methods failed, last ret=%d\n", ret);
	return 0; /* non-fatal: kernel still boots */
}

late_initcall(nh_loader_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("nh.ko embedded loader");
