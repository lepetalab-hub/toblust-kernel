// SPDX-License-Identifier: GPL-2.0-only
/*
 * Alias /sys/module/msm_perfmon/parameters/touch_boost_enable ke gate input
 * boost di cpu-boost.c. Dipakai script root yang menulis path ini.
 */
#undef KBUILD_MODNAME
#define KBUILD_MODNAME "msm_perfmon"
#define pr_fmt(fmt) "msm_perfmon_alias: " fmt

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/moduleparam.h>
#include <linux/mm.h>

bool cpu_boost_get_touch(void);
void cpu_boost_set_touch(bool on);

static int set_touch_boost_enable(const char *buf, const struct kernel_param *kp)
{
        bool on;
        int ret;

        ret = kstrtobool(buf, &on);
        if (ret)
                return ret;
        cpu_boost_set_touch(on);
        return 0;
}

static int get_touch_boost_enable(char *buffer, const struct kernel_param *kp)
{
        return scnprintf(buffer, PAGE_SIZE, "%u\n",
                         cpu_boost_get_touch() ? 1 : 0);
}

static const struct kernel_param_ops param_ops_touch_boost_enable = {
        .set = set_touch_boost_enable,
        .get = get_touch_boost_enable,
};
module_param_cb(touch_boost_enable, &param_ops_touch_boost_enable, NULL, 0644);
