/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_LOG_H
#define HACK_LOG_H
#include <linux/kernel.h>
#define DRV_TAG "[hack-driver]"
#define LOGE(fmt, ...) printk(KERN_ERR     DRV_TAG " " fmt, ##__VA_ARGS__)
#define LOGW(fmt, ...) printk(KERN_WARNING DRV_TAG " " fmt, ##__VA_ARGS__)
#define LOGW_RL(fmt, ...) printk_ratelimited(KERN_WARNING DRV_TAG " " fmt, ##__VA_ARGS__)
#define LOGN(fmt, ...) printk(KERN_NOTICE  DRV_TAG " " fmt, ##__VA_ARGS__)
#define LOGI(fmt, ...) printk(KERN_INFO    DRV_TAG " " fmt, ##__VA_ARGS__)
#define LOGD(fmt, ...) do {} while (0)
#endif
