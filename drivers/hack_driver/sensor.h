// SPDX-License-Identifier: GPL-2.0
// gyro/accelerometer sample spoofing via uprobe on libsensorservice.so.
#ifndef DRIVER_SENSOR_H
#define DRIVER_SENSOR_H

#include <linux/types.h>
#include <linux/uprobes.h>

#ifndef SENSOR_TARGET_SO
#define SENSOR_TARGET_SO "/system/lib64/libsensorservice.so"
#endif

/* Default offset for Poco M3 (citrus) HIDL V1_0 convertToSensorEvent.
 * Verified from /system/lib64/libsensorservice.so via readelf.
 * Override at runtime via DRV_CMD_SENSOR_BIND. */
#ifndef SENSOR_AUTO_OFFSET
#define SENSOR_AUTO_OFFSET 0x57070UL
#endif
#ifndef SENSOR_AUTO_LAYOUT
#define SENSOR_AUTO_LAYOUT 0  /* DRV_SENSOR_LAYOUT_HIDL_V1 */
#endif

/* @layout_profile = enum drv_sensor_layout: HIDL Vec3 at +0x10, AIDL tagged payload at +0x18. */
/* Registers the uprobe via kern_path (+ d_real for overlayfs). */
int sensor_hook_init(unsigned long probe_offset, int layout_profile);

int handler_pre(struct uprobe_consumer *self, struct pt_regs *regs);

/* Pure-integer IEEE-754 binary32 add — kernel FPSIMD is unavailable in the uprobe pre-handler context (kernel_neon_begin may sleep). Quirks preserved: NaN -> +qNaN 0x7FFFFFFF, exact cancellation -> +0, RNE rounding. */
u32 fadd(u32 a, u32 b);

extern u8 gyro_enable;
extern u32 gyro_x;
extern u32 gyro_y;

void auto_sensor_init(void);
void auto_sensor_exit(void);

#endif /* DRIVER_SENSOR_H */
