/* SPDX-License-Identifier: GPL-2.0 */
/* Embeds nh.ko binary into the kernel image. */
	.section .rodata,"a"
	.global __nh_ko_start
__nh_ko_start:
	.incbin "drivers/nh_embed/nh.ko"
__nh_ko_end:
	.global __nh_ko_end
