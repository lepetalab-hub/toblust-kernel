/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HACK_INPUT_SYNTH_H
#define HACK_INPUT_SYNTH_H
void touch_down(int slot, int x, int y, int pressure);
void touch_move(int slot, int x, int y);
void touch_up(int slot);
int install_input_hooks(void);
void uninstall_input_hooks(void);
#endif
