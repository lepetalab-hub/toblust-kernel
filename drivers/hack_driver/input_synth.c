// SPDX-License-Identifier: GPL-2.0
// Touch injection via kprobe input_event — 4.19 compat.
#include <linux/atomic.h>
#include <linux/input.h>
#include <linux/input-event-codes.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>
#include "input_synth.h"
#include "kallsym.h"
#include "log.h"

#define DRV_MT_NUM_SLOTS   10
#define DRV_EVPOOL_CAPACITY 1024u

struct drv_input_event { u32 type; u32 code; s32 value; };

struct evpool {
	struct drv_input_event entries[DRV_EVPOOL_CAPACITY];
	u64 count;
	spinlock_t lock;
};

struct mt_slot { int id; int x; int y; int pressure; int active; };

static struct evpool *g_pool;
static struct mt_slot g_slots[DRV_MT_NUM_SLOTS];
static DEFINE_SPINLOCK(g_slot_lock);
static int g_current_slot;
static atomic_t g_fingers_init = ATOMIC_INIT(0);
static DEFINE_MUTEX(g_install_lock);

typedef void (*input_handle_event_fn_t)(struct input_dev *dev,
	unsigned int type, unsigned int code, int value);
static input_handle_event_fn_t g_input_handle_event;

static struct kprobe g_kp_input_event;
static struct kprobe g_kp_input_inject;
static bool g_kp_event_armed;
static bool g_kp_inject_armed;

static void pool_push(u32 type, u32 code, s32 value) {
	struct evpool *p = g_pool;
	u64 idx;
	if (!p) return;
	idx = p->count;
	if (idx >= DRV_EVPOOL_CAPACITY - 1) return;
	p->entries[idx].type  = type;
	p->entries[idx].code  = code;
	p->entries[idx].value = value;
	smp_wmb();
	p->count = idx + 1;
}

static void handle_cache_events(struct input_dev *idev) {
	struct evpool *p = g_pool;
	unsigned long flags_p, flags_d;
	u64 i;
	if (!p || !idev || !g_input_handle_event) return;
	spin_lock_irqsave(&p->lock, flags_p);
	if (!p->count) { spin_unlock_irqrestore(&p->lock, flags_p); return; }
	smp_rmb();
	spin_lock_irqsave(&idev->event_lock, flags_d);
	for (i = 0; i < p->count; i++) {
		struct drv_input_event *ev = &p->entries[i];
		if (ev->type > EV_MAX || !test_bit(ev->type, idev->evbit)) continue;
		g_input_handle_event(idev, ev->type, ev->code, ev->value);
	}
	p->count = 0;
	spin_unlock_irqrestore(&idev->event_lock, flags_d);
	spin_unlock_irqrestore(&p->lock, flags_p);
}

static int kp_input_event_pre(struct kprobe *p, struct pt_regs *regs) {
	struct input_dev *idev = (struct input_dev *)regs->regs[0];
	unsigned int type = (unsigned int)regs->regs[1];
	(void)p;
	if (!idev || type != EV_SYN) return 0;
	handle_cache_events(idev);
	return 0;
}

static int kp_input_inject_pre(struct kprobe *p, struct pt_regs *regs) {
	struct input_handle *handle = (struct input_handle *)regs->regs[0];
	unsigned int type = (unsigned int)regs->regs[1];
	(void)p;
	if (!handle || type != EV_SYN) return 0;
	handle_cache_events(handle->dev);
	return 0;
}

static void init_fingers(void) {
	if (atomic_cmpxchg(&g_fingers_init, 0, 1) != 0) return;
	memset(g_slots, 0, sizeof(g_slots));
	g_current_slot = 0;
}

static void emit_slot_locked(int slot) {
	if (g_current_slot == slot) return;
	pool_push(EV_ABS, ABS_MT_SLOT, slot);
	g_current_slot = slot;
}

void touch_down(int slot, int x, int y, int pressure) {
	unsigned long fs, fp;
	if (slot < 0 || slot >= DRV_MT_NUM_SLOTS || !g_pool) return;
	init_fingers();
	spin_lock_irqsave(&g_slot_lock, fs);
	spin_lock_irqsave(&g_pool->lock, fp);
	emit_slot_locked(slot);
	g_slots[slot].id = slot; g_slots[slot].x = x;
	g_slots[slot].y  = y;   g_slots[slot].pressure = pressure;
	g_slots[slot].active = 1;
	pool_push(EV_ABS, ABS_MT_TRACKING_ID, slot);
	pool_push(EV_ABS, ABS_MT_TOOL_TYPE,   MT_TOOL_FINGER);
	pool_push(EV_ABS, ABS_MT_POSITION_X,  x);
	pool_push(EV_ABS, ABS_MT_POSITION_Y,  y);
	pool_push(EV_ABS, ABS_MT_ORIENTATION, pressure);
	pool_push(EV_ABS, ABS_MT_TOUCH_MAJOR, pressure);
	pool_push(EV_ABS, ABS_MT_PRESSURE,    pressure);
	spin_unlock_irqrestore(&g_pool->lock, fp);
	spin_unlock_irqrestore(&g_slot_lock, fs);
}

void touch_move(int slot, int x, int y) {
	unsigned long fs, fp;
	if (slot < 0 || slot >= DRV_MT_NUM_SLOTS || !g_pool) return;
	init_fingers();
	spin_lock_irqsave(&g_slot_lock, fs);
	spin_lock_irqsave(&g_pool->lock, fp);
	emit_slot_locked(slot);
	g_slots[slot].x = x; g_slots[slot].y = y;
	pool_push(EV_ABS, ABS_MT_POSITION_X, x);
	pool_push(EV_ABS, ABS_MT_POSITION_Y, y);
	spin_unlock_irqrestore(&g_pool->lock, fp);
	spin_unlock_irqrestore(&g_slot_lock, fs);
}

void touch_up(int slot) {
	unsigned long fs, fp;
	if (slot < 0 || slot >= DRV_MT_NUM_SLOTS || !g_pool) return;
	init_fingers();
	spin_lock_irqsave(&g_slot_lock, fs);
	spin_lock_irqsave(&g_pool->lock, fp);
	emit_slot_locked(slot);
	pool_push(EV_ABS, ABS_MT_TRACKING_ID, -1);
	g_slots[slot].id = -1; g_slots[slot].active = 0;
	spin_unlock_irqrestore(&g_pool->lock, fp);
	spin_unlock_irqrestore(&g_slot_lock, fs);
}

int install_input_hooks(void) {
	int ret = 0;
	mutex_lock(&g_install_lock);
	if (!g_input_handle_event) {
		g_input_handle_event = (input_handle_event_fn_t)
			kallsym_lookup("input_handle_event");
		if (!g_input_handle_event) {
			LOGE("input_synth: input_handle_event not found\n");
			ret = -ENOENT; goto out;
		}
	}
	if (!g_pool) {
		g_pool = kvzalloc(sizeof(*g_pool), GFP_KERNEL);
		if (!g_pool) { ret = -ENOMEM; goto out; }
		spin_lock_init(&g_pool->lock);
		init_fingers();
	}
	if (!g_kp_event_armed) {
		g_kp_input_event.symbol_name = "input_event";
		g_kp_input_event.pre_handler = kp_input_event_pre;
		ret = register_kprobe(&g_kp_input_event);
		if (ret) { LOGE("input_synth: kprobe input_event failed: %d\n", ret); goto out; }
		g_kp_event_armed = true;
	}
	if (!g_kp_inject_armed) {
		g_kp_input_inject.symbol_name = "input_inject_event";
		g_kp_input_inject.pre_handler = kp_input_inject_pre;
		ret = register_kprobe(&g_kp_input_inject);
		if (ret) {
			LOGE("input_synth: kprobe input_inject_event failed: %d\n", ret);
			unregister_kprobe(&g_kp_input_event);
			g_kp_event_armed = false;
			goto out;
		}
		g_kp_inject_armed = true;
	}
out:
	mutex_unlock(&g_install_lock);
	return ret;
}

void uninstall_input_hooks(void) {
	mutex_lock(&g_install_lock);
	if (g_kp_inject_armed) { unregister_kprobe(&g_kp_input_inject); g_kp_inject_armed = false; }
	if (g_kp_event_armed)  { unregister_kprobe(&g_kp_input_event);  g_kp_event_armed  = false; }
	mutex_unlock(&g_install_lock);
}
