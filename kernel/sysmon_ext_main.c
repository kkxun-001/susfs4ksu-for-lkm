// SPDX-License-Identifier: GPL-2.0-only
/*
 * sysmon_ext - independent resident-page snapshot helper.
 *
 * It uses a kretprobe on the native prctl syscall wrapper.  The syscall table
 * is not modified.  A call carrying both the private option and magic runs
 * the real prctl first, then the return handler queues a task_work callback
 * and forces the return value to 0.  The callback finishes before the caller
 * returns to userspace and performs the read-only sysmon_handle_req().
 *
 * All ordinary prctl calls skip both the task work and the return override.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/task_work.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/ptrace.h>

#include "sysmon_read.h"

#define SYSMON_PRCTL_OPTION 0x575A
#define SYSMON_PRCTL_MAGIC  0x4B524544UL

struct sysmon_tw {
	struct callback_head cb;
	void __user *req;
};

static void sysmon_tw_fn(struct callback_head *cb)
{
	struct sysmon_tw *tw = container_of(cb, struct sysmon_tw, cb);

	sysmon_handle_req(tw->req);
	kfree(tw);
	module_put(THIS_MODULE);
}

static int sysmon_prctl_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *sysregs;

	if (current_uid().val != 0)
		return 1;
	sysregs = (struct pt_regs *)regs->regs[0];
	if (!sysregs || !sysregs->regs[1])
		return 1;
	if ((int)sysregs->regs[0] != SYSMON_PRCTL_OPTION ||
	    (unsigned long)sysregs->regs[2] != SYSMON_PRCTL_MAGIC)
		return 1;

	*(void __user **)ri->data = (void __user *)sysregs->regs[1];
	return 0;
}

static int sysmon_prctl_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	void __user *req = *(void __user **)ri->data;
	struct sysmon_tw *tw;

	if (!req)
		return 0;
	tw = kmalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw) {
		regs_set_return_value(regs, (unsigned long)(long)-ENOMEM);
		return 0;
	}
	tw->req = req;
	init_task_work(&tw->cb, sysmon_tw_fn);
	if (!try_module_get(THIS_MODULE)) {
		kfree(tw);
		regs_set_return_value(regs, (unsigned long)(long)-ENODEV);
		return 0;
	}
	if (task_work_add(current, &tw->cb, TWA_RESUME)) {
		module_put(THIS_MODULE);
		kfree(tw);
		regs_set_return_value(regs, (unsigned long)(long)-EAGAIN);
		return 0;
	}
	regs_set_return_value(regs, 0);
	return 0;
}

static struct kretprobe sysmon_prctl_rp = {
	.kp.symbol_name = "__arm64_sys_prctl",
	.entry_handler = sysmon_prctl_entry,
	.handler = sysmon_prctl_ret,
	.data_size = sizeof(void __user *),
	.maxactive = 64,
};

static int __init sysmon_ext_init(void)
{
	int rc;

	sysmon_layout_check();
	rc = register_kretprobe(&sysmon_prctl_rp);
	if (rc)
		pr_warn("sysmon_ext: register_kretprobe failed: %d\n", rc);
	return rc;
}

static void __exit sysmon_ext_exit(void)
{
	unregister_kretprobe(&sysmon_prctl_rp);
}

module_init(sysmon_ext_init);
module_exit(sysmon_ext_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("resident page snapshot helper");
