// SPDX-License-Identifier: GPL-2.0-only
/*
 * sysmon_read.c - exact-address, read-only resident-page reader.
 *
 * The helper module named sysmon_ext is independent of susfs_guard_lkm.
 * Its interface is a root-only prctl option handled by a kretprobe; this file
 * performs the actual read.  FOLL_NOFAULT makes a missing page fail instead
 * of being faulted in.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/highmem.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "sysmon_read.h"

void sysmon_layout_check(void)
{
	BUILD_BUG_ON(sizeof(struct sysmon_iov) != 24);
	BUILD_BUG_ON(sizeof(struct sysmon_req) != 10256);
	BUILD_BUG_ON(offsetof(struct sysmon_req, data) != 6160);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0) && defined(CONFIG_MMU)

static int sysmon_read_region(struct mm_struct *mm, __u64 addr, __u8 *dst, __u32 len)
{
	__u32 done = 0;

	while (done < len) {
		unsigned long va = (unsigned long)(addr + done);
		unsigned int off = va & ~PAGE_MASK;
		__u32 chunk = min_t(__u32, len - done, PAGE_SIZE - off);
		struct page *page = NULL;
		void *kaddr;
		long pinned;

		pinned = pin_user_pages_remote(mm, va & PAGE_MASK, 1,
					       FOLL_NOFAULT, &page, NULL);
		if (pinned != 1)
			return pinned < 0 ? (int)pinned : -EFAULT;

		kaddr = kmap_local_page(page);
		memcpy(dst + done, (__u8 *)kaddr + off, chunk);
		kunmap_local(kaddr);
		unpin_user_page(page);
		done += chunk;
	}
	return 0;
}

void sysmon_handle_req(void __user *arg)
{
	struct sysmon_req *req;
	struct task_struct *task = NULL;
	struct mm_struct *mm = NULL;
	__u32 total = 0;
	__u32 i;
	int ret = 0;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		goto out_nomem;

	if (copy_from_user(req, arg, sizeof(*req))) {
		kfree(req);
		return;
	}

	req->err = 0;
	req->data_len = 0;
	if (req->iov_count == 0 || req->iov_count > SYSMON_REQ_MAX_IOV ||
	    req->pid <= 0) {
		req->err = -EINVAL;
		goto out;
	}

	for (i = 0; i < req->iov_count; i++) {
		req->iov[i].bytes = 0;
		req->iov[i].err = 0;
		req->iov[i].reserved = 0;
	}
	for (i = 0; i < req->iov_count; i++) {
		struct sysmon_iov *iov = &req->iov[i];
		__u64 end;

		if (iov->len == 0 || iov->len > SYSMON_REQ_MAX_IOV_LEN ||
		    iov->addr < PAGE_SIZE) {
			req->err = -EINVAL;
			goto out;
		}
		end = iov->addr + iov->len;
		if (end < iov->addr ||
		    !access_ok((void __user *)(unsigned long)iov->addr, iov->len)) {
			req->err = -EFAULT;
			goto out;
		}
		if (total > SYSMON_REQ_MAX_BYTES - iov->len) {
			req->err = -E2BIG;
			goto out;
		}
		total += iov->len;
	}

	rcu_read_lock();
	task = find_task_by_vpid(req->pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task) {
		req->err = -ESRCH;
		goto out;
	}
	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm) {
		req->err = -ESRCH;
		goto out;
	}

	mmap_read_lock(mm);
	{
		__u32 off = 0;

		for (i = 0; i < req->iov_count; i++) {
			struct sysmon_iov *iov = &req->iov[i];
			__u8 *dst = req->data + off;

			ret = sysmon_read_region(mm, iov->addr, dst, iov->len);
			iov->err = ret;
			iov->bytes = ret ? 0 : iov->len;
			off += iov->len;
		}
	}
	mmap_read_unlock(mm);
	mmput(mm);
	req->data_len = total;
	req->err = 0;

out:
	if (copy_to_user(arg, req, sizeof(*req)))
		pr_warn_ratelimited("sysmon_ext: copy_to_user failed\n");
	kfree(req);
	return;

out_nomem:
	{
		__s32 err = -ENOMEM;

		(void)copy_to_user((void __user *)((unsigned long)arg +
				   offsetof(struct sysmon_req, err)), &err, sizeof(err));
	}
}

#else

void sysmon_handle_req(void __user *arg)
{
	__s32 err = -EOPNOTSUPP;

	(void)copy_to_user((void __user *)((unsigned long)arg +
			   offsetof(struct sysmon_req, err)), &err, sizeof(err));
}

#endif
