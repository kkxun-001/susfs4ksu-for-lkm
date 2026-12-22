// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_kread.c - minimal read-only supercall for the local research reader.
 *
 * Only pread pages are used.  FOLL_NOFAULT (6.6+) makes GUP return -EFAULT for
 * a missing page instead of faulting it in, so this never touches or warms a
 * target page that the game has not already resident.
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

#include "susfs_abi.h"
#include "susfs_kread.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0) && defined(CONFIG_MMU)

static int susfs_kread_region(struct mm_struct *mm, __u64 addr, __u8 *dst, __u32 len)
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

void susfs_kread_supercall(void __user **arg)
{
	struct st_susfs_kread *req;
	struct task_struct *task = NULL;
	struct mm_struct *mm = NULL;
	__u32 total = 0;
	__u32 i;
	int ret = 0;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return;

	if (copy_from_user(req, (void __user *)*arg, sizeof(*req))) {
		kfree(req);
		return;
	}

	req->err = 0;
	req->data_len = 0;
	if (req->iov_count == 0 || req->iov_count > SUSFS_KREAD_MAX_IOV) {
		req->err = -EINVAL;
		goto out;
	}
	if (req->pid <= 0) {
		req->err = -EINVAL;
		goto out;
	}

	for (i = 0; i < req->iov_count; i++) {
		req->iov[i].bytes = 0;
		req->iov[i].err = 0;
		req->iov[i].reserved = 0;
	}
	for (i = 0; i < req->iov_count; i++) {
		struct st_susfs_kread_iov *iov = &req->iov[i];
		__u64 end;

		if (iov->len == 0 || iov->len > SUSFS_KREAD_MAX_IOV_LEN ||
		    iov->addr < PAGE_SIZE) {
			req->err = -EINVAL;
			goto out;
		}
		end = iov->addr + iov->len;
		if (end < iov->addr || !access_ok((void __user *)(unsigned long)iov->addr,
						   iov->len)) {
			req->err = -EFAULT;
			goto out;
		}
		if (total > SUSFS_KREAD_MAX_BYTES - iov->len) {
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
	task = NULL;
	if (!mm) {
		req->err = -ESRCH;
		goto out;
	}

	mmap_read_lock(mm);
	{
		__u32 off = 0;

		for (i = 0; i < req->iov_count; i++) {
			struct st_susfs_kread_iov *iov = &req->iov[i];
			__u8 *dst = req->data + off;

			ret = susfs_kread_region(mm, iov->addr, dst, iov->len);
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
	if (copy_to_user((void __user *)*arg, req, sizeof(*req)))
		pr_warn_ratelimited("susfs_guard_lkm: kread copy_to_user failed\n");
	kfree(req);
}

#else

void susfs_kread_supercall(void __user **arg)
{
	int err = -EOPNOTSUPP;

	(void)copy_to_user((void __user *)((unsigned long)*arg +
			   offsetof(struct st_susfs_kread, err)), &err, sizeof(err));
}

#endif
