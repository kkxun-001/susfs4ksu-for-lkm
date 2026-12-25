/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SYSMON_READ_H
#define __SYSMON_READ_H

#include <linux/types.h>
#include <linux/uaccess.h>

#define SYSMON_REQ_MAX_IOV        256
#define SYSMON_REQ_MAX_IOV_LEN    1024
#define SYSMON_REQ_MAX_BYTES      4096

struct sysmon_iov {
	__u64 addr;
	__u32 len;
	__u32 bytes;
	__s32 err;
	__u32 reserved;
};

struct sysmon_req {
	__s32 pid;
	__u32 iov_count;
	__s32 err;
	__u32 data_len;
	struct sysmon_iov iov[SYSMON_REQ_MAX_IOV];
	__u8 data[SYSMON_REQ_MAX_BYTES];
};

void sysmon_layout_check(void);
void sysmon_handle_req(void __user *arg);

#endif
