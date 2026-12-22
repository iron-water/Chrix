/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_CHRIX_EVENT_KERNEL_H
#define _ASM_WASM_CHRIX_EVENT_KERNEL_H
#include <linux/types.h>
struct cgroup;
struct file;
struct sock;
void chrix_event_exec(void);
void chrix_event_write(struct file *, ssize_t);
void chrix_event_connect_begin(struct sock *);
void chrix_event_connect_state(struct sock *, int, int);
int chrix_retired_enable(struct cgroup *);
u64 chrix_retired_read(struct cgroup *);
struct cgroup *chrix_retired_begin(void);
void chrix_retired_end(struct cgroup *, u64 before, u64 after, u64 budget);
#endif
