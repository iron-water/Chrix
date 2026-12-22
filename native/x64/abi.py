"""Linux x86-64 bring-up ABI (not x32/i386). Apply only in the disposable G5 tree.
Never dispatch an unverified struct-bearing syscall through the arm64 table.
"""
from pathlib import Path
import os,subprocess,sys
k=Path(sys.argv[1])
xfp4=os.environ.get('CHRIX_X64_XFP4','1')=='1'
def orig(f):return subprocess.check_output(['git','-C',str(k),'show','HEAD:'+f]).decode()
def put(f,s):
    p=k/f
    if p.read_text()!=s:p.write_text(s)
def sub(f,*pairs,prepared=False):
    s=(k/f).read_text() if prepared else orig(f)
    for a,b in pairs:
        if prepared and a not in s and b in s:continue # already-prepared frozen G5 input
        assert a in s,(f,a);s=s.replace(a,b)
    put(f,s)
sub('arch/wasm/Makefile',('UTS_MACHINE := aarch64','UTS_MACHINE := x86_64'),prepared=True)
sub('arch/wasm/include/asm/processor.h',('<< 48','<< 47'))
sub('arch/wasm/include/asm/processor.h',('struct thread_struct {','struct thread_struct {\n\tunsigned int chrix_simd_fault; /* synchronous SIMD signal frame */\n\tu64 chrix_xcr0;\n\tu64 chrix_ymmh[16][2]; /* XFP4: YMM0..15 high 128-bit state for XSAVE */'),prepared=True)
sub('arch/wasm/include/asm/elf.h',('EM_AARCH64','EM_X86_64'),('("aarch64")','("x86_64")'),('(kw_elf_hwcap)','(0UL)'))
# The kernel bank temporarily holds arg0 in x[0], while x86-64 userspace
# expects the original syscall number in RAX when Linux rolls a syscall back
# (for example SECCOMP_RET_TRAP). orig_x0 still supplies arg0 to the kernel.
sub('arch/wasm/include/asm/syscall.h',
    ('AUDIT_ARCH_AARCH64','AUDIT_ARCH_X86_64'),
    ('regs->user.x[0] = regs->orig_x0;', 'regs->user.x[0] = regs->syscallno;'))
# x86-64 seccomp native arch, bitmap cache, and SECCOMP_MODE_STRICT syscall numbers
# (read=0, write=1, exit=60, rt_sigreturn=15) instead of arm64's (63, 64, 93, 139).
put('arch/wasm/include/asm/seccomp.h', '''/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_WASM_SECCOMP_H
#define _ASM_WASM_SECCOMP_H

#include <linux/unistd.h>

#define __NR_seccomp_read\t\t0
#define __NR_seccomp_write\t\t1
#define __NR_seccomp_exit\t\t60
#define __NR_seccomp_sigreturn\t\t15

#define SECCOMP_ARCH_NATIVE\t\tAUDIT_ARCH_X86_64
#define SECCOMP_ARCH_NATIVE_NR\t\tNR_syscalls
#define SECCOMP_ARCH_NATIVE_NAME\t"x86_64"

#endif /* _ASM_WASM_SECCOMP_H */
''')
sub('arch/wasm/kernel/process.c',('regs->user.pc = pc;','regs->user.nzcv = 0x202; regs->user.fpcr = 0x1f80; regs->user.v[16][0] = 0x37f; current->thread.chrix_xcr0 = 7; memset(current->thread.chrix_ymmh, 0, sizeof(current->thread.chrix_ymmh)); regs->user.pc = pc;'))
sub('arch/wasm/kernel/traps.c',('do_user_trap(regs, SIGBUS, BUS_ADRALN, cpu->ev.addr);','do_user_trap(regs, SIGSEGV, SI_KERNEL, 0);'), # x64 #GP
    ('ev = kw_run(cpu, &regs->user);',f'regs->user._pad = {"0x58465034 /* XFP4: XSAVE/YMM_Hi128 + x86-64-v3 */" if xfp4 else "0x58465033 /* XFP3: tagged x87 #MF, #AC, #SS, SIMD #XM */"};\n\t\t{"chrix_bind_ymmh(&current->thread.chrix_xcr0, &current->thread.chrix_ymmh[0][0]);" if xfp4 else ""}\n\t\tev = kw_run(cpu, &regs->user);\n\t\t{"chrix_bind_ymmh(NULL, NULL);" if xfp4 else ""}'),
    ('case KW_EV_ILLEGAL:\n', '''case KW_EV_ILLEGAL:
			if (cpu->ev.insn == 0x5844363444450000ULL) { do_user_trap(regs, SIGFPE, FPE_INTDIV, regs->user.pc); break; }
			if (cpu->ev.insn == 0x5844363441440011ULL) { do_user_trap(regs, SIGBUS, BUS_ADRALN, 0); break; }
			if (cpu->ev.insn == 0x584436344144000cULL) { do_user_trap(regs, SIGBUS, SI_KERNEL, 0); break; }
			if ((cpu->ev.insn & ~63ULL) == 0x58443634584d0000ULL && (cpu->ev.insn & 63)) {
				unsigned e = cpu->ev.insn & 63;
				current->thread.chrix_simd_fault = 1;
				do_user_trap(regs, SIGFPE, e & 1 ? FPE_FLTINV : e & 4 ? FPE_FLTDIV : e & 8 ? FPE_FLTOVF : e & 18 ? FPE_FLTUND : FPE_FLTRES, regs->user.pc);
				current->thread.chrix_simd_fault = 0; break;
			}
			if ((cpu->ev.insn & ~63ULL) == 0x584436344d460000ULL && (cpu->ev.insn & 63)) {
				/* Linux x86 fpu__exception_code order, including denormals -> underflow. */
				unsigned e = cpu->ev.insn & 63;
				int code = e & 1 ? FPE_FLTINV : e & 4 ? FPE_FLTDIV : e & 8 ? FPE_FLTOVF : e & 18 ? FPE_FLTUND : FPE_FLTRES;
				do_user_trap(regs, SIGFPE, code, regs->user.pc); break;
			}
'''))
sub('arch/wasm/Kconfig',('select CLONE_BACKWARDS','select CLONE_BACKWARDS if n')) # x86: flags,sp,ptid,ctid,tls
sub('arch/wasm/kernel/signal.c',('continue_addr - 4','continue_addr - 2'),('regs->user.x[0] = regs->orig_x0;','regs->user.x[0] = regs->syscallno;'),('regs->user.x[8] = __NR_restart_syscall','regs->user.x[0] = 219'))
f='arch/wasm/kernel/signal.c';s=(k/f).read_text();s=s[:s.index('struct rt_sigframe {')]+Path(__file__).with_name('signal.inc').read_text()+'\n'+s[s.index('static void handle_signal'):];s=s.replace('sigframe_size() +\n\t\tround_up(sizeof(struct frame_record), 16) + 16','sizeof(struct x64_frame) + sizeof(struct chrix_fx) + 128 + 64 + 16');put(f,s)
f='arch/wasm/mm/sigpage.c';s=orig(f);put(f,s[:s.index('static struct page *sigpage;')]+'''/* x86-64 requires the process-supplied SA_RESTORER; never map the A64 trampoline. */
int arch_setup_additional_pages(struct linux_binprm *bprm,int uses_interp){return 0;}
''')
# Only scalar/byte-stream arguments with known matching ABI. Unsupported calls -> ENOSYS.
calls={0:'read',1:'write',3:'close',8:'lseek',9:'mmap',10:'mprotect',11:'munmap',12:'brk',24:'sched_yield',32:'dup',39:'getpid',56:'clone',59:'execve',60:'exit',61:'wait4',62:'kill',74:'fsync',79:'getcwd',80:'chdir',102:'getuid',104:'getgid',107:'geteuid',108:'getegid',110:'getppid',158:'chrix_arch_prctl',169:'reboot',186:'gettid',219:'restart_syscall',231:'exit_group'}
calls.update({13:'rt_sigaction',14:'rt_sigprocmask',15:'rt_sigreturn',131:'sigaltstack'})
calls.update({5:'chrix_fstat',17:'pread64',20:'writev',21:'access',218:'set_tid_address',257:'chrix_openat',262:'chrix_fstatat',273:'set_robust_list'})
calls.update({22:'chrix_pipe',293:'chrix_pipe2'})
# x86-64 LP64 uses the generic IPC_64 layout and PAGE_SIZE SHMLBA. Linux
# owns IPC namespace checks, VM mappings, detach-on-exit and IPC_RMID.
calls.update({29:'shmget',30:'shmat',31:'shmctl',67:'shmdt'})
# x86-64 LP64 filesystem/process calls used by real distribution utilities. The
# pathname/fd-only entries use Linux directly; open flags and stat layouts do not.
calls.update({2:'chrix_open',4:'chrix_stat',6:'chrix_lstat',33:'dup2',63:'newuname',82:'rename',83:'mkdir',84:'rmdir',87:'unlink',89:'readlink',95:'umask',217:'getdents64',258:'mkdirat',263:'unlinkat',267:'readlinkat',292:'dup3'})
calls.update({72:'chrix_fcntl',90:'chmod',264:'renameat',268:'fchmodat',332:'statx'}) # fixed-width statx UAPI; same flags/layout on LP64
# Enable the kernel's native fork, vfork, and x86-64 SYS_time (201) implementations
# only for this G5 target. vfork must block the parent until exec/exit; without
# __ARCH_WANT_SYS_TIME, glibc time(NULL) hits -ENOSYS and breaks OpenSSL X.509 checks.
sub('arch/wasm/include/asm/unistd.h',('#define __ARCH_WANT_SYS_CLONE\n','#define __ARCH_WANT_SYS_CLONE\n#define __ARCH_WANT_SYS_FORK\n#define __ARCH_WANT_SYS_VFORK\n#define __ARCH_WANT_SYS_TIME\n'))
calls.update({57:'fork',58:'vfork'})
# Linux LP64 package transactions: lock the guest database and preserve file
# metadata in the guest VFS. Never pretend acquisition succeeded or unpack on
# the host. get/set xattrs contain only names, byte buffers and scalar sizes.
calls.update({18:'pwrite64',19:'readv',73:'flock',75:'fdatasync',76:'truncate',77:'ftruncate',81:'fchdir',
              86:'link',88:'symlink',91:'fchmod',92:'chown',93:'fchown',94:'lchown',137:'statfs',138:'fstatfs',
              188:'setxattr',189:'lsetxattr',190:'fsetxattr',191:'getxattr',192:'lgetxattr',193:'fgetxattr',
              194:'listxattr',195:'llistxattr',196:'flistxattr',228:'clock_gettime',260:'fchownat',265:'linkat',
              266:'symlinkat',269:'faccessat',280:'utimensat',316:'renameat2',318:'getrandom',439:'faccessat2'})
calls.update({165:'mount',166:'umount'}) # guest VFS only; no Windows path, drive or device grant
# A real Alpine package transaction waits for hook stdout and child exit using
# poll; BusyBox/musl use clock_nanosleep for timeouts. Map real Linux waits, not
# immediate timeout/success results. FDs, futex words and signal sets are guest data.
calls.update({7:'poll',23:'select',35:'nanosleep',96:'gettimeofday',100:'times',202:'futex',
              229:'clock_getres',230:'clock_nanosleep',270:'pselect6',271:'ppoll'})
# Linux x86_64 LP64, not the asm-generic syscall numbers. The network calls
# reach the guest Linux socket stack only: no host handle or broker grant.
calls.update({16:'ioctl',25:'mremap',26:'msync',27:'mincore',28:'madvise',36:'getitimer',37:'alarm',38:'setitimer',
 41:'socket',42:'connect',43:'accept',44:'sendto',45:'recvfrom',46:'sendmsg',47:'recvmsg',48:'shutdown',49:'bind',
 50:'listen',51:'getsockname',52:'getpeername',53:'socketpair',54:'setsockopt',55:'getsockopt',
 97:'getrlimit',98:'getrusage',99:'sysinfo',105:'setuid',106:'setgid',109:'setpgid',111:'chrix_getpgrp',112:'setsid',
 113:'setreuid',114:'setregid',115:'getgroups',116:'setgroups',117:'setresuid',118:'getresuid',119:'setresgid',120:'getresgid',
 121:'getpgid',124:'getsid',127:'rt_sigpending',128:'rt_sigtimedwait',130:'rt_sigsuspend',140:'getpriority',141:'setpriority',
 142:'sched_setparam',143:'sched_getparam',144:'sched_setscheduler',145:'sched_getscheduler',157:'prctl',160:'setrlimit',161:'chroot',
 162:'sync',200:'tkill',201:'time',203:'sched_setaffinity',204:'sched_getaffinity',221:'fadvise64',234:'tgkill',
 247:'waitid',272:'unshare',274:'get_robust_list',283:'timerfd_create',286:'timerfd_settime',287:'timerfd_gettime',
 288:'accept4',289:'signalfd4',290:'eventfd2',291:'epoll_create1',302:'prlimit64',306:'syncfs',319:'memfd_create',
 324:'membarrier',326:'copy_file_range',334:'rseq',435:'clone3',436:'close_range',437:'chrix_openat2',452:'fchmodat2'})
# x86 epoll_event is packed (12 bytes, not the 16-byte asm-generic LP64 ABI).
# Keep event buffers and implementation inside eventpoll.c; never rewrite user pointers.
ep='fs/eventpoll.c';es=orig(ep)
if 'EP_PRIVATE_BITS' not in es:raise ValueError('unexpected eventpoll implementation')
# This kernel image serves only x86_64 user tasks. Use Linux's own x86 layout
# selection, both for copy_{to,from}_user and the epoll io_uring helpers.
sub('include/uapi/linux/eventpoll.h',('#ifdef __x86_64__','#if defined(__x86_64__) || defined(CONFIG_WASM)'))
calls.update({213:'epoll_create',232:'epoll_wait',233:'epoll_ctl',281:'epoll_pwait',441:'epoll_pwait2'})
# systemd and normal file watchers. fsopen/fsconfig operate only on guest
# objects and still pass through Linux's credential checks, as does mount(2).
calls.update({91:'fchmod',122:'setfsuid',123:'setfsgid',125:'capget',126:'capset',149:'mlock',150:'munlock',
 170:'sethostname',171:'setdomainname',221:'fadvise64',252:'ioprio_get',253:'inotify_init',254:'inotify_add_watch',
 255:'inotify_rm_watch',294:'inotify_init1',307:'sendmmsg',299:'recvmmsg',428:'open_tree',429:'move_mount',
 430:'fsopen',431:'fsconfig',432:'fsmount',433:'fspick',442:'mount_setattr',434:'pidfd_open',424:'pidfd_send_signal',
 446:'landlock_restrict_self',332:'statx',309:'getcpu',187:'readahead',306:'syncfs'})
calls.update({40:'sendfile',85:'creat',103:'syslog',133:'mknod',135:'personality',146:'sched_get_priority_max',
 147:'sched_get_priority_min',148:'sched_rr_get_interval',153:'vhangup',155:'pivot_root',159:'adjtimex',
 164:'settimeofday',197:'removexattr',198:'lremovexattr',199:'fremovexattr',227:'clock_settime',250:'keyctl',
 251:'ioprio_set',259:'mknodat',275:'splice',276:'tee',277:'sync_file_range',278:'vmsplice',284:'eventfd',
 285:'fallocate',293:'chrix_pipe2',295:'preadv',296:'pwritev',305:'clock_adjtime',310:'process_vm_readv',
 311:'process_vm_writev',322:'execveat',327:'preadv2',328:'pwritev2',438:'pidfd_getfd',462:'mseal',
 300:'fanotify_init',301:'fanotify_mark',303:'name_to_handle_at',304:'open_by_handle_at',308:'setns',312:'kcmp',
 314:'sched_setattr',315:'sched_getattr',317:'seccomp',321:'bpf',325:'mlock2',444:'landlock_create_ruleset',
 445:'landlock_add_rule',457:'statmount',458:'listmount',
 425:'chrix_io_uring_setup',426:'chrix_io_uring_enter',427:'chrix_io_uring_register'})
# Keep the normal Linux file lookup, LSM checks and fd table operations. Only
# admit commands whose argument/result ABI we actually translate; not struct flock.
# Translate x86-64 O_DIRECT/O_LARGEFILE/O_DIRECTORY/O_NOFOLLOW bits in openat2(2)
# (glibc 2.43+ / GNU tar 1.35) before Linux validates and runs do_sys_openat2.
f='fs/open.c';anchor='SYSCALL_DEFINE4(openat2, int, dfd, const char __user *, filename,';s=orig(f)
if s.count(anchor)!=1:raise ValueError('unexpected Linux openat2 implementation')
put(f,s.replace(anchor,'''SYSCALL_DEFINE4(chrix_openat2, int, dfd, const char __user *, filename,
		struct open_how __user *, how, size_t, usize)
{
	int err;
	struct open_how tmp;
	u64 xflags;

	BUILD_BUG_ON(sizeof(struct open_how) < OPEN_HOW_SIZE_VER0);
	BUILD_BUG_ON(sizeof(struct open_how) != OPEN_HOW_SIZE_LATEST);
	static_assert(sizeof(struct open_how) == 24 && offsetof(struct open_how, mode) == 8 && offsetof(struct open_how, resolve) == 16);

	if (unlikely(usize < OPEN_HOW_SIZE_VER0))
		return -EINVAL;
	if (unlikely(usize > PAGE_SIZE))
		return -E2BIG;

	err = copy_struct_from_user(&tmp, sizeof(tmp), how, usize);
	if (err)
		return err;

	xflags = tmp.flags;
	tmp.flags = (xflags & ~(u64)(040000 | 0100000 | 0200000 | 0400000)) |
		    ((xflags & 040000)  ? (u64)O_DIRECT    : 0) |
		    ((xflags & 0100000) ? (u64)O_LARGEFILE : 0) |
		    ((xflags & 0200000) ? (u64)O_DIRECTORY : 0) |
		    ((xflags & 0400000) ? (u64)O_NOFOLLOW  : 0);

	audit_openat2_how(&tmp);

	if (!(tmp.flags & O_PATH) && force_o_largefile())
		tmp.flags |= O_LARGEFILE;

	return do_sys_openat2(dfd, filename, &tmp);
}
'''+anchor))
f='fs/fcntl.c';s=orig(f);anchor='SYSCALL_DEFINE3(fcntl, unsigned int, fd, unsigned int, cmd, unsigned long, arg)';end='\n#if BITS_PER_LONG == 32'
if s.count(anchor)!=1 or end not in s[s.index(anchor):]:raise ValueError('unexpected fcntl implementation')
i=s.index(anchor);j=s.index(end,i);impl=s[i:j].replace(anchor,'static long chrix_native_fcntl(unsigned int fd, unsigned int cmd, unsigned long arg)',1)
put(f,s[:i]+impl+'\n'+anchor+'''{ return chrix_native_fcntl(fd,cmd,arg); }
SYSCALL_DEFINE3(chrix_fcntl, unsigned int, fd, unsigned int, cmd, unsigned long, arg){
 const unsigned long xmask=040000|0100000|0200000|0400000;
 switch(cmd){
 case F_GETFD:case F_SETFD:case F_DUPFD:case F_DUPFD_CLOEXEC:case F_GET_SEALS:case F_ADD_SEALS:case F_GETPIPE_SZ:case F_SETPIPE_SZ:return chrix_native_fcntl(fd,cmd,arg);
 case F_GETLK:case F_SETLK:case F_SETLKW:case F_OFD_GETLK:case F_OFD_SETLK:case F_OFD_SETLKW:
    static_assert(sizeof(struct flock)==32 && offsetof(struct flock,l_start)==8 && offsetof(struct flock,l_len)==16 && offsetof(struct flock,l_pid)==24);
    return chrix_native_fcntl(fd,cmd,arg);
 case F_GETFL:{long f=chrix_native_fcntl(fd,cmd,arg);if(f<0)return f;
    return (f & ~(O_DIRECT|O_LARGEFILE|O_DIRECTORY|O_NOFOLLOW)) | ((f&O_DIRECT)?040000:0) |
           ((f&O_LARGEFILE)?0100000:0) | ((f&O_DIRECTORY)?0200000:0) | ((f&O_NOFOLLOW)?0400000:0);}
 case F_SETFL:return chrix_native_fcntl(fd,cmd,(arg&~xmask)|((arg&040000)?O_DIRECT:0)|((arg&0100000)?O_LARGEFILE:0)|
            ((arg&0200000)?O_DIRECTORY:0)|((arg&0400000)?O_NOFOLLOW:0));
 default:return -EINVAL;
 }
}
'''+s[j:])
# do_pipe2 stays private to fs/pipe.c. Preserve Linux FD allocation, copy_to_user,
# rollback and packet semantics; never translate an unknown guest bit into a known flag.
f='fs/pipe.c';anchor='SYSCALL_DEFINE2(pipe2, int __user *, fildes, int, flags)';s=orig(f)
if s.count(anchor)!=1:raise ValueError('unexpected Linux pipe implementation')
put(f,s.replace(anchor,'''SYSCALL_DEFINE1(chrix_pipe, int __user *, fildes)
{
 return do_pipe2(fildes, 0);
}
SYSCALL_DEFINE2(chrix_pipe2, int __user *, fildes, int, flags)
{
 /* x86 O_DIRECT is bit 14, not the AArch64 bit 16. Notification pipe uses O_EXCL. */
 if (flags & ~(02000000 | 04000 | 040000 | 0200)) return -EINVAL;
 return do_pipe2(fildes, (flags & 02000000 ? O_CLOEXEC : 0) |
                 (flags & 04000 ? O_NONBLOCK : 0) | (flags & 040000 ? O_DIRECT : 0) |
                 (flags & 0200 ? O_NOTIFICATION_PIPE : 0));
}
'''+anchor))
# Controlled io_uring (425/426/427): boot-time policy switch (chrix.io_uring=off|unpriv|on),
# strict unknown-bit rejection (-EINVAL), explicit soft-MMU/Fiber/hardware-poll boundary
# enforcement (-EOPNOTSUPP), and x86-64 O_* flag translation in openat/openat2/pipe SQEs.
# Also disable hardware NIC zero-copy RX queues (IO_URING_ZCRX) at Kconfig level.
sub('io_uring/Kconfig', ('config IO_URING_ZCRX\n\tdef_bool y', 'config IO_URING_ZCRX\n\tdef_bool n'))
f='io_uring/io_uring.c';s=orig(f)
anchor_ctl='static int __read_mostly sysctl_io_uring_disabled;'
if s.count(anchor_ctl)!=1:raise ValueError('unexpected io_uring sysctl anchor')
s=s.replace(anchor_ctl, anchor_ctl+'''
static int __init chrix_io_uring_param(char *str)
{
\tif (!str || !strcmp(str, "off") || !strcmp(str, "2")) {
\t\tsysctl_io_uring_disabled = 2;
\t} else if (!strcmp(str, "unpriv") || !strcmp(str, "1")) {
\t\tsysctl_io_uring_disabled = 1;
\t} else if (!strcmp(str, "on") || !strcmp(str, "0")) {
\t\tsysctl_io_uring_disabled = 0;
\t} else {
\t\tpr_warn("chrix: unknown chrix.io_uring=%s, disabling io_uring\\n", str);
\t\tsysctl_io_uring_disabled = 2;
\t}
\treturn 1;
}
__setup("chrix.io_uring=", chrix_io_uring_param);''')
anchor_enter='''SYSCALL_DEFINE6(io_uring_enter, unsigned int, fd, u32, to_submit,
\t\tu32, min_complete, u32, flags, const void __user *, argp,
\t\tsize_t, argsz)'''
end_enter='\nstatic const struct file_operations io_uring_fops'
if s.count(anchor_enter)!=1 or end_enter not in s[s.index(anchor_enter):]:
    raise ValueError('unexpected io_uring_enter implementation')
i=s.index(anchor_enter);j=s.index(end_enter,i)
enter_impl=s[i:j].replace(anchor_enter,'''static long chrix_native_io_uring_enter(unsigned int fd, u32 to_submit,
\t\tu32 min_complete, u32 flags, const void __user *argp,
\t\tsize_t argsz)''',1)
s=s[:i]+enter_impl+'\n'+anchor_enter+'''
{
\treturn chrix_native_io_uring_enter(fd, to_submit, min_complete, flags, argp, argsz);
}
SYSCALL_DEFINE6(chrix_io_uring_enter, unsigned int, fd, u32, to_submit,
\t\tu32, min_complete, u32, flags, const void __user *, argp,
\t\tsize_t, argsz)
{
\tif (unlikely(flags & ~IORING_ENTER_FLAGS))
\t\treturn -EINVAL;
\t/* SQPOLL/registered-ext-arg modes are explicitly disallowed on Chrix soft-MMU/Fibers. */
\tif (unlikely(flags & (IORING_ENTER_SQ_WAKEUP | IORING_ENTER_SQ_WAIT |
\t\t\t      IORING_ENTER_EXT_ARG_REG)))
\t\treturn -EOPNOTSUPP;
\treturn chrix_native_io_uring_enter(fd, to_submit, min_complete, flags, argp, argsz);
}
'''+s[j:]
anchor_setup='''SYSCALL_DEFINE2(io_uring_setup, u32, entries,
\t\tstruct io_uring_params __user *, params)'''
if s.count(anchor_setup)!=1:raise ValueError('unexpected io_uring_setup anchor')
s=s.replace(anchor_setup,'''SYSCALL_DEFINE2(chrix_io_uring_setup, u32, entries,
\t\tstruct io_uring_params __user *, params)
{
\tstruct io_ctx_config config;
\tint ret;

\tret = io_uring_allowed();
\tif (ret)
\t\treturn ret;

\tmemset(&config, 0, sizeof(config));
\tif (copy_from_user(&config.p, params, sizeof(config.p)))
\t\treturn -EFAULT;
\tif (!mem_is_zero(&config.p.resv, sizeof(config.p.resv)))
\t\treturn -EINVAL;
\tif (config.p.flags & ~IORING_SETUP_FLAGS)
\t\treturn -EINVAL;
\t/*
\t * Reject features that bypass syscall SMC boundaries (SQPOLL), pin arbitrary
\t * user VAs into long-term vmap rings outside io_uring_mmap VMAs (NO_MMAP /
\t * REGISTERED_FD_ONLY), or require hardware polling queues (IOPOLL).
\t */
\tif (config.p.flags & (IORING_SETUP_IOPOLL | IORING_SETUP_HYBRID_IOPOLL |
\t\t\t      IORING_SETUP_SQPOLL | IORING_SETUP_SQ_AFF |
\t\t\t      IORING_SETUP_NO_MMAP | IORING_SETUP_REGISTERED_FD_ONLY))
\t\treturn -EOPNOTSUPP;

\tconfig.p.sq_entries = entries;
\tconfig.uptr = params;
\treturn io_uring_create(&config);
}
'''+anchor_setup,1)
put(f,s)
f='io_uring/register.c';s=orig(f)
anchor_reg='''SYSCALL_DEFINE4(io_uring_register, unsigned int, fd, unsigned int, opcode,
\t\tvoid __user *, arg, unsigned int, nr_args)'''
if s.count(anchor_reg)!=1:raise ValueError('unexpected io_uring_register anchor')
i=s.index(anchor_reg)
reg_impl=s[i:].replace(anchor_reg,'''static long chrix_native_io_uring_register(unsigned int fd, unsigned int opcode,
\t\tvoid __user *arg, unsigned int nr_args)''',1)
put(f,s[:i]+reg_impl+'\n'+anchor_reg+'''
{
\treturn chrix_native_io_uring_register(fd, opcode, arg, nr_args);
}
SYSCALL_DEFINE4(chrix_io_uring_register, unsigned int, fd, unsigned int, opcode,
\t\tvoid __user *, arg, unsigned int, nr_args)
{
\tunsigned int op = opcode & ~IORING_REGISTER_USE_REGISTERED_RING;

\tif (op >= IORING_REGISTER_LAST)
\t\treturn -EINVAL;
\t/* Reject user-provided vmap buffer rings and physical NIC/ZCRX DMA queues. */
\tswitch (op) {
\tcase IORING_REGISTER_PBUF_RING:
\tcase IORING_UNREGISTER_PBUF_RING:
\tcase IORING_REGISTER_PBUF_STATUS:
\tcase IORING_REGISTER_MEM_REGION:
\tcase IORING_REGISTER_ZCRX_IFQ:
\tcase IORING_REGISTER_ZCRX_CTRL:
\tcase IORING_REGISTER_NAPI:
\tcase IORING_UNREGISTER_NAPI:
\t\treturn -EOPNOTSUPP;
\t}
\treturn chrix_native_io_uring_register(fd, opcode, arg, nr_args);
}
''')
f='io_uring/openclose.c';s=orig(f)
anchor_oa='''int io_openat_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
\tstruct io_open *open = io_kiocb_to_cmd(req, struct io_open);
\tu64 mode = READ_ONCE(sqe->len);
\tu64 flags = READ_ONCE(sqe->open_flags);

\topen->how = build_open_how(flags, mode);
\treturn __io_openat_prep(req, sqe);
}

int io_openat2_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
\tstruct io_open *open = io_kiocb_to_cmd(req, struct io_open);
\tstruct open_how __user *how;
\tsize_t len;
\tint ret;

\thow = u64_to_user_ptr(READ_ONCE(sqe->addr2));
\tlen = READ_ONCE(sqe->len);
\tif (len < OPEN_HOW_SIZE_VER0)
\t\treturn -EINVAL;

\tret = copy_struct_from_user(&open->how, sizeof(open->how), how, len);
\tif (ret)
\t\treturn ret;

\treturn __io_openat_prep(req, sqe);
}'''
anchor_pipe='''\tp->flags = READ_ONCE(sqe->pipe_flags);
\tif (p->flags & ~(O_CLOEXEC | O_NONBLOCK | O_DIRECT | O_NOTIFICATION_PIPE))
\t\treturn -EINVAL;'''
if s.count(anchor_oa)!=1 or s.count(anchor_pipe)!=1:
    raise ValueError('unexpected io_uring openclose implementation')
s=s.replace(anchor_oa,'''static inline u64 chrix_x64_open_flags(u64 xflags)
{
\treturn (xflags & ~(u64)(040000 | 0100000 | 0200000 | 0400000)) |
\t       ((xflags & 040000)  ? (u64)O_DIRECT    : 0) |
\t       ((xflags & 0100000) ? (u64)O_LARGEFILE : 0) |
\t       ((xflags & 0200000) ? (u64)O_DIRECTORY : 0) |
\t       ((xflags & 0400000) ? (u64)O_NOFOLLOW  : 0);
}

int io_openat_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
\tstruct io_open *open = io_kiocb_to_cmd(req, struct io_open);
\tu64 mode = READ_ONCE(sqe->len);
\tu64 flags = chrix_x64_open_flags(READ_ONCE(sqe->open_flags));

\topen->how = build_open_how(flags, mode);
\treturn __io_openat_prep(req, sqe);
}

int io_openat2_prep(struct io_kiocb *req, const struct io_uring_sqe *sqe)
{
\tstruct io_open *open = io_kiocb_to_cmd(req, struct io_open);
\tstruct open_how __user *how;
\tsize_t len;
\tint ret;

\thow = u64_to_user_ptr(READ_ONCE(sqe->addr2));
\tlen = READ_ONCE(sqe->len);
\tif (len < OPEN_HOW_SIZE_VER0)
\t\treturn -EINVAL;

\tret = copy_struct_from_user(&open->how, sizeof(open->how), how, len);
\tif (ret)
\t\treturn ret;

\topen->how.flags = chrix_x64_open_flags(open->how.flags);
\treturn __io_openat_prep(req, sqe);
}''',1)
s=s.replace(anchor_pipe,'''\t{
\t\tint xflags = READ_ONCE(sqe->pipe_flags);
\t\tif (xflags & ~(02000000 | 04000 | 040000 | 0200))
\t\t\treturn -EINVAL;
\t\tp->flags = (xflags & 02000000 ? O_CLOEXEC : 0) |
\t\t\t   (xflags & 04000 ? O_NONBLOCK : 0) |
\t\t\t   (xflags & 040000 ? O_DIRECT : 0) |
\t\t\t   (xflags & 0200 ? O_NOTIFICATION_PIPE : 0);
\t}''',1)
put(f,s)
f='arch/wasm/kernel/syscall_table.c';put(f,'// SPDX-License-Identifier: GPL-2.0-only\n#include <linux/syscalls.h>\n#include <asm/syscall.h>\n'+''.join('asmlinkage long __wasm_sys_'+n+'(const struct pt_regs *);\n' for n in calls.values())+'void * const sys_call_table[__NR_syscalls] = {\n [0 ... __NR_syscalls - 1] = __wasm_sys_ni_syscall,\n'+''.join(f' [{i}]=__wasm_sys_{n},\n' for i,n in calls.items())+'};\n')
f='arch/wasm/kernel/sys.c';put(f,orig(f)+'''
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/kdev_t.h>
#include <linux/stat.h>
#include <asm/statfs.h>
#include <linux/time_types.h>
#include <linux/timex.h>
#include <linux/poll.h>
#include <linux/eventpoll.h>
#include <linux/resource.h>
#include <linux/socket.h>
#include <linux/user_namespace.h>
#include <linux/uio.h>
#include <linux/futex.h>
#include <uapi/linux/sched.h>
#include <uapi/linux/landlock.h>
#include <uapi/linux/seccomp.h>
#include <uapi/linux/filter.h>
#include <uapi/linux/bpf.h>
#include <uapi/linux/io_uring.h>
#include <asm/ptrace.h>
#include <linux/shm.h>
#include <asm/shmbuf.h>
static_assert(sizeof(struct ipc64_perm)==48 && offsetof(struct ipc64_perm,mode)==20);
static_assert(sizeof(struct shmid64_ds)==112 && offsetof(struct shmid64_ds,shm_segsz)==48 &&
              offsetof(struct shmid64_ds,shm_cpid)==80 && offsetof(struct shmid64_ds,shm_nattch)==88);
static_assert(sizeof(struct iovec)==16 && offsetof(struct iovec,iov_len)==8);
static_assert(sizeof(struct statfs)==120 && offsetof(struct statfs,f_fsid)==56 && offsetof(struct statfs,f_flags)==80);
static_assert(sizeof(struct __kernel_timespec)==16 && offsetof(struct __kernel_timespec,tv_nsec)==8);
static_assert(sizeof(struct pollfd)==8 && offsetof(struct pollfd,events)==4 && offsetof(struct pollfd,revents)==6);
static_assert(sizeof(struct epoll_event)==12 && offsetof(struct epoll_event,data)==4);
static_assert(sizeof(struct rlimit64)==16 && sizeof(struct user_msghdr)==56 && offsetof(struct user_msghdr,msg_flags)==48);
static_assert(sizeof(struct robust_list_head)==24 && offsetof(struct robust_list_head,futex_offset)==8 && offsetof(struct robust_list_head,list_op_pending)==16);
static_assert(sizeof(struct statx)==256 && offsetof(struct statx,stx_size)==40 && offsetof(struct statx,stx_mtime)==112);
static_assert(sizeof(struct __kernel_timex)==208 && offsetof(struct __kernel_timex,status)==40 && offsetof(struct __kernel_timex,time)==72 && offsetof(struct __kernel_timex,tai)==160);
/* F2.4: Containers, micro-jail (Landlock/seccomp/BPF), and io_uring x86-64 LP64 UAPI assertions. */
static_assert(sizeof(struct clone_args)==88 && offsetof(struct clone_args,tls)==56 && offsetof(struct clone_args,cgroup)==80);
static_assert(sizeof(struct landlock_ruleset_attr)==48 && offsetof(struct landlock_ruleset_attr,handled_access_net)==8 && offsetof(struct landlock_ruleset_attr,scoped)==16 && offsetof(struct landlock_ruleset_attr,quiet_access_fs)==24);
static_assert(sizeof(struct landlock_path_beneath_attr)==12 && offsetof(struct landlock_path_beneath_attr,parent_fd)==8);
static_assert(sizeof(struct landlock_net_port_attr)==16 && offsetof(struct landlock_net_port_attr,port)==8);
static_assert(sizeof(struct seccomp_data)==64 && offsetof(struct seccomp_data,arch)==4 && offsetof(struct seccomp_data,instruction_pointer)==8 && offsetof(struct seccomp_data,args)==16);
static_assert(sizeof(struct seccomp_notif_sizes)==6);
static_assert(sizeof(struct seccomp_notif)==80 && offsetof(struct seccomp_notif,pid)==8 && offsetof(struct seccomp_notif,flags)==12 && offsetof(struct seccomp_notif,data)==16);
static_assert(sizeof(struct seccomp_notif_resp)==24 && offsetof(struct seccomp_notif_resp,val)==8 && offsetof(struct seccomp_notif_resp,error)==16 && offsetof(struct seccomp_notif_resp,flags)==20);
static_assert(sizeof(struct seccomp_notif_addfd)==24 && offsetof(struct seccomp_notif_addfd,srcfd)==12 && offsetof(struct seccomp_notif_addfd,newfd)==16 && offsetof(struct seccomp_notif_addfd,newfd_flags)==20);
static_assert(sizeof(struct sock_filter)==8 && sizeof(struct sock_fprog)==16 && offsetof(struct sock_fprog,filter)==8);
static_assert(sizeof(struct bpf_insn)==8 && offsetof(struct bpf_map_info,name)==24 && offsetof(struct bpf_prog_info,name)==64);
static_assert(sizeof(struct io_sqring_offsets)==40 && offsetof(struct io_sqring_offsets,user_addr)==32);
static_assert(sizeof(struct io_cqring_offsets)==40 && offsetof(struct io_cqring_offsets,user_addr)==32);
static_assert(sizeof(struct io_uring_params)==120 && offsetof(struct io_uring_params,sq_off)==40 && offsetof(struct io_uring_params,cq_off)==80);
static_assert(sizeof(struct io_uring_sqe)==64 && offsetof(struct io_uring_sqe,off)==8 && offsetof(struct io_uring_sqe,addr)==16 && offsetof(struct io_uring_sqe,len)==24 && offsetof(struct io_uring_sqe,user_data)==32);
static_assert(sizeof(struct io_uring_cqe)==16 && offsetof(struct io_uring_cqe,res)==8 && offsetof(struct io_uring_cqe,flags)==12);
static_assert(sizeof(struct io_uring_getevents_arg)==24 && offsetof(struct io_uring_getevents_arg,ts)==16);
#ifndef CONFIG_IO_URING
SYSCALL_DEFINE2(chrix_io_uring_setup, u32, entries, struct io_uring_params __user *, params){return -ENOSYS;}
SYSCALL_DEFINE6(chrix_io_uring_enter, unsigned int, fd, u32, to_submit, u32, min_complete, u32, flags, const void __user *, argp, size_t, argsz){return -ENOSYS;}
SYSCALL_DEFINE4(chrix_io_uring_register, unsigned int, fd, unsigned int, opcode, void __user *, arg, unsigned int, nr_args){return -ENOSYS;}
#endif
SYSCALL_DEFINE0(chrix_getpgrp){return task_pgrp_vnr(current);}
/* arch/wasm uses AArch64 fcntl bit assignments; translate the four differing bits. */
static long chrix_do_open(int dfd, const char __user *path, int flags, umode_t mode)
{
 int f = flags & ~(040000 | 0100000 | 0200000 | 0400000); /* x86 O_DIRECT/LARGEFILE/DIRECTORY/NOFOLLOW */
 if(flags & 040000) f |= O_DIRECT;
 if(flags & 0200000) f |= O_DIRECTORY;
 if(flags & 0400000) f |= O_NOFOLLOW;
 return do_sys_open(dfd,path,f|O_LARGEFILE,mode);
}
SYSCALL_DEFINE4(chrix_openat, int, dfd, const char __user *, path, int, flags, umode_t, mode){return chrix_do_open(dfd,path,flags,mode);}
SYSCALL_DEFINE3(chrix_open, const char __user *, path, int, flags, umode_t, mode){return chrix_do_open(AT_FDCWD,path,flags,mode);}
/* Linux x86-64 LP64 stat, not asm-generic stat and not x32/i386. */
struct chrix_stat {u64 dev,ino,nlink;u32 mode,uid,gid,pad;u64 rdev;s64 size,blksize,blocks;
 s64 atime,ansec,mtime,mnsec,ctime,cnsec,unused[3];};
static_assert(sizeof(struct chrix_stat)==144 && offsetof(struct chrix_stat,mode)==24 && offsetof(struct chrix_stat,atime)==72);
static long chrix_putstat(struct chrix_stat __user *out,const struct kstat *s){
 struct chrix_stat v={.dev=new_encode_dev(s->dev),.ino=s->ino,.nlink=s->nlink,.mode=s->mode,
 .uid=from_kuid_munged(current_user_ns(),s->uid),.gid=from_kgid_munged(current_user_ns(),s->gid),
 .rdev=new_encode_dev(s->rdev),.size=s->size,.blksize=s->blksize,.blocks=s->blocks,
 .atime=s->atime.tv_sec,.ansec=s->atime.tv_nsec,.mtime=s->mtime.tv_sec,.mnsec=s->mtime.tv_nsec,
 .ctime=s->ctime.tv_sec,.cnsec=s->ctime.tv_nsec};
 return copy_to_user(out,&v,sizeof(v))?-EFAULT:0;
}
SYSCALL_DEFINE2(chrix_fstat, int, fd, struct chrix_stat __user *, out){
 struct kstat s;int err=vfs_fstat(fd,&s);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE4(chrix_fstatat, int, dfd, const char __user *, path, struct chrix_stat __user *, out, int, flags){
 struct kstat s;int err=vfs_fstatat(dfd,path,&s,flags);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE2(chrix_stat, const char __user *, path, struct chrix_stat __user *, out){
 struct kstat s;int err=vfs_fstatat(AT_FDCWD,path,&s,0);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE2(chrix_lstat, const char __user *, path, struct chrix_stat __user *, out){
 struct kstat s;int err=vfs_fstatat(AT_FDCWD,path,&s,AT_SYMLINK_NOFOLLOW);return err?err:chrix_putstat(out,&s);
}
SYSCALL_DEFINE2(chrix_arch_prctl, int, op, unsigned long, addr)
{
 struct kw_regs *u = &current_pt_regs()->user;
 switch(op) {
 case 0x1001: case 0x1002:
  if (addr >= TASK_SIZE) return -EPERM;
  if(op==0x1002) u->tpidr_el0=addr; else u->x[27]=addr;
  return 0;
 case 0x1003: case 0x1004: return put_user(op==0x1003?u->tpidr_el0:u->x[27], (unsigned long __user *)addr);
 default: return -EINVAL;
 }
}
''')
