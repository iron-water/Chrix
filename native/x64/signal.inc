/* SPDX-License-Identifier: GPL-2.0-only
 * LP64 sigcontext with legacy FXSAVE (XFP3) and standard XSAVE YMM_Hi128 (XFP4)
 * frame support. All vector/FPU state is strictly task-owned; no host FPU state leaks.
 */
#define CHRIX_FP_XSTATE_MAGIC1 0x46505853U
#define CHRIX_FP_XSTATE_MAGIC2 0x46505845U
#define CHRIX_XFP4_ABI         0x58465034U
struct chrix_sc {
 u64 r8,r9,r10,r11,r12,r13,r14,r15,di,si,bp,bx,dx,ax,cx,sp,ip,flags;
 u16 cs,gs,fs,ss;
 u64 err,trapno,oldmask,cr2,fpstate,reserved[8];
};
struct chrix_uc {u64 flags,link;stack_t stack;struct chrix_sc sc;sigset_t mask;};
struct x64_frame {u64 ret;struct chrix_uc uc;struct siginfo info;};
struct chrix_fx {u16 cwd,swd,ftw,fop;u64 ip,dp;u32 mxcsr,mask;u8 st[128];u64 xmm[16][2];u32 reserved[12],sw[12];};
struct chrix_xsave_frame {struct chrix_fx fx;u64 xfeatures;u64 xcomp_bv;u64 hdr_reserved[6];u64 ymmh[16][2];u32 magic2;};
static_assert(sizeof(struct chrix_fx)==512 && offsetof(struct chrix_fx,xmm)==160 && offsetof(struct chrix_fx,sw)==464);
static_assert(offsetof(struct chrix_xsave_frame,ymmh)==576 && offsetof(struct chrix_xsave_frame,magic2)==832);
static_assert(sizeof(struct chrix_sc)==256 && offsetof(struct chrix_uc,sc)==40);
static_assert(offsetof(struct x64_frame,info)==312);
unsigned long signal_minsigstksz __ro_after_init;
#define G(n) u->x[9+(n)]
static int setup_rt_frame(struct ksignal *ksig,sigset_t *set,struct pt_regs *regs)
{
 struct kw_regs *u=&regs->user;struct chrix_sc c={}; struct x64_frame __user *sf;
 unsigned long sp=u->sp-128, top=sigsp(sp,ksig);int err;
 int use_xsave=(u->_pad==CHRIX_XFP4_ABI);
 struct chrix_xsave_frame xs={.fx={.cwd=0x37f,.mxcsr=u->fpcr,.mask=0xffff}};
 size_t fp_size=use_xsave?sizeof(xs):sizeof(xs.fx);void __user *fp;
 if(!(ksig->ka.sa.sa_flags & SA_RESTORER) || !ksig->ka.sa.sa_restorer) return -EFAULT;
 fp=(void __user *)round_down(top-fp_size,64);sf=(void __user *)(round_down((unsigned long)fp-sizeof(*sf),16)-8);
 if(!access_ok(sf,top-(unsigned long)sf) || ((on_sig_stack(u->sp) || top!=sp) && !on_sig_stack((unsigned long)sf)))return -EFAULT;
 memcpy(&xs.fx,&u->v[16],24);memcpy(xs.fx.st,&u->v[18],128);memcpy(xs.fx.xmm,u->v,sizeof(xs.fx.xmm));c.fpstate=(u64)fp;
 if(use_xsave){
  xs.fx.sw[0]=CHRIX_FP_XSTATE_MAGIC1;xs.fx.sw[1]=sizeof(xs);xs.fx.sw[2]=7;xs.fx.sw[3]=0;xs.fx.sw[4]=832;
  xs.xfeatures=7;xs.xcomp_bv=0;memcpy(xs.ymmh,current->thread.chrix_ymmh,sizeof(xs.ymmh));xs.magic2=CHRIX_FP_XSTATE_MAGIC2;
 }
 c.r8=G(8);c.r9=G(9);c.r10=G(10);c.r11=G(11);c.r12=G(12);c.r13=G(13);c.r14=G(14);c.r15=G(15);
 c.di=G(7);c.si=G(6);c.bp=G(5);c.bx=G(3);c.dx=G(2);c.ax=u->x[0];c.cx=G(1);c.sp=u->sp;c.ip=u->pc;c.flags=u->nzcv;c.cs=0x33;c.ss=0x2b;c.oldmask=set->sig[0];
 if(ksig->sig==SIGSEGV && ksig->info.si_code==SI_KERNEL)c.trapno=13;
 if(ksig->sig==SIGFPE && ksig->info.si_code>=FPE_FLTDIV && ksig->info.si_code<=FPE_FLTINV)c.trapno=current->thread.chrix_simd_fault?19:16;
 if(ksig->sig==SIGBUS && ksig->info.si_code==BUS_ADRALN)c.trapno=17;
 if(ksig->sig==SIGBUS && ksig->info.si_code==SI_KERNEL)c.trapno=12;
 err=copy_to_user(fp,&xs,fp_size);err|=clear_user(sf,sizeof(*sf));err|=put_user((u64)ksig->ka.sa.sa_restorer,&sf->ret);
 err|=__save_altstack(&sf->uc.stack,u->sp);err|=copy_to_user(&sf->uc.sc,&c,sizeof(c));err|=copy_to_user(&sf->uc.mask,set,sizeof(*set));
 if(ksig->ka.sa.sa_flags & SA_SIGINFO)err|=copy_siginfo_to_user(&sf->info,&ksig->info);
 if(err)return -EFAULT;
 memset(u->v,0,sizeof(u->v));u->v[16][0]=0x37f;u->fpcr=0x1f80;
 if(use_xsave)memset(current->thread.chrix_ymmh,0,sizeof(current->thread.chrix_ymmh));
 G(7)=ksig->sig;G(6)=(u64)&sf->info;G(2)=(u64)&sf->uc;u->x[0]=0;u->sp=(u64)sf;u->pc=(u64)ksig->ka.sa.sa_handler;u->nzcv&=~0x40500U;return 0;
}
SYSCALL_DEFINE0(rt_sigreturn)
{
 struct pt_regs *regs=current_pt_regs();struct kw_regs *u=&regs->user;struct x64_frame __user *sf=(void __user *)(u->sp-8);struct chrix_sc c;sigset_t set;
 struct chrix_xsave_frame xs={.fx={.cwd=0x37f,.mxcsr=0x1f80}};current->restart_block.fn=do_no_restart_syscall;
 if(!access_ok(sf,sizeof(*sf)) || copy_from_user(&c,&sf->uc.sc,sizeof(c)) || copy_from_user(&set,&sf->uc.mask,sizeof(set)) || c.ip>=TASK_SIZE || c.sp>=TASK_SIZE || c.cs!=0x33 || c.ss!=0x2b || c.gs || c.fs || restore_altstack(&sf->uc.stack)) {force_sig(SIGSEGV);return 0;}
 if(c.fpstate){
  if((c.fpstate&15) || copy_from_user(&xs.fx,(void __user *)c.fpstate,sizeof(xs.fx)) || (xs.fx.mxcsr&~0xffffU)) {force_sig(SIGSEGV);return 0;}
  if(xs.fx.sw[0]==CHRIX_FP_XSTATE_MAGIC1 && u->_pad==CHRIX_XFP4_ABI){
   if((c.fpstate&63) || copy_from_user(&xs,(void __user *)c.fpstate,sizeof(xs)) || xs.magic2!=CHRIX_FP_XSTATE_MAGIC2 || (xs.xfeatures & ~7ULL) || xs.xcomp_bv) {force_sig(SIGSEGV);return 0;}
   if(xs.xfeatures & 4ULL)memcpy(current->thread.chrix_ymmh,xs.ymmh,sizeof(xs.ymmh));
   else memset(current->thread.chrix_ymmh,0,sizeof(current->thread.chrix_ymmh));
  }else if(xs.fx.sw[0]){force_sig(SIGSEGV);return 0;}
  else if(u->_pad==CHRIX_XFP4_ABI)memset(current->thread.chrix_ymmh,0,sizeof(current->thread.chrix_ymmh));
 }
 memcpy(u->v,xs.fx.xmm,sizeof(xs.fx.xmm));memcpy(&u->v[16],&xs.fx,24);memcpy(&u->v[18],xs.fx.st,128);u->fpcr=xs.fx.mxcsr;
 set_current_blocked(&set);G(8)=c.r8;G(9)=c.r9;G(10)=c.r10;G(11)=c.r11;G(12)=c.r12;G(13)=c.r13;G(14)=c.r14;G(15)=c.r15;
 G(7)=c.di;G(6)=c.si;G(5)=c.bp;G(3)=c.bx;G(2)=c.dx;G(1)=c.cx;u->sp=c.sp;u->pc=c.ip;u->nzcv=(c.flags&0x40dd5U)|0x202;regs->cause=PT_CAUSE_NONE;return c.ax;
}
