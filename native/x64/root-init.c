/* SPDX-License-Identifier: GPL-2.0-or-later */
/* PID 1 for a volatile amd64 root. The shell, loader, utilities and package
 * database come from the distribution, not this supervisor. */
#if !defined(__linux__) || !defined(__x86_64__)
#error This supervisor is a Linux x86-64 guest program.
#endif
enum {OPEN=2,CLOSE=3,WR=1,ACCESS=21,PID=39,CLONE=56,EXEC=59,EXIT=60,WAIT=61,MKDIR=83,MOUNT=165,REBOOT=169,SETHOSTNAME=170};
static inline long sc(long nr,long a,long b,long c,long d,long e){
    register long r10 __asm__("r10")=d,r8 __asm__("r8")=e;
    __asm__ volatile("syscall":"+a"(nr):"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8):"rcx","r11","memory","cc");return nr;
}
#define call3(n,a,b,c) sc(n,(long)(a),(long)(b),(long)(c),0,0)

int run(void) {
    static const char *const env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","HOME=/root","LC_ALL=C","TERM=vt100",0};
    static const char *const script[]={"/bin/sh","/chrix-run.sh",0},*const interactive[]={"/bin/sh","-i",0};
    if(call3(PID,0,0,0)!=1)return 126;
    (void)call3(SETHOSTNAME,"NaiLoong",8,0);
    /* Some programs need real /dev/null, /proc/self/fd, or mount metadata even
     * on an offline RAM root. These are guest Linux filesystems, not host mounts. */
    const char *const points[]={"/dev","/proc","/sys","/dev/pts"};const char *const types[]={"devtmpfs","proc","sysfs","devpts"};
    for(unsigned i=0;i<4;i++){call3(MKDIR,points[i],0755,0);long rc=sc(MOUNT,(long)types[i],(long)points[i],(long)types[i],i==1||i==2?14:2,0);if(rc<0&&rc!=-16){call3(WR,2,"chrix-init: guest mount failed\n",31);sc(REBOOT,0xfee1dead,0x28121969,0x4321fedc,0,0);return 125;}}
    int has_script=call3(ACCESS,"/chrix-run.sh",0,0)==0;
    long child=call3(CLONE,17,0,0);int status=0;
    if(child==0){call3(EXEC,"/bin/sh",has_script?script:interactive,env);call3(EXIT,126,0,0);}
    int code=125;if(child>0 && call3(WAIT,child,&status,0)==child)code=(status&127)?128+(status&127):(status>>8)&255;
    char msg[]="CHRIX-AMD64-SHELL-EXIT=000\n";msg[23]='0'+code/100;msg[24]='0'+code/10%10;msg[25]='0'+code%10;
    call3(WR,1,msg,sizeof(msg)-1);sc(REBOOT,0xfee1dead,0x28121969,0x4321fedc,0,0);return 125;
}
