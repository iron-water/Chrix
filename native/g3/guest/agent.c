// SPDX-License-Identifier: GPL-2.0-or-later
// Local guest agent. Commands come only from the private host-vsock session, not IP sockets.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define LIMIT (64*1024)
#define RESULT_CAP (128*1024)
static unsigned char req[RESULT_CAP+8192],reply[LIMIT+8192],result[RESULT_CAP+2];
static int stream(int f,void *v,size_t n,int wr){char *p=v;while(n){ssize_t k=wr?write(f,p,n):read(f,p,n);if(k<0&&errno==EINTR)continue;if(k<=0)return -1;p+=k;n-=k;}return 0;}
static int frame(int f,void *p,uint32_t n){uint32_t r;if(stream(f,&n,4,1)||stream(f,p,n,1)||stream(f,&r,4,0)||!r||r>sizeof(reply)||stream(f,reply,r,0))return -1;return r;}
static long long clockms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000LL+t.tv_nsec/1000000;}
#include "exec-argv.h"
#include "file-stream.h"
#include "terminal.h"
#include "tcp-stream.h"
#include "process-stream.h"
static int guest_http_loopback(const char *port_str,const unsigned char *data,uint32_t len,int seconds,int *used){
    char *endp=NULL;long port=strtol(port_str,&endp,10);
    if(!port_str[0]||!endp||*endp||port<1||port>65535||len==0||len>49152)return EINVAL;
    int s=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(s<0)return errno;
    struct sockaddr_in sa={0};sa.sin_family=AF_INET;sa.sin_addr.s_addr=htonl(INADDR_LOOPBACK);sa.sin_port=htons((uint16_t)port);
    long long end=clockms()+(seconds>0&&seconds<=30?seconds:15)*1000LL;
    int cr=connect(s,(struct sockaddr*)&sa,sizeof(sa));
    if(cr<0&&errno!=EINPROGRESS){int e=errno;close(s);return e;}
    if(cr<0){
        long long left=end-clockms();if(left<=0){close(s);return ETIMEDOUT;}
        struct pollfd pf={s,POLLOUT,0};int pr=poll(&pf,1,(int)left);
        if(pr<=0){close(s);return pr==0?ETIMEDOUT:errno;}
        int soerr=0;socklen_t sl=sizeof(soerr);
        if(getsockopt(s,SOL_SOCKET,SO_ERROR,&soerr,&sl)||soerr){close(s);return soerr?soerr:ECONNREFUSED;}
    }
    size_t sent=0;
    while(sent<len){
        long long left=end-clockms();if(left<=0){close(s);return ETIMEDOUT;}
        struct pollfd pf={s,POLLOUT,0};int pr=poll(&pf,1,(int)left);
        if(pr<=0){close(s);return pr==0?ETIMEDOUT:errno;}
        ssize_t k=write(s,data+sent,len-sent);
        if(k<0&&errno==EINTR)continue;if(k<=0){int e=k?errno:EPIPE;close(s);return e;}
        sent+=(size_t)k;
    }
    shutdown(s,SHUT_WR);
    *used=0;
    for(;;){
        long long left=end-clockms();if(left<=0){close(s);return ETIMEDOUT;}
        struct pollfd pf={s,POLLIN,0};int pr=poll(&pf,1,(int)left);
        if(pr<0&&errno==EINTR)continue;
        if(pr<=0){close(s);return pr==0?ETIMEDOUT:errno;}
        ssize_t k=read(s,result+*used,(size_t)(LIMIT-*used));
        if(k<0&&(errno==EINTR||errno==EAGAIN))continue;
        if(k<0){int e=errno;close(s);return e;}
        if(k==0)break;
        *used+=(int)k;
        if(*used>=LIMIT){
            unsigned char extra;
            ssize_t m=read(s,&extra,1);
            if(m>0){close(s);return EFBIG;}
            break;
        }
    }
    close(s);return 0;
}
static int command(char *s,int seconds,int *n,int sock,uint32_t id){int pipes[2];if(pipe(pipes))return 125;pid_t child=fork();if(!child){setpgid(0,0);close(pipes[0]);dup2(pipes[1],1);dup2(pipes[1],2);close(pipes[1]);int f=open("/dev/null",O_RDONLY);dup2(f,0);close(f);execl("/bin/sh","sh","-c",s,(char*)0);_exit(127);}close(pipes[1]);if(child<0){close(pipes[0]);return 125;}setpgid(child,child);fcntl(pipes[0],F_SETFL,O_NONBLOCK);long long end=clockms()+seconds*1000,next=clockms()+200;int status=0,done=0,eof=0,reason=0;*n=0;
    while(!done||!eof){struct pollfd p={pipes[0],POLLIN,0};poll(&p,1,5);for(;;){char buf[4096];ssize_t k=read(pipes[0],buf,sizeof(buf));if(!k){eof=1;break;}if(k<0)break;if(*n+k>LIMIT){reason=75;break;}memcpy(result+*n,buf,k);*n+=k;}if(!done)done=waitpid(child,&status,WNOHANG)==child;if(clockms()>=end)reason=124;else if(!done&&clockms()>=next){unsigned char q[5]={6};memcpy(q+1,&id,4);if(frame(sock,q,5)!=1||reply[0])reason=130;next=clockms()+200;}if(reason)break;}
    if(reason){kill(-child,SIGKILL);if(!done)waitpid(child,&status,0);}close(pipes[0]);return reason?reason:WIFEXITED(status)?WEXITSTATUS(status):128+WTERMSIG(status);}
/* The accounting session services only bounded EXA1 operations. A long ARG1
 * command or file transfer on either ordinary session cannot consume its lease. */
static int work(int f,int accounting,int *live){uint64_t agent_id;if(getrandom(&agent_id,sizeof(agent_id),0)!=sizeof(agent_id))return -1;int tagged=1;long long last_active=clockms();
    for(int i=0;i<XFER_SLOTS;i++)if(slots[i].active)xfer_close(&slots[i]);
    pty_expire(1);stream_expire(1);
    for(;;){xfer_expire();pty_expire(0);stream_expire(0);process_reap();req[0]=1;memcpy(req+1,&agent_id,8);req[9]=1;int n=frame(f,req,accounting?10:tagged?9:1);if(n<1)return -1;
        /* Older brokers do not recognize the tagged poll. Only negotiate polling:
         * never emulate run with a shell, or replay a rejected file transfer. */
        if(tagged&&n==4&&!memcmp(reply,"DENY",4)){if(accounting)return 1;tagged=0;continue;}
        if(reply[0]==0){*live=1;long long idle=clockms()-last_active;unsigned wait_us=idle<100?200u:(idle<2000?1000u:(idle<10000?5000u:(idle<30000?25000u:50000u)));usleep(wait_us);continue;}
        last_active=clockms();if(n<13)return -1;unsigned op=reply[0],deadline=reply[5];uint32_t id,len;uint16_t plen;memcpy(&id,reply+1,4);memcpy(&plen,reply+6,2);memcpy(&len,reply+8,4);
        if(plen>4096||len>LIMIT||n!=12+plen+(int)len||!plen||memchr(reply+12,0,plen))return -1;char path[4097];memcpy(path,reply+12,plen);path[plen]=0;int rc=0,used=0;
        if(accounting&&(op<20||op>22))rc=EOPNOTSUPP;
        else if(op==2&&deadline>0&&deadline<=120)rc=command(path,deadline,&used,f,id);
        else if(op==8)rc=arg_run(path,reply+12+plen,len,deadline,&used,f,id);
        else if(op>=9&&op<=13)rc=xfer(op,path,reply+12+plen,len,&used);
        else if(op>=14&&op<=17)rc=pty_op(op,path,reply+12+plen,len,&used,f);
        else if(op==18)rc=guest_http_loopback(path,reply+12+plen,len,deadline,&used);
        else if(op>=19&&op<=21)rc=stream_op(op,path,reply+12+plen,len,&used,deadline);
        else if(op==22)rc=accounting==(len!=0)?process_open(path,reply+12+plen,len,&used):EOPNOTSUPP;
        else if(op==3&&path[0]=='/'){int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);struct stat st;if(fd<0)rc=errno;else{if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||st.st_size>LIMIT)rc=27;else if(stream(fd,result,(size_t)st.st_size,0))rc=EIO;else used=st.st_size;close(fd);}}
        else if(op==4&&path[0]=='/'){/* Never implicitly overwrite a guest file. */int fd=open(path,O_CREAT|O_EXCL|O_NOFOLLOW|O_WRONLY,0600);if(fd<0)rc=errno;else{if(stream(fd,reply+12+plen,len,1)||fsync(fd))rc=EIO;close(fd);if(rc)unlink(path);}}
        else if(op==7&&!strcmp(path,"poweroff")&&len==0)rc=kill(1,0)?errno:0;
        else rc=EINVAL;req[0]=5;memcpy(req+1,&id,4);memcpy(req+5,&rc,4);memcpy(req+9,result,used);if(frame(f,req,9+used)<1)return -1;*live=1;
        /* PID 1 is Ubuntu's systemd. Signal 38 is Linux/glibc SIGRTMIN+4, documented
         * by systemd as starting poweroff.target. musl reserves a different SIGRTMIN. */
        if(op==7&&!rc){if(kill(1,38))return -1;pause();}}}
static int agent_loop(int accounting){
    unsigned wait_ms=0;
    for(;;){
        int f=socket(AF_VSOCK,SOCK_STREAM|SOCK_CLOEXEC,0),live=0;
        if(f>=0){
            struct sockaddr_vm a={.svm_family=AF_VSOCK,.svm_cid=VMADDR_CID_HOST,.svm_port=4040};
            int r=-1;if(!connect(f,(struct sockaddr*)&a,sizeof(a)))r=work(f,accounting,&live);
            close(f);if(r==1)return 0;
        }
        /* Reconnect at once after a live session resets; consecutive failures
         * back off exponentially from 10 ms up to a 1 s cap; live resets it. */
        if(live)wait_ms=0;
        else{wait_ms=wait_ms<10?10:wait_ms*2;if(wait_ms>1000)wait_ms=1000;}
        if(wait_ms)usleep(wait_ms*1000);
    }
}
int main(void){
    signal(SIGPIPE,SIG_IGN);
    /* Independent ordinary sessions preserve the legacy command/stream ABI. */
    pid_t dedicated=fork();
    if(!dedicated)return agent_loop(1);
    if(fork()<0)return 1;
    return agent_loop(0);
}
