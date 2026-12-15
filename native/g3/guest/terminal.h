/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <grp.h>
#include <pwd.h>
#include <sys/ioctl.h>
#include <termios.h>
enum { PTY_SLOTS=8, PTY_READ=131060, PTY_WRITE=16384 };
struct terminal {int active,fd;pid_t child;unsigned char id[16];long long expiry,last_active;};
static struct terminal ptys[PTY_SLOTS];
static void pty_end(struct terminal *t){
    if(!t->active)return;
    close(t->fd); /* closing the master sends HUP to the guest foreground job */
    /* This is the unreaped child we started. A missed lease never signals an arbitrary PID. */
    kill(-t->child,SIGHUP);kill(t->child,SIGHUP);int st;
    for(int i=0;i<10;i++){pid_t p=waitpid(t->child,&st,WNOHANG);if(p==t->child||(p<0&&errno==ECHILD))goto done;usleep(10000);}
    kill(-t->child,SIGKILL);kill(t->child,SIGKILL);while(waitpid(t->child,&st,0)<0&&errno==EINTR){}
done:t->active=0;
}
static void pty_expire(int all){for(int i=0;i<PTY_SLOTS;i++)if(ptys[i].active&&(all||ptys[i].expiry<clockms()))pty_end(&ptys[i]);}
static int pty_size(int fd,const unsigned char *b,size_t n){
    if(n!=4)return EINVAL;unsigned w=arg_u16(b),h=arg_u16(b+2);if(w<1||w>1024||h<1||h>1024)return EINVAL;
    struct winsize ws={.ws_col=(unsigned short)w,.ws_row=(unsigned short)h};return ioctl(fd,TIOCSWINSZ,&ws)<0?errno:0;
}
static int pty_drain(int fd,int *have,int *eof){
    while(*have<PTY_READ){
        ssize_t k=read(fd,result+12+*have,(size_t)(PTY_READ-*have));
        if(k>0){*have+=(int)k;continue;}
        if(k==0){*eof=1;return 0;}
        if(errno==EINTR)continue;
        if(errno==EAGAIN||errno==EWOULDBLOCK){*eof=0;return 0;}
        if(errno==EIO){*eof=1;return 0;}
        return errno;
    }
    return 0;
}
static int pty_write_some(int fd,const unsigned char *data,size_t len,uint32_t *sent){
    while((size_t)*sent<len){
        ssize_t k=write(fd,data+*sent,len-(size_t)*sent);
        if(k>0){*sent+=(uint32_t)k;continue;}
        if(k<0&&errno==EINTR)continue;
        if(k<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EIO))return 0;
        return errno;
    }
    return 0;
}
static int pty_open_session(const char *path,const unsigned char *b,size_t n,int *used,int sock){
    if(strcmp(path,"/bin/bash"))return EACCES;
    /* Minimal distributions may ship only a POSIX shell. The request still
     * selects the fixed guest default, never an arbitrary substituted program. */
    const char *shell=path;if(access(path,X_OK)<0&&errno==ENOENT)shell="/bin/sh";
    struct terminal *t=NULL;for(int i=0;i<PTY_SLOTS;i++)if(!ptys[i].active){t=&ptys[i];break;}if(!t)return EBUSY;
    if(getrandom(t->id,16,0)!=16)return EIO;int master=posix_openpt(O_RDWR|O_NOCTTY|O_CLOEXEC|O_NONBLOCK);if(master<0)return errno;
    char name[96];int e=pty_size(master,b,n);if(!e&&(grantpt(master)||unlockpt(master)))e=errno;if(!e)e=ptsname_r(master,name,sizeof(name));
    if(e){close(master);return e;}int slave=open(name,O_RDWR|O_NOCTTY|O_CLOEXEC);if(slave<0){e=errno;close(master);return e;}
    int has_user=0;uid_t uid=0;gid_t gid=0;char uname[64]={0},uhome[256]={0};
    struct passwd *pw=getpwnam("mio");
    if(pw&&pw->pw_name&&pw->pw_dir&&strlen(pw->pw_name)<sizeof(uname)&&strlen(pw->pw_dir)<sizeof(uhome)){
        has_user=1;uid=pw->pw_uid;gid=pw->pw_gid;strcpy(uname,pw->pw_name);strcpy(uhome,pw->pw_dir);
    }
    pid_t pid=fork();if(pid<0){e=errno;close(master);close(slave);return e;}
    if(!pid){close(master);if(sock>2)close(sock);if(setsid()<0||ioctl(slave,TIOCSCTTY,0)<0)_exit(125);
        for(int i=0;i<3;i++)if(dup2(slave,i)<0)_exit(125);if(slave>2)close(slave);
        for(int s=1;s<NSIG;s++)if(s!=SIGKILL&&s!=SIGSTOP)signal(s,SIG_DFL);
        if(has_user){
            if(fchown(0,uid,5)<0&&fchown(0,uid,gid)<0){}
            if(fchmod(0,0620)<0){}
            if(initgroups(uname,gid)||setgid(gid)||setuid(uid))_exit(125);
            if(setenv("USER",uname,1)||setenv("LOGNAME",uname,1)||setenv("TERM","xterm-256color",1)||setenv("COLORTERM","truecolor",1)||setenv("HOME",uhome,1)||chdir(uhome))_exit(125);
        }else{
            if(setenv("TERM","xterm-256color",1)||setenv("COLORTERM","truecolor",1)||setenv("HOME","/root",1)||chdir("/root"))_exit(125);
        }
        execl(shell,shell+5,"-i",(char *)0);_exit(errno==ENOENT?127:126);}
    close(slave);t->fd=master;t->child=pid;t->last_active=clockms();t->expiry=t->last_active+60000;t->active=1;
    uint32_t max_w=PTY_WRITE,max_r=PTY_READ;
    memcpy(result,t->id,16);memcpy(result+16,&max_w,4);memcpy(result+20,&max_r,4);*used=24;return 0;
}
static int pty_op(unsigned op,const char *path,const unsigned char *data,size_t len,int *used,int sock){
    if(op==14)return pty_open_session(path,data,len,used,sock);
    unsigned char id[16];if(!xfer_token(path,id))return EINVAL;struct terminal *t=NULL;for(int i=0;i<PTY_SLOTS;i++)if(ptys[i].active&&!memcmp(id,ptys[i].id,16)){t=&ptys[i];break;}if(!t)return ENOENT;
    long long now=clockms();t->expiry=now+60000;
    if(op==17){if(len)return EINVAL;pty_end(t);return 0;}
    if(op==16){int r=pty_size(t->fd,data,len);if(!r)t->last_active=now;return r;}
    if(op!=15||len>PTY_WRITE)return EINVAL;
    uint32_t sent=0,ended=0;int32_t code=-1;int have=0,eof=0,err=0;
    if(len){
        err=pty_write_some(t->fd,data,len,&sent);
        if(err)return err;
        if(sent)t->last_active=now;
    }
    err=pty_drain(t->fd,&have,&eof);
    if(err)return err;
    if(have==0&&!eof){
        int wait_ms;
        if(len>0)wait_ms=((size_t)sent<len)?1:2;
        else{
            long long idle=now-t->last_active;
            wait_ms=idle<500?4:(idle<3000?10:20);
        }
        short ev=(len>0&&(size_t)sent<len)?(short)(POLLIN|POLLOUT):(short)POLLIN;
        struct pollfd pollfd={t->fd,ev,0};
        int pr=poll(&pollfd,1,wait_ms);
        if(pr<0&&errno!=EINTR)return errno;
        if(pr>0){
            if(len>0&&(size_t)sent<len&&(pollfd.revents&POLLOUT)){
                err=pty_write_some(t->fd,data,len,&sent);
                if(err)return err;
                if(sent)t->last_active=clockms();
            }
            err=pty_drain(t->fd,&have,&eof);
            if(err)return err;
        }
    }
    if(have>0)t->last_active=clockms();
    siginfo_t child={0};
    if(waitid(P_PID,(id_t)t->child,&child,WEXITED|WNOWAIT|WNOHANG)<0&&errno!=EINTR)return errno;
    if(child.si_pid==t->child){
        if(have<PTY_READ&&!eof){
            err=pty_drain(t->fd,&have,&eof);
            if(err)return err;
        }
        if(have<PTY_READ){ended=1;code=child.si_code==CLD_EXITED?child.si_status:128+child.si_status;}
    }else if(have==0&&eof){
        usleep(5000);
        if(waitid(P_PID,(id_t)t->child,&child,WEXITED|WNOWAIT|WNOHANG)==0&&child.si_pid==t->child){
            ended=1;code=child.si_code==CLD_EXITED?child.si_status:128+child.si_status;
        }
    }
    memcpy(result,&sent,4);memcpy(result+4,&ended,4);memcpy(result+8,&code,4);*used=12+have;return 0;
}
