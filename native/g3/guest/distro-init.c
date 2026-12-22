/* SPDX-License-Identifier: GPL-2.0-or-later */
/* PID 1 for the optional EROFS roots, not a replacement for Ubuntu systemd. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static pid_t launch(int role){
    pid_t pid=fork();if(pid!=0)return pid;
    sigset_t empty;sigemptyset(&empty);sigprocmask(SIG_SETMASK,&empty,NULL);
    if(setsid()<0)_exit(125);
    if(role==1){int fd=open("/dev/hvc0",O_RDWR);if(fd<0||ioctl(fd,TIOCSCTTY,0)<0)_exit(125);
        for(int i=0;i<=2;i++)if(dup2(fd,i)<0)_exit(125);if(fd>2)close(fd);
        if(chdir("/root"))_exit(125);execl("/bin/sh","-sh",(char*)NULL);}
    else if(role==2)execl("/usr/local/lib/chrix/service","chrix-service","--daemon",(char*)NULL);
    else if(role==3)execl("/usr/local/lib/chrix/chrix-wayland-relay","chrix-wayland-relay","--text-clipboard",(char*)NULL);
    else if(role==4){
        if(geteuid()==0){if(setgid(1000)!=0||setuid(1000)!=0)_exit(125);}
        setenv("XDG_RUNTIME_DIR","/run/user/1000",1);
        setenv("PULSE_SERVER","unix:/run/user/1000/pulse/native",1);
        execl("/usr/local/lib/chrix/chrix-audio-init.sh","chrix-audio-init.sh",(char*)NULL);
    }
    else execl("/usr/local/lib/chrix/agent","chrix-agent",(char*)NULL);
    _exit(127);
}
static long long ms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000LL+t.tv_nsec/1000000;}
int main(void){
    struct utsname u;if(getpid()!=1||uname(&u)||!(strstr(u.release,"-chrix-g3")||(!strcmp(u.machine,"x86_64")&&strstr(u.release,"-chrix-g5"))))return 126;
    if(sethostname("NaiLoong",8)<0){}
    setenv("PATH","/opt/chrix-node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",0);setenv("HOME","/root",1);setenv("TERM","xterm-256color",1);
    sigset_t set;sigemptyset(&set);sigaddset(&set,SIGCHLD);sigaddset(&set,SIGTERM);sigaddset(&set,SIGINT);sigaddset(&set,38);sigprocmask(SIG_BLOCK,&set,NULL);
    int tty=0,wayland=0,audio=0;char line[4096]={0};FILE *f=fopen("/proc/cmdline","r");
    if(f){
        if(fgets(line,sizeof(line),f))for(char *s=strtok(line," \n");s;s=strtok(NULL," \n")){
            if(!strcmp(s,"chrix.tty=1"))tty=1;
            if(!strcmp(s,"chrix.wayland=1"))wayland=1;
            if(!strcmp(s,"chrix.audio=1"))audio=1;
        }
        fclose(f);
    }
    if(wayland){
        const char *runtime="/run/chrix-wayland";
        struct stat st;
        if(access("/run/chrix-safe-mode",F_OK)==0||access("/usr/local/lib/chrix/chrix-wayland-relay",X_OK)!=0||
           (mkdir(runtime,0700)&&errno!=EEXIST)||lstat(runtime,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=geteuid()||
           (st.st_mode&0777)!=0700||setenv("XDG_RUNTIME_DIR",runtime,1)||setenv("WAYLAND_DISPLAY","chrix-wayland-0",1))wayland=0;
    }
    if(audio&&(access("/run/chrix-safe-mode",F_OK)==0||access("/usr/local/lib/chrix/chrix-audio",X_OK)!=0))audio=0;
    pid_t agent=-1,shell=-1,services=-1,display=-1,audio_proc=-1;
    long long agent_at=0,shell_at=0,services_at=0,display_at=0,audio_at=0;
    fputs("[chrix-init] starting distribution userspace\n",stderr);
    for(;;){long long now=ms();if(agent<0&&now>=agent_at){agent=launch(0);agent_at=now+1000;}
        if(tty&&shell<0&&now>=shell_at){shell=launch(1);shell_at=now+1000;}
        if(services<0&&now>=services_at){services=launch(2);services_at=now+1000;}
        if(wayland&&display<0&&now>=display_at){display=launch(3);display_at=now+1000;}
        if(audio&&audio_proc<0&&now>=audio_at){audio_proc=launch(4);audio_at=now+1000;}
        struct timespec wait={.tv_sec=1};int sig=sigtimedwait(&set,NULL,&wait);if(sig==SIGTERM||sig==SIGINT||sig==38)break;
        for(;;){siginfo_t si={0};if(waitid(P_ALL,0,&si,WEXITED|WNOHANG|WNOWAIT)||si.si_pid<=0)break;pid_t p=si.si_pid;
            if(p==agent){kill(-agent,SIGTERM);agent=-1;}if(p==shell)shell=-1;if(p==services)services=-1;if(p==display)display=-1;if(p==audio_proc)audio_proc=-1;
            while(waitpid(p,NULL,0)<0&&errno==EINTR){}}}
    kill(-1,SIGTERM);for(int i=0;i<20;i++){while(waitpid(-1,NULL,WNOHANG)>0){}usleep(10000);}kill(-1,SIGKILL);
    sync();fputs("[chrix-init] synced; poweroff\n",stderr);reboot(RB_POWER_OFF);return 125;
}
