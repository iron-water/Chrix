/* SPDX-License-Identifier: GPL-2.0-or-later */
/* One engine guest relay. The host never supplies a Unix socket path or shell
 * arguments. Only the same guest's dockerd socket can receive bytes. */
#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/time.h>
#include <sys/un.h>
#include <linux/magic.h>
#include <linux/vm_sockets.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define DOCKER_SOCKET "/run/chrix-docker/docker.sock"
#define RUN_DIR "/run/chrix-docker"
#define KEY_NAME "relay.key"
#define RELAY_KEY RUN_DIR "/" KEY_NAME
#define KEY_LEN 32u
#define PORT 4045u
#define HEADER 17u
#define CHUNK 16384u
#define WINDOW (4u*CHUNK)
#define FLOWS 48
#define POLL_MS 8

enum {HELLO=1,PULL,OPEN,DATA,FIN,RESET,CREDIT,ACK,WAIT};
struct frame {uint8_t wire[HEADER+CHUNK]; size_t size;};
struct flow {
    uint32_t id, credit;
    int fd;
    bool connecting, read_eof, sent_fin, host_fin, write_eof;
    size_t have, out;
    uint8_t to_docker[WINDOW], to_host[CHUNK];
};
static struct flow fs[FLOWS];
static volatile sig_atomic_t stopping;
static uint64_t session;

static void halt(int sig) {(void)sig;stopping=1;}
static uint64_t getle(const uint8_t *p,unsigned n){uint64_t x=0;for(unsigned i=0;i<n;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
static void putle(uint8_t *p,uint64_t x,unsigned n){for(unsigned i=0;i<n;i++)p[i]=(uint8_t)(x>>(8*i));}
static int interrupted(void){return errno==EINTR&&!stopping;}
static int io_all(int fd,uint8_t *p,size_t size,bool writing){
    while(size&&!stopping){ssize_t n=writing?send(fd,p,size,MSG_NOSIGNAL):read(fd,p,size);if(n<0&&interrupted())continue;if(n<=0)return -1;p+=n;size-=(size_t)n;}
    return size?-1:0;
}
static int talk(int fd,uint8_t op,uint32_t id,uint32_t arg,const uint8_t *data,struct frame *r){
    uint8_t h[4+HEADER];size_t len=data?(op==HELLO?KEY_LEN:arg):0;if(len>CHUNK)return -1;
    putle(h,HEADER+len,4);h[4]=op;putle(h+5,session,8);putle(h+13,id,4);putle(h+17,arg,4);
    if(io_all(fd,h,sizeof(h),true)||(len&&io_all(fd,(uint8_t *)data,len,true))||io_all(fd,h,4,false))return -1;
    r->size=(size_t)getle(h,4);if(r->size<HEADER||r->size>sizeof(r->wire)||io_all(fd,r->wire,r->size,false))return -1;
    size_t body=(size_t)getle(r->wire+13,4);
    if(r->wire[0]==DATA?(body==0||r->size!=HEADER+body):r->size!=HEADER)return -1;
    uint64_t got=getle(r->wire+1,8);
    if(op==HELLO){if(r->wire[0]!=HELLO||getle(r->wire+9,4)!=0||body!=1||got==0)return -1;session=got;}
    else if(got!=session||(op!=PULL&&getle(r->wire+9,4)!=id))return -1;
    return r->wire[0];
}
static void drop(struct flow *f){if(f->id){close(f->fd);f->id=0;}}
static int reset(int vs,struct flow *f,struct frame *r){uint32_t id=f->id;drop(f);return talk(vs,RESET,id,0,NULL,r)==RESET?0:-1;}
static int open_unix(void){
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(fd<0)return -1;
    struct sockaddr_un to={.sun_family=AF_UNIX,.sun_path=DOCKER_SOCKET};
    if(connect(fd,(struct sockaddr*)&to,sizeof(to))<0){int err=errno;if(err==EINPROGRESS)return fd;close(fd);return -1;}
    return fd;
}
static struct flow *find(uint32_t id){for(int i=0;i<FLOWS;i++)if(fs[i].id==id)return &fs[i];return NULL;}
static int handle(int vs,struct frame *r){
    uint32_t id=(uint32_t)getle(r->wire+9,4),arg=(uint32_t)getle(r->wire+13,4);
    int kind=r->wire[0];if(kind==WAIT)return id==0&&arg==0?0:-1;if(!id)return -1;
    struct flow *f=find(id);
    if(kind==OPEN){
        if(f||arg!=WINDOW)return -1;
        struct flow *slot=find(0);int fd=slot?open_unix():-1;
        if(fd<0)return talk(vs,RESET,id,0,NULL,r)==RESET?1:-1;
        memset(slot,0,sizeof(*slot));slot->id=id;slot->fd=fd;slot->connecting=true;return 1;
    }
    if(kind==RESET){if(f)drop(f);return 1;}
    if(!f) return talk(vs,RESET,id,0,NULL,r)==RESET?1:-1;
    if(kind==FIN&&arg==0&&!f->host_fin){f->host_fin=true;return 1;}
    if(kind==DATA&&!f->host_fin&&arg<=WINDOW-f->have){memcpy(f->to_docker+f->have,r->wire+HEADER,arg);f->have+=arg;return 1;}
    return -1;
}
static int service(int vs,struct flow *f,struct frame *r){
    if(f->connecting){
        struct pollfd p={.fd=f->fd,.events=POLLOUT};int status=poll(&p,1,0);
        if(status<0)return interrupted()?0:-1;
        if(!status)return 0;
        int err=0;socklen_t n=sizeof(err);
        if(getsockopt(f->fd,SOL_SOCKET,SO_ERROR,&err,&n)||err)return reset(vs,f,r);
        f->connecting=false;
    }
    if(f->have){
        ssize_t n=send(f->fd,f->to_docker,f->have,MSG_NOSIGNAL);
        if(n>0){f->have-=(size_t)n;memmove(f->to_docker,f->to_docker+n,f->have);f->credit+=(uint32_t)n;}
        else if(n<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK&&!interrupted())return reset(vs,f,r);
    }
    if(f->credit){int got=talk(vs,CREDIT,f->id,f->credit,NULL,r);if(got==RESET){drop(f);return 0;}if(got!=ACK)return -1;f->credit=0;}
    if(!f->have&&f->host_fin&&!f->write_eof){
        if(shutdown(f->fd,SHUT_WR)&&errno!=ENOTCONN)return reset(vs,f,r);
        f->write_eof=true;
    }
    if(!f->read_eof&&!f->out){
        ssize_t n=read(f->fd,f->to_host,sizeof(f->to_host));
        if(n>0)f->out=(size_t)n;
        else if(!n)f->read_eof=true;
        else if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&!interrupted())return reset(vs,f,r);
    }
    if(f->out||(f->read_eof&&!f->sent_fin)){
        int op=f->out?DATA:FIN;
        int got=talk(vs,(uint8_t)op,f->id,(uint32_t)f->out,f->out?f->to_host:NULL,r);
        if(got==RESET){drop(f);return 0;}
        if(got==ACK){f->out=0;if(op==FIN)f->sent_fin=true;}
        else if(got!=WAIT)return -1;
    }
    if(f->sent_fin&&f->write_eof)drop(f);
    return 0;
}
static int bootstrap(struct frame *r,int vs){
    uint8_t key[KEY_LEN];struct stat st;
    int fd=open(RELAY_KEY,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return -1;
    int bad=fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_gid!=0||(st.st_mode&07777)!=0600||st.st_size!=KEY_LEN||io_all(fd,key,sizeof(key),false);
    close(fd);session=0;
    int result=bad?-1:talk(vs,HELLO,0,1,key,r);
    for(size_t i=0;i<sizeof(key);i++)((volatile uint8_t *)key)[i]=0;
    return result==HELLO?0:-1;
}
static int engine(int vs){
    struct frame r;
    if(bootstrap(&r,vs))return -1;
    while(!stopping){
        for(int i=0;i<FLOWS;i++)if(fs[i].id&&service(vs,&fs[i],&r))return -1;
        bool activity=false;
        for(int i=0;i<32&&!stopping;i++){
            if(talk(vs,PULL,0,0,NULL,&r)<0)return -1;
            int n=handle(vs,&r);if(n<0)return -1;if(!n)break;activity=true;
        }
        if(activity)continue;
        struct pollfd p[FLOWS];nfds_t count=0;
        for(int i=0;i<FLOWS;i++)if(fs[i].id){
            struct flow *f=&fs[i];short events=0;
            if(f->connecting||f->have)events|=POLLOUT;
            if(!f->read_eof&&!f->out)events|=POLLIN;
            if(events)p[count++]=(struct pollfd){.fd=f->fd,.events=events};
        }
        if(poll(p,count,POLL_MS)<0&&!interrupted())return -1;
    }
    return 0;
}
static int connect_vsock(void){
    int fd=socket(AF_VSOCK,SOCK_STREAM|SOCK_CLOEXEC,0);if(fd<0)return -1;
    struct sockaddr_vm host={.svm_family=AF_VSOCK,.svm_cid=VMADDR_CID_HOST,.svm_port=PORT};
    struct timeval timeout={.tv_sec=4};
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))||setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))||
       connect(fd,(struct sockaddr *)&host,sizeof(host))){close(fd);return -1;}
    return fd;
}
/* Called only by the trusted engine lifecycle owner over guest stdin. The
 * current/forked generation's key must not go through argv or the overlay. */
static int install_key(void){
    uint8_t key[KEY_LEN+1];size_t length=0;int result=1,dir=-1,fd=-1;
    struct stat st;struct statfs fsinfo;char pending[40];bool created=false;
    umask(077);
    while(length<sizeof(key)){
        ssize_t n=read(STDIN_FILENO,key+length,sizeof(key)-length);
        if(n<0&&errno==EINTR)continue;
        if(n<0)goto out;
        if(!n)break;
        length+=(size_t)n;
    }
    if(length!=KEY_LEN||(mkdir(RUN_DIR,0700)&&errno!=EEXIST))goto out;
    dir=open(RUN_DIR,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(dir<0||fstat(dir,&st)||st.st_uid!=0||(st.st_mode&07777)!=0700||
       fstatfs(dir,&fsinfo)||(unsigned long)fsinfo.f_type!=TMPFS_MAGIC)goto out;
    if(snprintf(pending,sizeof(pending),".relay-key-%ld",(long)getpid())<=0)goto out;
    fd=openat(dir,pending,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)goto out;
    created=true;
    for(size_t at=0;at<KEY_LEN;){
        ssize_t n=write(fd,key+at,KEY_LEN-at);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto out;
        at+=(size_t)n;
    }
    if(!fchown(fd,0,0)&&!renameat(dir,pending,dir,KEY_NAME))result=0;
    out:
    if(fd>=0)close(fd);
    if(created&&result)unlinkat(dir,pending,0);
    if(dir>=0)close(dir);
    for(size_t i=0;i<sizeof(key);i++)((volatile uint8_t *)key)[i]=0;
    return result;
}
int main(int argc,char **argv){
    if(geteuid()!=0)return 2;
    if(argc==2&&!strcmp(argv[1],"--bootstrap-key-stdin"))return install_key();
    if(argc!=1)return 2;
    struct sigaction sa={.sa_handler=halt};sigemptyset(&sa.sa_mask);sigaction(SIGTERM,&sa,NULL);sigaction(SIGINT,&sa,NULL);
    while(!stopping){
        int vs=access(RELAY_KEY,R_OK)==0?connect_vsock():-1;
        if(vs>=0){(void)engine(vs);close(vs);}
        for(int i=0;i<FLOWS;i++)drop(&fs[i]);
        if(!stopping)poll(NULL,0,200);
    }
    return 0;
}
