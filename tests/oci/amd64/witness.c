/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Static AMD64, offline build/Compose witness. No tools/base image required. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define PORT 8080
static const char request[]="GET / HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n";
static const char response[]="HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nchrix-amd64";

static int write_all(int fd,const char *p,size_t n){
    while(n){ssize_t got=write(fd,p,n);if(got<0&&errno==EINTR)continue;if(got<=0)return -1;p+=got;n-=(size_t)got;}
    return 0;
}
static int timeouts(int fd){
    struct timeval t={.tv_sec=4};
    return setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t))||setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t));
}
static int serve(void){
    int s=socket(AF_INET,SOCK_STREAM,0),one=1;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(PORT),.sin_addr={.s_addr=htonl(INADDR_ANY)}};
    if(s<0||setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one))||bind(s,(const struct sockaddr *)&a,sizeof(a))||listen(s,8))return 1;
    for(;;){
        int fd=accept(s,NULL,NULL);if(fd<0){if(errno==EINTR)continue;return 1;}
        char header[512];size_t offset=0;
        if(!timeouts(fd))while(offset<sizeof(header)-1){
            ssize_t n=read(fd,header+offset,sizeof(header)-1-offset);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)break;
            offset+=(size_t)n;header[offset]=0;
            if(strstr(header,"\r\n\r\n")){
                if(!strncmp(header,"GET / HTTP/1.1\r\n",16))(void)write_all(fd,response,sizeof(response)-1);
                break;
            }
        }
        close(fd);
    }
}
static int check(const char *host){
    struct addrinfo hint={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM},*addrs=NULL;
    if(getaddrinfo(host,"8080",&hint,&addrs))return 2;
    int status=1;
    for(const struct addrinfo *a=addrs;a;a=a->ai_next){
        int fd=socket(a->ai_family,a->ai_socktype,a->ai_protocol);if(fd<0)continue;
        if(!timeouts(fd)&&!connect(fd,a->ai_addr,a->ai_addrlen)&&!write_all(fd,request,sizeof(request)-1)){
            char buf[sizeof(response)];size_t have=0;
            while(have<sizeof(buf)){
                ssize_t n=read(fd,buf+have,sizeof(buf)-have);if(n<0&&errno==EINTR)continue;
                if(n<=0)break;
                have+=(size_t)n;
            }
            if(have==sizeof(response)-1&&!memcmp(buf,response,have))status=0;
        }
        close(fd);if(!status)break;
    }
    freeaddrinfo(addrs);return status;
}
int main(int argc,char **argv){
    signal(SIGPIPE,SIG_IGN);
    if(argc==2&&!strcmp(argv[1],"serve"))return serve();
    if(argc==3&&!strcmp(argv[1],"check"))return check(argv[2]);
    if(argc==4&&!strcmp(argv[1],"write")){
        int fd=open(argv[2],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0644);
        if(fd<0)return errno==EROFS||errno==EACCES||errno==EPERM?42:1;
        int result=write_all(fd,argv[3],strlen(argv[3]));
        if(close(fd)||result)return 1;
        return 0;
    }
    return 2;
}
