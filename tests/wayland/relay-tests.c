/* SPDX-License-Identifier: GPL-2.0-or-later */
#define CHRIX_WAYLAND_UNIT
#include "../../native/g3/guest/wayland-relay.c"
#include <assert.h>
#include <dirent.h>
#include <stddef.h>
#include <sys/wait.h>

static struct relay r;
static size_t open_fds(void) {
    DIR *d=opendir("/proc/self/fd"); assert(d);
    size_t n=0; while (readdir(d)) n++; closedir(d); return n;
}
static void ancillary(int socket, const uint8_t *bytes, size_t n, const int *fds, size_t count) {
    struct iovec iov={(void *)bytes,n};
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int)*(LOCAL_FDS+1))]; } ancillary;
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=ancillary.bytes,.msg_controllen=CMSG_SPACE(sizeof(int)*count)};
    memset(&ancillary,0,sizeof ancillary);
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS; c->cmsg_len=CMSG_LEN(sizeof(int)*count);
    memcpy(CMSG_DATA(c),fds,sizeof(int)*count);
    assert(sendmsg(socket,&msg,MSG_NOSIGNAL)==(ssize_t)n);
}
static void native_header(uint8_t *b, uint32_t id, uint16_t op, uint16_t count) {
    w32(b,id); w16(b+4,op); w16(b+6,count);
}
static void filled(struct client *c) {
    for (int i=0;i<100;i++) { int done=read_client(c); assert(done>=0); if (done) return; }
    assert(!"packet did not complete");
}
static void partial_rights(void) {
    const size_t before=open_fds();
    int pair[2], pipe[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair) && !pipe2(pipe,O_CLOEXEC));
    int mem=memfd_create("fixture-shm",MFD_CLOEXEC); assert(mem>=0 && !ftruncate(mem,4096));
    struct client *c=&r.clients[0]; init_client(c,1,pair[0]);
    assert(!wl_new(&c->ns,2,WSHM,1,0));
    assert(!wl_new(&c->ns,0xff000000u,WDATAOFFER,3,1));
    uint8_t bytes[52]={0};
    native_header(bytes,1,0,12); w32(bytes+8,3); // no FD
    native_header(bytes+12,2,0,16); w32(bytes+20,4); w32(bytes+24,4096); // pool
    native_header(bytes+28,0xff000000u,1,24); w32(bytes+36,11); memcpy(bytes+40,"text/plain",11); // sink
    int fds[]={mem,pipe[1]};
    // Two FDs for following messages are attached to a fragment of the FIRST message.
    ancillary(pair[1],bytes,4,fds,2); assert(read_client(c)==0 && c->nfds==2);
    assert(write(pair[1],bytes+4,sizeof bytes-4)==(ssize_t)(sizeof bytes-4));
    enum cw_fd kind=CF_NONE;
    filled(c); assert(!wl_request(&c->ns,c->rx,c->want,3,&kind) && kind==CF_NONE && c->nfds==2);
    c->have=0; c->want=8;
    filled(c); assert(!wl_request(&c->ns,c->rx,c->want,3,&kind) && kind==CF_POOL);
    int fd=take_fd(c); assert(can_read_pool(fd,4096) && (fcntl(fd,F_GETFD)&FD_CLOEXEC)); close(fd);
    c->have=0; c->want=8;
    filled(c); assert(!wl_request(&c->ns,c->rx,c->want,3,&kind) && kind==CF_SINK);
    fd=take_fd(c); assert(pipe_writer(fd) && !c->nfds); close(fd);
    c->have=0; c->want=8;
    int excess[LOCAL_FDS+1]; for (size_t i=0;i<LOCAL_FDS+1;i++) excess[i]=mem;
    ancillary(pair[1],bytes,8,excess,LOCAL_FDS+1);
    assert(read_client(c)<0); // ancillary truncation never silently keeps or processes a partial array
    stop_client(&r,c); c->id=0; close(pair[1]); close(mem); close(pipe[0]); close(pipe[1]);
    assert(open_fds()==before);
}
static void cannot_duplicate_fd(void) {
    const size_t before=open_fds();
    int pair[2], small=1024;
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));
    assert(!setsockopt(pair[0],SOL_SOCKET,SO_SNDBUF,&small,sizeof small));
    struct client *c=&r.clients[0]; init_client(c,1,pair[0]);
    const uint8_t map[]="xkb_keymap {};";
    int fd=keymap(map,sizeof map); assert(fd>=0);
    static uint8_t bytes[CW_NATIVE]; memset(bytes,0x41,sizeof bytes);
    assert(!queue_output(&r,c,bytes,sizeof bytes,sizeof bytes+32,fd));
    assert(!write_client(&r,c) && c->head && c->head->at>0 && c->head->at<sizeof bytes && c->head->fd<0);
    unsigned rights=0; size_t got=0;
    while (got<sizeof bytes) {
        uint8_t b[4096]; struct iovec iov={b,sizeof b};
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } ctrl;
        struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=ctrl.bytes,.msg_controllen=sizeof ctrl.bytes};
        ssize_t n=recvmsg(pair[1],&msg,MSG_CMSG_CLOEXEC);
        assert(n>0 || (n<0 && errno==EAGAIN));
        if (n>0) {
            got+=(size_t)n;
            for (ssize_t i=0;i<n;i++) assert(b[i]==0x41);
            for (struct cmsghdr *h=CMSG_FIRSTHDR(&msg);h;h=CMSG_NXTHDR(&msg,h)) {
                assert(h->cmsg_type==SCM_RIGHTS && h->cmsg_len==CMSG_LEN(sizeof(int)));
                int sent; memcpy(&sent,CMSG_DATA(h),sizeof sent); rights++;
                uint8_t text[64]; assert(read(sent,text,sizeof text)==(ssize_t)sizeof map && !memcmp(text,map,sizeof map));
                assert(write(sent,"!",1)==-1 && errno==EPERM); close(sent);
            }
        }
        assert(!write_client(&r,c));
    }
    assert(got==sizeof bytes && rights==1 && !c->head && !r.out_bytes && !r.out_count);
    stop_client(&r,c); c->id=0; close(pair[1]); assert(open_fds()==before);
}

static void receive_frame(int fd, uint8_t *frame, uint32_t seq, uint16_t kind, uint32_t client, uint64_t epoch) {
    uint8_t size[4]; assert(!exact(fd,size,4,false,mono()+1000));
    uint32_t n=u32(size); assert(n>=CW_HEADER && n<=CW_MAX && !exact(fd,frame,n,false,mono()+1000));
    assert(u32(frame)==CW_MAGIC && u16(frame+4)==CW_MAJOR && u16(frame+6)==kind && u32(frame+8)==seq && u32(frame+12)==client && u64(frame+16)==epoch);
}
static void peer_reply(int fd, const uint8_t *request, uint64_t epoch, uint32_t features, uint32_t request_read) {
    uint8_t frame[4+REPLY_BYTES+EVENT_BYTES+20]={0}, *h=frame+4;
    size_t n=REPLY_BYTES;
    w32(h,CW_MAGIC); w16(h+4,CW_MAJOR); w16(h+6,CW_REPLY); w32(h+8,u32(request+8)); w32(h+12,u32(request+12));
    w64(h+16,epoch); w32(h+28,features);
    if (request_read) {
        uint8_t *e=h+REPLY_BYTES; w16(h+26,1);
        w16(e,CE_PIXELS); w32(e+4,1); w32(e+8,20);
        w32(e+12,request_read); w32(e+16,1); w64(e+20,16); w32(e+28,8);
        n+=EVENT_BYTES+20;
    }
    w32(frame,(uint32_t)n);
    for (size_t i=0;i<4+n;i++) assert(write(fd,frame+i,1)==1); // every field can straddle a stream read
}
static void pixel_peer(int fd) {
    static uint8_t frame[CW_MAX];
    const uint64_t epoch=0x0102030405060708ull;
    receive_frame(fd,frame,1,CW_HELLO,0,0); assert(u32(frame+24)==3); peer_reply(fd,frame,epoch,3,0);
    receive_frame(fd,frame,2,CW_OPEN,1,epoch); peer_reply(fd,frame,epoch,0,0);
    receive_frame(fd,frame,3,CW_WAYLAND,1,epoch);
    assert(u32(frame+24)==16 && u16(frame+28)==1 && u16(frame+48)==CF_POOL && u32(frame+52)==1 && u32(frame+56)==0);
    peer_reply(fd,frame,epoch,0,0);
    receive_frame(fd,frame,4,CW_WAYLAND,1,epoch);
    assert(u32(frame+24)==8 && u16(frame+28)==0 && u32(frame+32)==3 && u16(frame+36)==1); // pool destroy
    peer_reply(fd,frame,epoch,0,0);
    for (uint32_t id=1;id<=2;id++) {
        receive_frame(fd,frame,2*id+3,CW_POLL,0,epoch); peer_reply(fd,frame,epoch,0,id);
        receive_frame(fd,frame,2*id+4,CW_PIXEL,1,epoch);
        assert(u32(frame+24)==id && u16(frame+30)==0);
        if (id==1) assert(u16(frame+28)==CW_OK && u32(frame+32)==8 && !memcmp(frame+36,"ABCDEFGH",8));
        else assert(u16(frame+28)==CW_BADBUFFER && !u32(frame+32)); // truncation is not filled with stale bytes or zeroed
        peer_reply(fd,frame,epoch,0,0);
    }
    close(fd); _exit(0);
}
static void real_shm_read_and_reset(void) {
    const size_t before=open_fds();
    int ctl[2], local[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,ctl));
    pid_t peer=fork(); assert(peer>=0);
    if (!peer) { close(ctl[0]); pixel_peer(ctl[1]); }
    close(ctl[1]); r.sock=ctl[0]; r.requested=3;
    w32(r.tx+4+CW_HEADER,3); assert(exchange(&r,CW_HELLO,0,4)==CW_OK && r.epoch!=0);
    assert(exchange(&r,CW_OPEN,1,0)==CW_OK);
    int pool=memfd_create("app-owned-fixture-pool",MFD_CLOEXEC);
    assert(pool>=0 && !ftruncate(pool,4096) && pwrite(pool,"ABCDEFGH",8,16)==8);
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,local));
    struct client *c=&r.clients[0]; init_client(c,1,local[0]);
    assert(!wl_new(&c->ns,2,WSHM,1,0));
    uint8_t msg[16]; native_header(msg,2,0,16); w32(msg+8,3); w32(msg+12,4096);
    ancillary(local[1],msg,sizeof msg,&pool,1);
    filled(c); assert(!submit_native(&r,c) && r.pool_bytes==4096);
    uint8_t id_bytes[4]; w32(id_bytes,1);
    struct event forget={c,CE_FORGET,id_bytes,4};
    assert(apply_event(&r,&forget)<0 && r.pool_bytes==4096);
    native_header(msg,3,1,8);
    assert(write(local[1],msg,8)==8); filled(c);
    assert(!submit_native(&r,c) && find_pool(c,1)->destroyed && r.pool_bytes==4096);
    for (uint32_t id=1;id<=2;id++) {
        if (id==2) assert(!ftruncate(pool,8));
        assert(exchange(&r,CW_POLL,0,0)==CW_OK && r.reads==1);
        assert(!read_pixels(&r,c,&c->reads[0]) && !r.reads);
    }
    assert(!apply_event(&r,&forget) && !r.pool_bytes && !find_pool(c,1));
    reset_link(&r);
    uint8_t one; assert(read(local[1],&one,1)==0 && !r.epoch && !r.pool_bytes && !r.clips && !r.clients[0].id);
    close(local[1]); close(pool);
    int status=0; assert(waitpid(peer,&status,0)==peer && WIFEXITED(status) && WEXITSTATUS(status)==0);
    assert(open_fds()==before);
}
static void clipboard_commit(void) {
    size_t before=open_fds();
    int p[2]; assert(!pipe2(p,O_NONBLOCK|O_CLOEXEC));
    struct client *c=&r.clients[0]; init_client(c,1,-1);
    // Use a live client slot to exercise real event handling.
    c->fd=dup(p[0]); assert(c->fd>=0); c->sink_high=1;
    assert(!begin_clip(&r,&c->to_app,1,p[1]));
    uint8_t msg[24]={0}, out[16];
    w32(msg,1); w32(msg+12,3); memcpy(msg+16,"\xe4\xb8\xad",3);
    struct event e={c,CE_CLIP,msg,19};
    assert(!event_shape(&e,3) && !apply_event(&r,&e));
    deliver_text(&r,&c->to_app); assert(read(p[0],out,sizeof out)<0 && errno==EAGAIN);
    w32(msg+4,3); w16(msg+8,1); w32(msg+12,0); e.n=16;
    assert(!event_shape(&e,3) && !apply_event(&r,&e)); deliver_text(&r,&c->to_app);
    assert(read(p[0],out,sizeof out)==3 && !memcmp(out,"\xe4\xb8\xad",3) && read(p[0],out,sizeof out)==0);
    assert(!apply_event(&r,&e)); // already-closed ID's valid late fragment is ignored
    close(p[0]);
    assert(!pipe2(p,O_NONBLOCK|O_CLOEXEC));
    assert(!begin_clip(&r,&c->to_app,2,p[1])); c->sink_high=2;
    struct clip *large=&c->to_app;
    long limit=fpathconf(p[1],_PC_PIPE_BUF); assert(limit>0 && limit<CW_TEXT);
    large->length=(size_t)limit+1; memset(large->data,'a',large->length); large->ready=true;
    deliver_text(&r,large);
    assert(read(p[0],out,sizeof out)==0); // oversized sink has no visible prefix
    stop_client(&r,c); c->id=0; close(p[0]); assert(!r.clips && open_fds()==before);
}
static void sync_events(int fd, const uint8_t *request, uint64_t epoch, unsigned clients) {
    uint8_t out[4+REPLY_BYTES+2*(EVENT_BYTES+20)]={0}, *frame=out+4;
    unsigned count=0;
    for (unsigned id=1;id<=2;id++) if (clients&(1u<<id)) {
        uint8_t *e=frame+REPLY_BYTES+count++*(EVENT_BYTES+20);
        w16(e,CE_WAYLAND); w32(e+4,id); w32(e+8,20);
        w32(e+12,12); native_header(e+20,2,0,12); w32(e+28,100+id);
    }
    uint32_t size=REPLY_BYTES+count*(EVENT_BYTES+20);
    w32(out,size); w32(frame,CW_MAGIC); w16(frame+4,CW_MAJOR); w16(frame+6,CW_REPLY);
    w32(frame+8,u32(request+8)); w64(frame+16,epoch); w16(frame+26,(uint16_t)count);
    assert(!exact(fd,out,size+4,true,mono()+1000));
}

static void relay_round(int listener, const struct sockaddr_un *address, socklen_t length, uint64_t epoch) {
    size_t before=open_fds();
    int peer[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,peer));
    pid_t relay=fork(); assert(relay>=0);
    if (!relay) {
        alarm(4); close(peer[0]); r.sock=peer[1]; r.requested=CW_SOFTWARE;
        w32(r.tx+4+CW_HEADER,r.requested);
        assert(exchange(&r,CW_HELLO,0,4)==CW_OK && r.epoch==epoch);
        r.last_poll=mono();
        assert(listen_and_relay(&r,listener)<0);
        reset_link(&r);
        assert(open_fds()==before && !r.clients[0].id && !r.clients[1].id && !r.epoch);
        _exit(0);
    }
    close(peer[1]);
    static uint8_t frame[CW_MAX];
    receive_frame(peer[0],frame,1,CW_HELLO,0,0);
    peer_reply(peer[0],frame,epoch,CW_SOFTWARE,0);
    int applications[2];
    for (size_t i=0;i<2;i++) {
        int app=applications[i]=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
        assert(app>=0 && !connect(app,(const struct sockaddr *)address,length));
        uint8_t sync[12]; native_header(sync,1,0,sizeof sync); w32(sync+8,2);
        assert(!exact(app,sync,sizeof sync,true,mono()+1000));
        assert(fcntl(app,F_SETFL,O_NONBLOCK)==0);
    }
    unsigned opened=0, requested=0, sent=0;
    uint32_t seq=1;
    while (sent!=6) {
        uint8_t prefix[4]; assert(!exact(peer[0],prefix,4,false,mono()+1000));
        uint32_t n=u32(prefix); assert(n>=CW_HEADER && n<=CW_MAX);
        assert(!exact(peer[0],frame,n,false,mono()+1000));
        assert(u32(frame)==CW_MAGIC && u32(frame+8)==++seq && u64(frame+16)==epoch);
        uint32_t id=u32(frame+12);
        switch (u16(frame+6)) {
        case CW_OPEN:
            assert(n==CW_HEADER && (id==1 || id==2) && !(opened&(1u<<id)));
            opened|=1u<<id; break;
        case CW_WAYLAND:
            assert(n==CW_HEADER+20 && (id==1 || id==2) && (opened&(1u<<id)));
            assert(u32(frame+24)==12 && u16(frame+28)==0 && u32(frame+32)==1 && u32(frame+40)==2);
            requested|=1u<<id; break;
        case CW_POLL:
            assert(!id && n==CW_HEADER);
            sync_events(peer[0],frame,epoch,requested&~sent); sent=requested; continue;
        default: assert(!"unexpected relay message");
        }
        peer_reply(peer[0],frame,epoch,0,0);
    }
    for (size_t i=0;i<2;i++) {
        uint8_t reply[12];
        assert(!exact(applications[i],reply,sizeof reply,false,mono()+1000));
        assert(u32(reply)==2 && u16(reply+4)==0 && u16(reply+6)==sizeof reply && u32(reply+8)==101+i);
    }
    close(peer[0]); // host EOF closes both Unix clients and invalidates their namespace
    for (size_t i=0;i<2;i++) {
        uint8_t unused;
        assert(!ready(applications[i],POLLIN,mono()+1000) && recv(applications[i],&unused,1,0)==0);
        close(applications[i]);
    }
    int status=0;
    assert(waitpid(relay,&status,0)==relay && WIFEXITED(status) && WEXITSTATUS(status)==0 && open_fds()==before);
}

static void real_unix_relay_loop(void) {
    size_t before=open_fds();
    int listener=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0); assert(listener>=0);
    // A test-only abstract address avoids filesystem writes on the Windows mounted workspace.
    struct sockaddr_un address={.sun_family=AF_UNIX};
    int n=snprintf(address.sun_path+1,sizeof address.sun_path-1,"chrix-relay-test-%ld",(long)getpid());
    assert(n>0 && (size_t)n<sizeof address.sun_path-1);
    socklen_t length=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+(size_t)n);
    assert(!bind(listener,(const struct sockaddr *)&address,length) && !listen(listener,2));
    relay_round(listener,&address,length,91);
    relay_round(listener,&address,length,92);
    close(listener);
    assert(open_fds()==before);
}

static void snapshot_deadline(void) {
    // Simulate the kernel's read-only counter. The timeout expires inside the
    // checkpoint. The first byte has already been consumed when poll starts.
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair));
    park_fd=memfd_create("park-ms",MFD_CLOEXEC); assert(park_fd>=0);
    assert(pwrite(park_fd,"0\n",2,0)==2 && parked_ms(17)==17);
    assert(pwrite(park_fd,"18446744073709551616\n",21,0)==21 && parked_ms(17)==17);
    assert(!ftruncate(park_fd,0) && pwrite(park_fd,"0\n",2,0)==2);
    assert(write(pair[1],"a",1)==1);
    pid_t writer=fork(); assert(writer>=0);
    if (!writer) {
        usleep(90000);
        assert(pwrite(park_fd,"90000000\n",9,0)==9);
        usleep(70000);
        assert(write(pair[1],"b",1)==1);
        _exit(0);
    }
    uint8_t b[2];
    assert(!exact(pair[0],b,sizeof b,false,mono()+130) && !memcmp(b,"ab",2));
    int status;
    assert(waitpid(writer,&status,0)==writer && WIFEXITED(status) && WEXITSTATUS(status)==0);
    assert(ready(pair[0],POLLIN,mono()+25)<0); // no credit twice
    close_fd(&park_fd); close(pair[0]); close(pair[1]);
}

int main(void) {
    alarm(10); signal(SIGPIPE,SIG_IGN);
    snapshot_deadline();
    partial_rights(); cannot_duplicate_fd(); real_shm_read_and_reset(); clipboard_commit();
    puts("PASS P6 Linux: real SCM_RIGHTS coalescing/truncation/partial sends, sealed keymap, fragmented CWLD, shmem pread/truncate, clipboard commit and FD reset");
    real_unix_relay_loop();
    puts("PASS G7 Linux relay loop: two real AF_UNIX clients, overlapping Wayland IDs, abrupt host EOF, fresh hello and no FD leaks");
}
