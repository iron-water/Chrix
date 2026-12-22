/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include "wayland-native.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <linux/vm_sockets.h>
#include <time.h>
#include <unistd.h>

#define LOCAL_NAME "chrix-wayland-0"
#define LOCAL_FDS 32
#define TURN_MS 16
#define REPLY_BYTES 32u
#define EVENT_BYTES 12u

struct output {
    struct output *next;
    size_t n, at, charge;
    uint64_t queued;
    int fd;
    uint8_t data[];
};
struct pool { uint32_t id, size; int fd; bool destroyed; };
struct pixels { uint32_t id, pool, n; uint64_t at, since; };
struct clip { uint32_t id; int fd; size_t length, sent; uint8_t *data; uint64_t since; bool ready, cancel; };
struct client {
    int fd;
    uint32_t id, pool_high, read_high, source_high, sink_high;
    struct wl_namespace ns;
    struct pool pools[CW_POOLS];
    struct pixels reads[CW_READS];
    struct clip from_app, to_app;
    int fds[LOCAL_FDS];
    size_t nfds, have, want;
    uint64_t fds_since;
    uint8_t rx[CW_NATIVE];
    struct output *head, *tail;
};
struct relay {
    int sock;
    uint32_t seq, highest, features, requested;
    uint64_t epoch, last_poll;
    size_t pool_bytes, out_bytes, out_count, reads, clips;
    bool more, dirty;
    struct client clients[CW_CLIENTS];
    uint8_t tx[CW_MAX + 4], rx[CW_MAX];
};

static volatile sig_atomic_t stopping;
static void interrupt(int sig) { (void)sig; stopping=1; }
/* CLOCK_MONOTONIC advances while the host copies a live checkpoint. Only
 * subtract the kernel's cumulative time inside that barrier. A slow peer,
 * ordinary scheduling delays and an older kernel all keep the normal limit. */
static int park_fd=-1;
static uint64_t parked_ms(uint64_t previous) {
    char text[32];
    ssize_t n=pread(park_fd,text,sizeof text,0);
    if (n<2 || n>21 || text[n-1]!='\n') return previous;
    uint64_t ns=0;
    for (ssize_t i=0;i<n-1;i++) {
        unsigned digit=(unsigned)(text[i]-'0');
        if (digit>9 || ns>(UINT64_MAX-digit)/10) return previous;
        ns=ns*10+digit;
    }
    return ns/1000000>=previous ? ns/1000000 : previous;
}
static uint64_t mono(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)) abort();
    uint64_t wall=(uint64_t)ts.tv_sec * 1000 + (unsigned long)ts.tv_nsec / 1000000;
    if (park_fd<0) return wall;
    static uint64_t checked, parked, last;
    if (wall!=checked) {
        int saved=errno;
        parked=parked_ms(parked);
        errno=saved;
        checked=wall;
    }
    // The barrier may fall between the clock and sysfs reads.
    if (wall>=parked && wall-parked>last) last=wall-parked;
    return last;
}
static void close_fd(int *fd) { if (*fd>=0) close(*fd); *fd=-1; }
static int ready(int fd, short events, uint64_t due) {
    for (;;) {
        uint64_t now=mono();
        if (stopping || now>=due) return -1;
        struct pollfd p={fd,events,0};
        int n=poll(&p,1,(int)(due-now));
        if (n>0) return (p.revents&(events|POLLERR|POLLHUP)) ? 0 : -1;
        // A poll started before the barrier may expire while vCPUs are parked.
        // Re-evaluate the same deadline and continue at the original byte cursor.
        if (n<0 && errno!=EINTR) return -1;
    }
}
static int exact(int fd, uint8_t *b, size_t n, bool send_it, uint64_t due) {
    while (n) {
        if (stopping || mono()>=due) return -1;
        ssize_t k=send_it?send(fd,b,n,MSG_NOSIGNAL):recv(fd,b,n,0);
        if (k>0) { b+=k; n-=(size_t)k; continue; }
        if (!k) return -1;
        if (errno==EINTR) continue;
        if ((errno!=EAGAIN && errno!=EWOULDBLOCK) || ready(fd,send_it?POLLOUT:POLLIN,due)) return -1;
    }
    return 0;
}

static struct client *by_id(struct relay *r, uint32_t id) {
    for (size_t i=0;i<CW_CLIENTS;i++) if (r->clients[i].id==id) return &r->clients[i];
    return NULL;
}
static struct pool *find_pool(struct client *c, uint32_t id) {
    for (size_t i=0;i<CW_POOLS;i++) if (c->pools[i].id==id) return &c->pools[i];
    return NULL;
}
static void free_pool(struct relay *r, struct pool *p) {
    r->pool_bytes-=p->size; close_fd(&p->fd); p->id=p->size=0;
}
static void free_clip(struct relay *r, struct clip *c) {
    if (!c->id) return;
    close_fd(&c->fd); free(c->data); *c=(struct clip){0}; r->clips--;
}
static int begin_clip(struct relay *r, struct clip *clip, uint32_t id, int fd) {
    if (clip->id || r->clips>=CW_TRANSFERS) return -1;
    uint8_t *data=malloc(CW_TEXT+1);
    if (!data) return -1;
    *clip=(struct clip){.id=id,.fd=fd,.data=data,.since=mono()}; r->clips++;
    return 0;
}
static void drop_output(struct relay *r, struct client *c) {
    struct output *o=c->head; c->head=o->next;
    if (!c->head) c->tail=NULL;
    r->out_bytes-=o->charge; r->out_count--; close_fd(&o->fd); free(o);
}
static void stop_client(struct relay *r, struct client *c) {
    close_fd(&c->fd);
    while (c->head) drop_output(r,c);
    for (size_t i=0;i<c->nfds;i++) close(c->fds[i]);
    c->nfds=0;
    for (size_t i=0;i<CW_POOLS;i++) if (c->pools[i].id) free_pool(r,&c->pools[i]);
    for (size_t i=0;i<CW_READS;i++) if (c->reads[i].id) { c->reads[i].id=0; r->reads--; }
    free_clip(r,&c->from_app); free_clip(r,&c->to_app);
}
static void reset_link(struct relay *r) {
    close_fd(&r->sock);
    for (size_t i=0;i<CW_CLIENTS;i++) {
        if (r->clients[i].id) stop_client(r,&r->clients[i]);
        r->clients[i].id=0;
    }
    r->seq=r->highest=r->features=0; r->epoch=r->last_poll=0; r->more=r->dirty=false;
}
static void init_client(struct client *c, uint32_t id, int fd) {
    memset(c,0,sizeof *c); c->fd=fd; c->id=id; c->want=8;
    (void)wl_new(&c->ns,1,WD,1,0);
}

static int queue_output(struct relay *r, struct client *c, const uint8_t *b, size_t n, size_t charge, int fd) {
    if (r->out_count>=CW_EVENTS || charge>CW_QUEUE-r->out_bytes) return -1;
    struct output *o=malloc(sizeof *o+n);
    if (!o) return -1;
    *o=(struct output){.n=n,.charge=charge,.fd=fd,.queued=mono()}; memcpy(o->data,b,n);
    if (c->tail) c->tail->next=o; else c->head=o;
    c->tail=o; r->out_count++; r->out_bytes+=charge; return 0;
}
static int write_client(struct relay *r, struct client *c) {
    struct output *o=c->head;
    if (!o) return 0;
    struct iovec iov={o->data+o->at,o->n-o->at};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1};
    if (o->fd>=0) {
        memset(&control,0,sizeof control); msg.msg_control=control.bytes; msg.msg_controllen=sizeof control.bytes;
        struct cmsghdr *hdr=CMSG_FIRSTHDR(&msg);
        hdr->cmsg_level=SOL_SOCKET; hdr->cmsg_type=SCM_RIGHTS; hdr->cmsg_len=CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(hdr),&o->fd,sizeof(int));
    }
    ssize_t k=sendmsg(c->fd,&msg,MSG_DONTWAIT|MSG_NOSIGNAL);
    if (k<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return 0;
    if (k<=0) return -1;
    close_fd(&o->fd); // ancillary sent with the first successfully written byte, never resend it
    o->at+=(size_t)k;
    if (o->at==o->n) drop_output(r,c);
    return 0;
}

/* One bounded native message per turn. A writer can attach FDs to a coalesced
 * batch, so carry descriptors in stream order, not per recvmsg or first byte. */
static int read_client(struct client *c) {
    struct iovec iov={c->rx+c->have,c->want-c->have};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int)*LOCAL_FDS)]; } control;
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof control.bytes};
    ssize_t n=recvmsg(c->fd,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
    if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return 0;
    if (n<=0) return -1;
    bool bad=(msg.msg_flags&(MSG_CTRUNC|MSG_TRUNC))!=0;
#ifdef __clang__
#pragma clang diagnostic push
/* Zig's musl CMSG_NXTHDR compares a size_t with a pointer difference. */
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
    for (struct cmsghdr *h=CMSG_FIRSTHDR(&msg);h;h=CMSG_NXTHDR(&msg,h)) {
#ifdef __clang__
#pragma clang diagnostic pop
#endif
        if (h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS || h->cmsg_len<CMSG_LEN(0)) { bad=true; continue; }
        size_t len=h->cmsg_len-CMSG_LEN(0);
        if (len%sizeof(int)) bad=true;
        for (size_t i=0;i<len/sizeof(int);i++) {
            int fd; memcpy(&fd,CMSG_DATA(h)+i*sizeof fd,sizeof fd);
            if (bad || c->nfds>=LOCAL_FDS) { close(fd); bad=true; }
            else { if (!c->nfds) c->fds_since=mono(); c->fds[c->nfds++]=fd; }
        }
    }
    if (bad) return -1;
    c->have+=(size_t)n;
    if (c->have==8 && c->want==8) {
        uint16_t size=u16(c->rx+6);
        if (!u32(c->rx) || size<8 || size>CW_NATIVE || size%4) return -1;
        c->want=size;
    }
    return c->have==c->want;
}
static int take_fd(struct client *c) {
    if (!c->nfds) return -1;
    int fd=c->fds[0]; c->nfds--; memmove(c->fds,c->fds+1,c->nfds*sizeof fd); return fd;
}
static bool can_read_pool(int fd, uint32_t size) {
    struct stat s; struct statfs fs;
    int f=fcntl(fd,F_GETFL);
    return f>=0 && !(f&O_PATH) && (f&O_ACCMODE)!=O_WRONLY &&
        fstat(fd,&s)==0 && S_ISREG(s.st_mode) && s.st_size>=(off_t)size &&
        fstatfs(fd,&fs)==0 && (unsigned long)fs.f_type==TMPFS_MAGIC;
}
static bool pipe_writer(int fd) {
    struct stat st; int f=fcntl(fd,F_GETFL);
    return f>=0 && !(f&O_PATH) && (f&O_ACCMODE)==O_WRONLY && !fstat(fd,&st) && S_ISFIFO(st.st_mode) &&
        fcntl(fd,F_SETFL,f|O_NONBLOCK)==0;
}
static int keymap(const uint8_t *data, size_t len) {
    int fd=memfd_create("chrix-wayland-keymap",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    if (fd<0) return -1;
    size_t at=0;
    while (at<len) {
        ssize_t n=write(fd,data+at,len-at);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) goto fail;
        at+=(size_t)n;
    }
    if (fcntl(fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE)<0 || lseek(fd,0,SEEK_SET)!=0) goto fail;
    return fd;
fail:
    close(fd); return -1;
}

struct event { struct client *c; uint16_t kind; const uint8_t *p; size_t n; };
static int event_shape(const struct event *e, uint32_t features) {
    const uint8_t *b=e->p; size_t n=e->n;
    switch (e->kind) {
    case CE_WAYLAND: {
        if (n<16 || u32(b)<8 || u32(b)>CW_NATIVE || u32(b)%4 || u32(b)>n-8 ||
            u16(b+4)>1 || u16(b+6) || !u32(b+8) || u16(b+14)!=u32(b)) return -1;
        size_t rest=n-8-u32(b);
        if (!u16(b+4)) return rest ? -1 : 0;
        const uint8_t *fd=b+8+u32(b);
        if (rest<12 || u16(fd+2) || u32(fd+8)!=rest-12) return -1;
        if (u16(fd)==CF_KEYMAP) {
            size_t k=rest-12;
            return u16(b+12)==0 && u32(b)==16 && u32(b+16)==1 && u32(b+20)==k && !u32(fd+4) &&
                k>0 && k<=CW_MAP && !fd[12+k-1] && cw_text(fd+12,k-1) ? 0 : -1;
        }
        return u16(fd)==CF_SOURCE && (features&CW_CLIPBOARD) && u16(b+12)==1 && u32(fd+4)!=0 && rest==12 ? 0 : -1;
    }
    case CE_PIXELS: return n==20 && u32(b)!=0 && u32(b+4)!=0 && u32(b+16)>0 && u32(b+16)<=CW_CHUNK ? 0 : -1;
    case CE_FORGET: return n==4 && u32(b)!=0 ? 0 : -1;
    case CE_CLOSED: return n==4 && !u16(b+2) && (u16(b)==CW_DENIED || u16(b)==CW_LIMIT ||
        u16(b)==CW_UNSUPPORTED || u16(b)==CW_BADSTATE || u16(b)==CW_BADBUFFER || u16(b)==CW_CLOSED) ? 0 : -1;
    case CE_CLIP:
        if (!(features&CW_CLIPBOARD) || n<16 || !u32(b) || u16(b+10) || u32(b+4)>CW_TEXT ||
            u32(b+12)!=n-16 || u32(b+12)>CW_TEXT-u32(b+4)) return -1;
        return (u16(b+8)==0 && n>16 && n-16<=CW_TEXT_CHUNK) ||
            ((u16(b+8)==1 || u16(b+8)==2) && n==16) ? 0 : -1;
    default: return -1;
    }
}
static int apply_event(struct relay *r, const struct event *e) {
    struct client *c=e->c; const uint8_t *b=e->p;
    if (e->kind==CE_CLOSED) { stop_client(r,c); c->id=0; return 0; }
    if (c->fd<0) return 0; // local EOF: only await termination, no new local work
    switch (e->kind) {
    case CE_WAYLAND: {
        size_t n=u32(b); const uint8_t *native=b+8, *fd=native+n;
        enum cw_fd kind=u16(b+4)?(enum cw_fd)u16(fd):CF_NONE;
        if (wl_event(&c->ns,native,n,kind)) return -1;
        int delivered=-1;
        if (kind==CF_KEYMAP) {
            delivered=keymap(fd+12,u32(fd+8));
            if (delivered<0) return -1;
        } else if (kind==CF_SOURCE) {
            const uint8_t *mime; size_t len;
            uint32_t id=u32(fd+4); int p[2];
            if (wl_string(native+8,n-8,0,&mime,&len)<0 || !wl_text_mime(mime,len) ||
                c->source_high==UINT32_MAX || id!=c->source_high+1 || pipe2(p,O_CLOEXEC)) return -1;
            if (fcntl(p[0],F_SETFL,O_NONBLOCK)<0 || begin_clip(r,&c->from_app,id,p[0])) { close(p[0]); close(p[1]); return -1; }
            c->source_high=id; delivered=p[1];
        }
        if (queue_output(r,c,native,n,EVENT_BYTES+e->n,delivered)) { close_fd(&delivered); return -1; }
        return 0;
    }
    case CE_PIXELS: {
        uint32_t id=u32(b), pool=u32(b+4), n=u32(b+16); uint64_t at=u64(b+8);
        struct pool *p=find_pool(c,pool);
        if (id<=c->read_high || !p || at>p->size || n>p->size-at || r->reads>=CW_ALL_READS) return -1;
        for (size_t i=0;i<CW_READS;i++) if (!c->reads[i].id) {
            c->reads[i]=(struct pixels){id,pool,n,at,mono()}; c->read_high=id; r->reads++; return 0;
        }
        return -1;
    }
    case CE_FORGET: {
        struct pool *p=find_pool(c,u32(b)); if (!p || !p->destroyed) return -1;
        for (size_t i=0;i<CW_READS;i++) if (c->reads[i].id && c->reads[i].pool==p->id) return -1;
        free_pool(r,p); return 0;
    }
    case CE_CLIP: {
        struct clip *clip=&c->to_app;
        uint32_t id=u32(b), at=u32(b+4), n=u32(b+12); uint16_t flag=u16(b+8);
        if (id>c->sink_high) return -1;
        if (id!=clip->id) return 0; // late, already finished/cancelled
        if (clip->ready || at!=clip->length) return -1;
        if (flag==2 || mono()-clip->since>=CW_TIMEOUT) free_clip(r,clip);
        else if (flag==1) {
            // Never start writing invalid or incomplete UTF-8 into the application's pipe.
            if (!cw_text(clip->data,clip->length)) free_clip(r,clip);
            else clip->ready=true;
        } else { memcpy(clip->data+at,b+16,n); clip->length+=n; }
        return 0;
    }
    default: return -1;
    }
}
static int events(struct relay *r, const uint8_t *b, size_t n, size_t count) {
    struct event batch[CW_BATCH];
    for (size_t i=0;i<count;i++) {
        if (n<EVENT_BYTES || u16(b+2) || !u32(b+4) || u32(b+8)>n-EVENT_BYTES) return -1;
        struct event e={by_id(r,u32(b+4)),u16(b),b+EVENT_BYTES,u32(b+8)};
        if (!e.c || event_shape(&e,r->features)) return -1;
        for (size_t j=0;j<i;j++) if (batch[j].c==e.c && batch[j].kind==CE_CLOSED) return -1;
        batch[i]=e; b+=EVENT_BYTES+e.n; n-=EVENT_BYTES+e.n;
    }
    if (n) return -1;
    // No Unix output is written until the complete batch has been decoded and accepted.
    for (size_t i=0;i<count;i++) if (apply_event(r,&batch[i])) return -1;
    return 0;
}

/* Body has already been written at tx+4+CW_HEADER. No separate writer thread
 * and no request is retried on the same epoch. */
static int exchange(struct relay *r, enum cw_req op, uint32_t id, size_t body) {
    if (r->seq==UINT32_MAX || body>CW_MAX-CW_HEADER) return -1;
    size_t bytes=CW_HEADER+body;
    uint8_t *h=r->tx+4;
    w32(r->tx,(uint32_t)bytes); w32(h,CW_MAGIC); w16(h+4,CW_MAJOR); w16(h+6,(uint16_t)op);
    w32(h+8,++r->seq); w32(h+12,id); w64(h+16,r->epoch);
    uint64_t due=mono()+CW_TIMEOUT;
    uint8_t prefix[4];
    if (exact(r->sock,r->tx,4+bytes,true,due) || exact(r->sock,prefix,4,false,due)) return -1;
    bytes=u32(prefix); h=r->rx;
    if (bytes<REPLY_BYTES || bytes>CW_MAX || exact(r->sock,h,bytes,false,due) || u32(h)!=CW_MAGIC ||
        u16(h+4)!=CW_MAJOR || u16(h+6)!=CW_REPLY || u32(h+8)!=r->seq || u32(h+12)!=id) return -1;
    uint16_t status=u16(h+24), count=u16(h+26); uint32_t features=u32(h+28); uint64_t epoch=u64(h+16);
    if (status>CW_CLOSED || count>CW_BATCH || (status!=CW_OK && (count || features))) return -1;
    if (op==CW_HELLO) {
        if (count || bytes!=REPLY_BYTES || (status==CW_OK ? !epoch || !(features&CW_SOFTWARE) || (features&~r->requested) : epoch!=0)) return -1;
        if (status==CW_OK) { r->epoch=epoch; r->features=features; }
        return status;
    }
    if (epoch!=r->epoch || features || (op!=CW_POLL && count)) return -1;
    if (op==CW_POLL) {
        if (status!=CW_OK || events(r,h+REPLY_BYTES,bytes-REPLY_BYTES,count)) return -1;
        r->last_poll=mono(); r->more=count==CW_BATCH; r->dirty=false;
    } else {
        if (bytes!=REPLY_BYTES || status==CW_VERSION || status==CW_DENIED || status==CW_BUSY || status==CW_REVOKED || status==CW_CLOSED) return -1;
        r->dirty=true;
    }
    return status;
}
static int end_client(struct relay *r, struct client *c) {
    stop_client(r,c);
    int status=exchange(r,CW_CLOSE,c->id,0); c->id=0;
    return status==CW_OK || status==CW_NOCLIENT ? 0 : -1;
}
static int client_status(struct relay *r, struct client *c, int status) {
    if (status<0) return -1;
    if (status!=CW_OK) { stop_client(r,c); c->id=0; }
    return 0;
}
static int submit_native(struct relay *r, struct client *c) {
    uint8_t *msg=c->rx;
    uint32_t obj=u32(msg); uint16_t op=u16(msg+4);
    enum cw_fd kind;
    if (wl_request(&c->ns,msg,c->want,r->features,&kind)) return end_client(r,c);
    uint32_t ref=0;
    if (kind==CF_POOL) {
        int fd=take_fd(c); uint32_t size=u32(msg+12);
        struct pool *pool=find_pool(c,0);
        if (fd<0 || !pool || c->pool_high==UINT32_MAX || !size || size>CW_POOL || size>CW_ALL_POOLS-r->pool_bytes || !can_read_pool(fd,size)) {
            close_fd(&fd); return end_client(r,c);
        }
        ref=++c->pool_high;
        wl_find(&c->ns,u32(msg+8))->backing=ref;
        *pool=(struct pool){.id=ref,.size=size,.fd=fd}; r->pool_bytes+=size;
    } else if (kind==CF_SINK) {
        const uint8_t *mime; size_t len;
        int fd=take_fd(c);
        if (fd<0 || wl_string(msg+8,c->want-8,0,&mime,&len)<0 || !wl_text_mime(mime,len) ||
            c->sink_high==UINT32_MAX || !pipe_writer(fd) || begin_clip(r,&c->to_app,c->sink_high+1,fd)) {
            close_fd(&fd); return end_client(r,c);
        }
        ref=++c->sink_high;
    } else {
        struct wl_object *o=wl_find(&c->ns,obj);
        if (o && o->type==WPOOL) {
            struct pool *p=find_pool(c,o->backing);
            if (!o->backing || !p || p->destroyed) return end_client(r,c);
            if (op==1) p->destroyed=true; // retain backing for already created buffers
            else if (op==2) {
                uint32_t size=u32(msg+8);
                if (size<=p->size || size>CW_POOL || size-p->size>CW_ALL_POOLS-r->pool_bytes || !can_read_pool(p->fd,size)) return end_client(r,c);
                r->pool_bytes+=size-p->size; p->size=size;
            }
        }
        if (o && o->type==WDATAOFFER && op==2 && obj>=0xff000000u) (void)wl_remove(&c->ns,obj);
    }
    uint8_t *b=r->tx+4+CW_HEADER; size_t n=c->want;
    w32(b,(uint32_t)n); w16(b+4,kind==CF_NONE?0:1); w16(b+6,0); memcpy(b+8,msg,n); n+=8;
    if (kind!=CF_NONE) { w16(b+n,(uint16_t)kind); w16(b+n+2,0); w32(b+n+4,ref); w32(b+n+8,0); n+=12; }
    c->have=0; c->want=8;
    return client_status(r,c,exchange(r,CW_WAYLAND,c->id,n));
}
static int read_pixels(struct relay *r, struct client *c, struct pixels *p) {
    struct pool *pool=find_pool(c,p->pool); uint8_t *b=r->tx+4+CW_HEADER;
    uint32_t got=0; bool ok=mono()-p->since<CW_TIMEOUT && pool && p->at<=pool->size && p->n<=pool->size-p->at && can_read_pool(pool->fd,pool->size);
    while (ok && got<p->n) {
        // The only pixel address is a checked offset into a received, sized shmem FD.
        ssize_t k=pread(pool->fd,b+12+got,p->n-got,(off_t)(p->at+got));
        if (k<0 && errno==EINTR && !stopping) continue;
        if (k<=0) { ok=false; break; }
        got+=(uint32_t)k;
    }
    if (!ok) got=0;
    w32(b,p->id); w16(b+4,ok?CW_OK:CW_BADBUFFER); w16(b+6,0); w32(b+8,got);
    p->id=0; r->reads--;
    return client_status(r,c,exchange(r,CW_PIXEL,c->id,12+got));
}
static void deliver_text(struct relay *r, struct clip *p) {
    if (!p->id) return;
    if (mono()-p->since>=CW_TIMEOUT) { free_clip(r,p); return; }
    if (!p->ready) return;
    // An application owns the sink pipe. Enforce an atomic write bound rather
    // than delivering a prefix which cannot be retracted on timeout/failure.
    long atomic=fpathconf(p->fd,_PC_PIPE_BUF);
    if (!p->length || atomic<=0 || p->length>(size_t)atomic) { free_clip(r,p); return; }
    ssize_t n=write(p->fd,p->data,p->length);
    if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return;
    free_clip(r,p);
}
static int collect_text(struct relay *r, struct client *c) {
    struct clip *p=&c->from_app;
    if (!p->id) return 0;
    if (mono()-p->since>=CW_TIMEOUT) { p->cancel=p->ready=true; close_fd(&p->fd); }
    if (!p->ready) {
        size_t room=CW_TEXT+1-p->length;
        if (room>CW_TEXT_CHUNK) room=CW_TEXT_CHUNK;
        ssize_t n=read(p->fd,p->data+p->length,room);
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return 0;
        if (n>0) p->length+=(size_t)n;
        if (!n || n<0 || p->length>CW_TEXT) {
            p->cancel=n!=0 || !cw_text(p->data,p->length); p->ready=true; close_fd(&p->fd);
        }
        if (!p->ready) return 0;
    }
    size_t n=p->length-p->sent; if (n>CW_TEXT_CHUNK) n=CW_TEXT_CHUNK;
    uint16_t flag=p->cancel?2:n==0?1:0; if (flag) n=0;
    uint8_t *b=r->tx+4+CW_HEADER;
    w32(b,p->id); w32(b+4,(uint32_t)p->sent); w16(b+8,flag); w16(b+10,0); w32(b+12,(uint32_t)n);
    if (n) memcpy(b+16,p->data+p->sent,n);
    p->sent+=n; if (flag) free_clip(r,p);
    return client_status(r,c,exchange(r,CW_CLIP,c->id,16+n));
}

static int connect_host(void) {
    int fd=socket(AF_VSOCK,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    struct sockaddr_vm a={.svm_family=AF_VSOCK,.svm_cid=CW_CID,.svm_port=CW_PORT};
    if (connect(fd,(struct sockaddr *)&a,sizeof a)) {
        int err; socklen_t n=sizeof err;
        if (errno!=EINPROGRESS || ready(fd,POLLOUT,mono()+CW_TIMEOUT) || getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&n) || err) { close(fd); return -1; }
    }
    return fd;
}
static int accept_client(struct relay *r, int listener) {
    int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    if (fd<0) return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR || errno==ECONNABORTED ? 0 : -1;
    struct ucred cred; socklen_t size=sizeof cred;
    struct client *c=by_id(r,0);
    if (!c || getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cred,&size) || size!=sizeof cred || cred.uid!=geteuid()) { close(fd); return 0; }
    if (r->highest==UINT32_MAX) { close(fd); return -1; }
    uint32_t id=++r->highest;
    int status=exchange(r,CW_OPEN,id,0);
    if (status==CW_OK) { init_client(c,id,fd); return 0; }
    close(fd); return status==CW_LIMIT ? 0 : -1;
}
static int listen_and_relay(struct relay *r, int listener) {
    unsigned turn=0;
    while (!stopping) {
        if (r->more || r->dirty || mono()-r->last_poll>=CW_IDLE) if (exchange(r,CW_POLL,0,0)!=CW_OK) return -1;
        struct pollfd p[CW_CLIENTS+1]; bool work=r->more;
        p[0]=(struct pollfd){listener,POLLIN,0};
        for (size_t i=0;i<CW_CLIENTS;i++) {
            struct client *c=&r->clients[i];
            p[i+1]=(struct pollfd){c->id?c->fd:-1,(short)(POLLIN|(c->head?POLLOUT:0)),0};
            if (c->id && (c->reads[0].id || c->reads[1].id || c->reads[2].id || c->reads[3].id)) work=true;
        }
        int count=poll(p,CW_CLIENTS+1,work?0:TURN_MS);
        if (count<0) { if (errno==EINTR) continue; return -1; }
        // Accept after processing the slots captured by poll, so an fd cannot reuse a stale ready index.
        for (size_t j=0;j<CW_CLIENTS;j++) {
            size_t i=(turn+j)%CW_CLIENTS;
            struct client *c=&r->clients[i]; if (!c->id) continue;
            short flags=p[i+1].revents;
            if (c->head && mono()-c->head->queued>=CW_TIMEOUT) return -1;
            if ((flags&(POLLERR|POLLHUP|POLLNVAL)) || (c->nfds && mono()-c->fds_since>=CW_TIMEOUT) ||
                ((flags&POLLOUT) && write_client(r,c))) { if (end_client(r,c)) return -1; continue; }
            if (flags&POLLIN) {
                int got=read_client(c);
                if (got<0) { if (end_client(r,c)) return -1; continue; }
                if (got>0 && submit_native(r,c)) return -1;
                if (!c->id) continue;
            }
            deliver_text(r,&c->to_app);
            if (collect_text(r,c)) return -1;
            if (!c->id) continue;
            for (size_t k=0;k<CW_READS;k++) if (c->reads[k].id) {
                if (read_pixels(r,c,&c->reads[k])) return -1;
                break;
            }
            if (mono()-r->last_poll>=CW_IDLE && exchange(r,CW_POLL,0,0)!=CW_OK) return -1;
        }
        turn=(turn+1)%CW_CLIENTS;
        if ((p[0].revents&POLLIN) && accept_client(r,listener)) return -1;
        if (p[0].revents&(POLLERR|POLLHUP|POLLNVAL)) return -1;
    }
    return 0;
}

static void unlink_local(const struct stat *id);
static int listen_local(const char *runtime, struct stat *identity) {
    if (!runtime || runtime[0]!='/') { errno=EINVAL; return -1; }
    int dir=open(runtime,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (dir<0) return -1;
    struct stat s;
    if (fstat(dir,&s) || s.st_uid!=geteuid() || (s.st_mode&0777)!=0700 || fchdir(dir)) { close(dir); errno=EACCES; return -1; }
    close(dir);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    struct sockaddr_un local={.sun_family=AF_UNIX,.sun_path=LOCAL_NAME};
    mode_t old=umask(0177);
    int bound=bind(fd,(struct sockaddr *)&local,sizeof local); int err=errno;
    umask(old);
    if (bound) { close(fd); errno=err; return -1; } // never remove someone else's socket
    if (lstat(LOCAL_NAME,identity) || !S_ISSOCK(identity->st_mode) || identity->st_uid!=geteuid()) { close(fd); return -1; }
    if ((identity->st_mode&0777)!=0600) { unlink_local(identity); close(fd); errno=EACCES; return -1; }
    if (listen(fd,CW_CLIENTS)) { err=errno; unlink_local(identity); close(fd); errno=err; return -1; }
    return fd;
}
static void unlink_local(const struct stat *id) {
    struct stat now;
    if (!lstat(LOCAL_NAME,&now) && S_ISSOCK(now.st_mode) && now.st_dev==id->st_dev && now.st_ino==id->st_ino) (void)unlink(LOCAL_NAME);
}
#ifndef CHRIX_WAYLAND_UNIT
int main(int argc, char **argv) {
    if (argc!=1 && (argc!=2 || strcmp(argv[1],"--text-clipboard"))) {
        fputs("usage: chrix-wayland-relay [--text-clipboard]\n",stderr); return 2;
    }
    struct sigaction sa={.sa_handler=interrupt}; sigemptyset(&sa.sa_mask);
    sigaction(SIGINT,&sa,NULL); sigaction(SIGTERM,&sa,NULL); signal(SIGPIPE,SIG_IGN);
    struct stat socket_id;
    int local=listen_local(getenv("XDG_RUNTIME_DIR"),&socket_id);
    if (local<0) { perror("chrix-wayland-relay: private runtime socket"); return 1; }
    park_fd=open("/sys/kernel/chrix_snapshot_ns",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct statfs fs;
    if (park_fd>=0 && (fstatfs(park_fd,&fs) || fs.f_type!=SYSFS_MAGIC)) close_fd(&park_fd);
    static struct relay r;
    r.sock=-1; r.requested=CW_SOFTWARE|CW_TEXTINPUT|(argc==2?CW_CLIPBOARD:0);
    unsigned backoff=100;
    while (!stopping) {
        r.sock=connect_host();
        if (r.sock>=0) {
            w32(r.tx+4+CW_HEADER,r.requested);
            if (exchange(&r,CW_HELLO,0,4)==CW_OK) { backoff=100; r.last_poll=mono(); (void)listen_and_relay(&r,local); }
        }
        reset_link(&r); // no sockets, FDs, input, buffers or IDs survive a link break
        uint64_t due=mono()+backoff;
        // Clear queued local connections from the failed run while waiting to renegotiate.
        while (!stopping && ready(local,POLLIN,due)==0) {
            int fd=accept4(local,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK); if (fd>=0) close(fd); else break;
        }
        backoff=backoff>=2500?5000:2*backoff;
    }
    close_fd(&park_fd); close(local); unlink_local(&socket_id); return 0;
}
#endif
