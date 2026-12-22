/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CHRIX_WAYLAND_NATIVE_H
#define CHRIX_WAYLAND_NATIVE_H
#include "wayland-wire.h"
#include <string.h>

enum wl_type { WD=1, WR, WC, WCOMP, WSUBCOMP, WSURFACE, WREGION, WSUBSURFACE, WSHM, WPOOL, WBUFFER,
    WOUTPUT, WSEAT, WPOINTER, WKEYBOARD, WTOUCH, XSHELL, XPOSITIONER, XSURFACE, XTOP, XPOP,
    WDATAMGR, WDATADEV, WDATASOURCE, WDATAOFFER, WTEXTMGR, WTEXTINPUT };
struct wl_object { uint32_t id, version, backing; enum wl_type type; };
struct wl_namespace { size_t count; struct wl_object obj[CW_OBJECTS]; };
struct wl_named { const char *name; enum wl_type type; uint32_t version; };
static const struct wl_named wl_names[] = {
    {"wl_compositor",WCOMP,4}, {"wl_subcompositor",WSUBCOMP,1}, {"wl_shm",WSHM,1},
    {"wl_output",WOUTPUT,3}, {"wl_seat",WSEAT,7}, {"xdg_wm_base",XSHELL,3}, {"wl_data_device_manager",WDATAMGR,3},
    {"zwp_text_input_manager_v3",WTEXTMGR,1}
};
static struct wl_object *wl_find(struct wl_namespace *ns, uint32_t id) {
    for (size_t i=0;i<ns->count;i++) if (ns->obj[i].id==id) return &ns->obj[i];
    return 0;
}
static int wl_new(struct wl_namespace *ns, uint32_t id, enum wl_type t, uint32_t v, int server) {
    if (!id || (id>=0xff000000u)!=server || !v || ns->count==CW_OBJECTS || wl_find(ns,id)) return -1;
    ns->obj[ns->count++]=(struct wl_object){id,v,0,t}; return 0;
}
static int wl_remove(struct wl_namespace *ns, uint32_t id) {
    struct wl_object *o=wl_find(ns,id);
    if (!o || id==1) return -1;
    *o=ns->obj[--ns->count]; return 0;
}
static int wl_string(const uint8_t *b, size_t n, int nullable, const uint8_t **text, size_t *len) {
    if (n<4) return -1;
    uint32_t sz=u32(b);
    if (!sz && nullable) { *text=0; *len=0; return 4; }
    if (!sz || sz>n-4 || sz>CW_NATIVE) return -1;
    size_t padded=(sz+3u)&~3u;
    if (padded>n-4 || b[4+sz-1]!=0 || !cw_text(b+4,sz-1)) return -1;
    *text=b+4; *len=sz-1; return (int)(4+padded);
}
static int wl_is(const uint8_t *b, size_t n, const char *s) { return n==strlen(s) && !memcmp(b,s,n); }
static int wl_text_mime(const uint8_t *b, size_t n) { return wl_is(b,n,"text/plain") || wl_is(b,n,"text/plain;charset=utf-8"); }
static int wl_sig(const uint8_t *b, size_t n, const char *sig) {
    while (*sig) {
        size_t len;
        const uint8_t *text;
        int used;
        switch (*sig++) {
        case 's': case 'S':
            used=wl_string(b,n,sig[-1]=='S',&text,&len); if (used<0) return -1;
            len=(size_t)used; break;
        case 'a':
            if (n<4) return -1;
            len=u32(b); if (len>n-4 || (len&3)) return -1; len+=4; break;
        default: len=4; if (n<4) return -1; break;
        }
        b+=len; n-=len;
    }
    return n ? -1 : 0;
}

/* The relay mirrors the namespace so it can assign FDs to their XML interface and
 * opcode, not to recvmsg boundaries. Full object/value/protocol semantics are in
 * the host compositor. No registry interface outside the frozen contract is bound. */
static int wl_request(struct wl_namespace *ns, const uint8_t *b, size_t n, uint32_t features, enum cw_fd *fd) {
    struct wl_object *o=wl_find(ns,u32(b)); uint16_t op=u16(b+4); b+=8; n-=8;
    uint32_t version, id; enum wl_type creates=0;
    const char *sig=0; *fd=CF_NONE;
    if (!o) return -1;
    version=o->version;
    switch (o->type) {
    case WD: if (op>1) return -1; creates=op?WR:WC; sig="u"; break;
    case WR: {
        const uint8_t *name; size_t len; int used;
        if (op || n<16 || (used=wl_string(b+4,n-4,0,&name,&len))<0 || n!=12u+(size_t)used) return -1;
        for (size_t i=0;i<sizeof wl_names/sizeof *wl_names;i++) {
            const struct wl_named *s=&wl_names[i];
            if (wl_is(name,len,s->name)) {
                version=u32(b+4+used); id=u32(b+8+used);
                return version>s->version || (s->type==WDATAMGR && !(features&CW_CLIPBOARD)) ||
                    (s->type==WTEXTMGR && !(features&CW_TEXTINPUT)) ? -1 : wl_new(ns,id,s->type,version,0);
            }
        }
        return -1;
    }
    case WCOMP: if (op>1) return -1; creates=op?WREGION:WSURFACE; sig="u"; if (op) version=1; break;
    case WSUBCOMP: if (op>1) return -1; if (op) { creates=WSUBSURFACE; sig="uuu"; } else sig=""; break;
    case WSURFACE: {
        static const char *const s[]={"","uuu","uuuu","u","u","u","","u","u","uuuu"};
        static const uint8_t v[]={1,1,1,1,1,1,1,2,3,4};
        if (op>=sizeof v || version<v[op]) return -1;
        sig=s[op]; if (op==3) { creates=WC; version=1; } break;
    }
    case WREGION: if (op>2) return -1; sig=op?"uuuu":""; break;
    case WSUBSURFACE: if (op>5) return -1; sig=op==1?"uu":op==2||op==3?"u":""; break;
    case WSHM: if (op) return -1; creates=WPOOL; sig="uu"; *fd=CF_POOL; break;
    case WPOOL: if (op>2) return -1; sig=op==0?"uuuuuu":op==1?"":"u"; if (!op) creates=WBUFFER; break;
    case WBUFFER: if (op) return -1; sig=""; break;
    case WOUTPUT: if (op || version<3) return -1; sig=""; break;
    case WSEAT:
        if (op>3 || (op==3 && version<5)) return -1;
        if (op<3) { creates=op==0?WPOINTER:op==1?WKEYBOARD:WTOUCH; sig="u"; } else sig="";
        break;
    case WPOINTER: if (op>1 || (op==1 && version<3)) return -1; sig=op?"":"uuuu"; break;
    case WKEYBOARD: case WTOUCH: if (op || version<3) return -1; sig=""; break;
    case XSHELL: if (op>3) return -1; sig=op==0?"":op==2?"uu":"u"; if (op==1 || op==2) creates=op==1?XPOSITIONER:XSURFACE; break;
    case XPOSITIONER: {
        static const char *const s[]={"","uu","uuuu","u","u","u","uu","","uu","u"};
        if (op>=sizeof s/sizeof *s || (op>=7 && version<3)) return -1;
        sig=s[op]; break;
    }
    case XSURFACE:
        if (op>4) return -1;
        sig=op==0?"":op==1||op==4?"u":op==2?"uuu":"uuuu";
        if (op==1 || op==2) creates=op==1?XTOP:XPOP;
        break;
    case XTOP: {
        static const char *const s[]={"","u","s","s","uuuu","uu","uuu","uu","uu","","","u","",""};
        if (op>=sizeof s/sizeof *s) return -1;
        sig=s[op]; break;
    }
    case XPOP: if (op>2 || (op==2 && version<3)) return -1; sig=op?"uu":""; break;
    case WDATAMGR: if (op>1) return -1; creates=op?WDATADEV:WDATASOURCE; sig=op?"uu":"u"; break;
    case WDATADEV: if (op>2 || (op==2 && version<2)) return -1; sig=op==0?"uuuu":op==1?"uu":""; break;
    case WDATASOURCE: if (op>2 || (op==2 && version<3)) return -1; sig=op==0?"s":op==1?"":"u"; break;
    case WDATAOFFER:
        if (op>4 || (op>=3 && version<3)) return -1;
        sig=op==0?"uS":op==1?"s":op==4?"uu":"";
        if (op==1) *fd=CF_SINK;
        break;
    case WTEXTMGR: if (op>1) return -1; creates=op?WTEXTINPUT:0; sig=op?"uu":""; break;
    case WTEXTINPUT: {
        /* destroy, enable, disable, set_surrounding_text(s,uu), cause(u),
         * set_content_type(uu), set_cursor_rectangle(iiii), commit */
        static const char *const s[]={"","","","suu","u","uu","uuuu",""};
        if (op>=sizeof s/sizeof *s) return -1;
        sig=s[op]; break;
    }
    default: return -1;
    }
    if (!sig || wl_sig(b,n,sig)<0) return -1;
    return creates ? wl_new(ns,u32(b),creates,version,0) : 0;
}

static int wl_event(struct wl_namespace *ns, const uint8_t *b, size_t n, enum cw_fd fd) {
    struct wl_object *o=wl_find(ns,u32(b)); uint16_t op=u16(b+4); b+=8; n-=8;
    enum cw_fd expected=CF_NONE; const char *sig=0;
    if (!o) return -1;
    switch (o->type) {
    case WD: if (op>1) return -1; sig=op?"u":"uus"; break;
    case WR: if (op>1) return -1; sig=op?"u":"usu"; break;
    case WC: case WSHM: case XSHELL: case XSURFACE: if (op) return -1; sig="u"; break;
    case WSURFACE:
        if (op>1 || n!=4 || !wl_find(ns,u32(b)) || wl_find(ns,u32(b))->type!=WOUTPUT) return -1;
        sig="u"; break;
    case WBUFFER: if (op) return -1; sig=""; break;
    case WOUTPUT: if (op>3 || (op>=2 && o->version<2)) return -1; sig=op==0?"uuuuussu":op==1?"uuuu":op==2?"":"u"; break;
    case WSEAT: if (op>1 || (op==1 && o->version<2)) return -1; sig=op?"s":"u"; break;
    case WPOINTER: {
        static const char *const s[]={"uuuu","uu","uuu","uuuu","uuu","","u","uu","uu"};
        if (op>=sizeof s/sizeof *s || (op>=5 && o->version<5)) return -1;
        if (op<=1 && (n<8 || !wl_find(ns,u32(b+4)) || wl_find(ns,u32(b+4))->type!=WSURFACE)) return -1;
        sig=s[op]; break;
    }
    case WKEYBOARD: {
        static const char *const s[]={"uu","uua","uu","uuuu","uuuuu","uu"};
        if (op>=sizeof s/sizeof *s || (op==5 && o->version<4)) return -1;
        if ((op==1 || op==2) && (n<8 || !wl_find(ns,u32(b+4)) || wl_find(ns,u32(b+4))->type!=WSURFACE)) return -1;
        sig=s[op]; if (!op) expected=CF_KEYMAP; break;
    }
    case XTOP: if (op>1) return -1; sig=op?"":"uua"; break;
    case XPOP: if (op>2 || (op==2 && o->version<3)) return -1; sig=op==0?"uuuu":op==1?"":"u"; break;
    case WDATADEV: if (op!=0 && op!=5) return -1; sig="u"; break;
    case WDATAOFFER: if (op || wl_sig(b,n,"s")<0) return -1; sig="s"; break;
    case WDATASOURCE:
        if (op>2) return -1;
        sig=op==0?"S":op==1?"s":""; if (op==1) expected=CF_SOURCE; break;
    case WTEXTINPUT: {
        /* enter(o surface), leave(o surface), preedit_string(S ii), commit_string(S),
         * delete_surrounding_text(uu), done(u) */
        static const char *const s[]={"u","u","Suu","S","uu","u"};
        if (op>=sizeof s/sizeof *s) return -1;
        if ((op==0 || op==1) && (n!=4 || !wl_find(ns,u32(b)) || wl_find(ns,u32(b))->type!=WSURFACE)) return -1;
        sig=s[op]; break;
    }
    default: return -1;
    }
    if (fd!=expected || wl_sig(b,n,sig)<0) return -1;
    if (o->type==WD && op==1) return u32(b)>=0xff000000u ? -1 : wl_remove(ns,u32(b));
    if (o->type==WDATADEV && !op) return wl_new(ns,u32(b),WDATAOFFER,o->version,1);
    if (o->type==WDATADEV && op==5 && u32(b)!=0 && (!wl_find(ns,u32(b)) || wl_find(ns,u32(b))->type!=WDATAOFFER)) return -1;
    return 0;
}
#endif
