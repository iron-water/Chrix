/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CHRIX_WAYLAND_WIRE_H
#define CHRIX_WAYLAND_WIRE_H
#include <stdint.h>
#include <stddef.h>

/* api/wayland-v1/wire.json; explicit LE for both x86-64 and arm64. */
#define CW_CID 2u
#define CW_PORT 4044u
#define CW_MAGIC 0x444c5743u
#define CW_MAJOR 1u
#define CW_HEADER 24u
#define CW_MAX 262140u
#define CW_CLIENTS 16u
#define CW_BATCH 32u
#define CW_EVENTS 256u
#define CW_QUEUE 2097152u
#define CW_OBJECTS 4096u
#define CW_NATIVE 65532u
#define CW_MAP 65536u
#define CW_POOLS 32u
#define CW_POOL 134217728u
#define CW_ALL_POOLS 268435456u
#define CW_CHUNK 245760u
#define CW_READS 4u
#define CW_ALL_READS 16u
#define CW_TRANSFERS 4u
#define CW_TEXT 1048576u
#define CW_TEXT_CHUNK 16384u
#define CW_TIMEOUT 5000u
#define CW_IDLE 100u
#define CW_SOFTWARE 1u
#define CW_CLIPBOARD 2u
#define CW_TEXTINPUT 4u

enum cw_req { CW_HELLO=1, CW_POLL, CW_OPEN, CW_CLOSE, CW_WAYLAND, CW_PIXEL, CW_CLIP, CW_REPLY=32768 };
enum cw_ev { CE_WAYLAND=1, CE_PIXELS, CE_FORGET, CE_CLOSED, CE_CLIP };
enum cw_status { CW_OK, CW_VERSION, CW_DENIED, CW_BUSY, CW_LIMIT, CW_NOCLIENT, CW_UNSUPPORTED, CW_BADSTATE, CW_BADBUFFER, CW_REVOKED, CW_CLOSED };
enum cw_fd { CF_NONE, CF_POOL, CF_KEYMAP, CF_SINK, CF_SOURCE };

static inline uint16_t u16(const uint8_t *b) { return (uint16_t)(b[0] | (uint16_t)b[1]<<8); }
static inline uint32_t u32(const uint8_t *b) { return (uint32_t)u16(b) | (uint32_t)u16(b+2)<<16; }
static inline uint64_t u64(const uint8_t *b) { return (uint64_t)u32(b) | (uint64_t)u32(b+4)<<32; }
static inline void w16(uint8_t *b, uint16_t n) { b[0]=(uint8_t)n; b[1]=(uint8_t)(n>>8); }
static inline void w32(uint8_t *b, uint32_t n) { w16(b,(uint16_t)n); w16(b+2,(uint16_t)(n>>16)); }
static inline void w64(uint8_t *b, uint64_t n) { w32(b,(uint32_t)n); w32(b+4,(uint32_t)(n>>32)); }

/* Strict UTF-8 (no overlongs, surrogates, out-of-range codepoints or embedded NUL). */
static inline int cw_text(const uint8_t *b, size_t n) {
    for (size_t i=0;i<n;) {
        uint32_t c=b[i++], low; size_t more;
        if (!c) return 0;
        if (c<0x80) continue;
        if (c>=0xc2 && c<=0xdf) { c&=31; more=1; low=0x80; }
        else if (c>=0xe0 && c<=0xef) { c&=15; more=2; low=0x800; }
        else if (c>=0xf0 && c<=0xf4) { c&=7; more=3; low=0x10000; }
        else return 0;
        if (more>n-i) return 0;
        while (more--) { uint8_t x=b[i++]; if ((x&0xc0)!=0x80) return 0; c=(c<<6)|(x&63); }
        if (c<low || c>0x10ffff || (c>=0xd800 && c<=0xdfff)) return 0;
    }
    return 1;
}
#endif
