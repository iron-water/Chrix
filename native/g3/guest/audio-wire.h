/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CHRIX_AUDIO_WIRE_H
#define CHRIX_AUDIO_WIRE_H
#include <stdint.h>
#include <stddef.h>

/* api/audio-v1/wire.json; explicit little-endian for both x86-64 and arm64. */
#define CA_CID 2u
#define CA_PORT 4046u
#define CA_MAGIC 0x31445541u /* "AUD1" */
#define CA_MAJOR 1u
#define CA_HEADER 24u
#define CA_MAX 262140u
#define CA_REPLY 32768u
#define CA_REPLY_FIXED 8u
#define CA_HELLO_REPLY 28u
#define CA_EVENT_HEADER 8u

#define CA_RATE_MIN 8000u
#define CA_RATE_MAX 96000u
#define CA_CHANNELS_MAX 2u
#define CA_CHUNK_MIN 256u
#define CA_CHUNK_MAX 8192u
#define CA_PLAY_MAX 65536u
#define CA_CAPTURE_MAX 32768u
#define CA_EVENTS_PER_REPLY 4u
#define CA_TIMEOUT_MS 5000u

enum ca_request { CA_HELLO = 1, CA_PLAY = 2, CA_POLL = 3, CA_BYE = 4 };
enum ca_event { CE_CAPTURE = 1, CE_STOPPED = 2 };
enum ca_status {
    CA_OK = 0, CA_VERSION = 1, CA_DENIED = 2, CA_BUSY = 3, CA_LIMIT = 4, CA_UNSUPPORTED = 5,
    CA_BADSTATE = 6, CA_BADBUFFER = 7, CA_REVOKED = 8, CA_CLOSED = 9, CA_UNAVAILABLE = 10, CA_STOPPED = 11
};
#define CA_PLAYBACK 1u
#define CA_CAPTURE 2u
#define CA_FORMAT_S16LE 1u

static inline uint16_t ca_u16(const uint8_t *b) { return (uint16_t)(b[0] | (uint16_t)b[1] << 8); }
static inline uint32_t ca_u32(const uint8_t *b) { return (uint32_t)ca_u16(b) | (uint32_t)ca_u16(b + 2) << 16; }
static inline uint64_t ca_u64(const uint8_t *b) { return (uint64_t)ca_u32(b) | (uint64_t)ca_u32(b + 4) << 32; }
static inline void ca_w16(uint8_t *b, uint16_t n) { b[0] = (uint8_t)n; b[1] = (uint8_t)(n >> 8); }
static inline void ca_w32(uint8_t *b, uint32_t n) { ca_w16(b, (uint16_t)n); ca_w16(b + 2, (uint16_t)(n >> 16)); }
static inline void ca_w64(uint8_t *b, uint64_t n) { ca_w32(b, (uint32_t)n); ca_w32(b + 4, (uint32_t)(n >> 32)); }
#endif
