/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CHRIX_EVENT_WIRE_H
#define CHRIX_EVENT_WIRE_H
/* Copied verbatim by the Linux builder. No host pointers are in the event wire.
 * The policy is an immutable, host-owned view valid only between ACQUIRE/RELEASE. */
#define CHRIX_EVENT_CPUS 8u
#define CHRIX_EVENT_PREFIXES 8u
#define CHRIX_EVENT_PREFIX_BYTES 256u
#define CHRIX_EVENT_RECORDS 8u
#define CHRIX_EVENT_HEADER 48u
#define CHRIX_EVENT_RECORD 32u
#define CHRIX_EVENT_BATCH (CHRIX_EVENT_HEADER + CHRIX_EVENT_RECORDS * CHRIX_EVENT_RECORD)
#define CHRIX_EVENT_PE_OFFSET 192u
#define CHRIX_EVENT_PE_MAGIC "CHRXEVP1"
#define CHRIX_EVENT_MAGIC "CHRXEVT1"
#define CHRIX_EVENT_POLICY_BYTES (16u + CHRIX_EVENT_PREFIXES * (2u + CHRIX_EVENT_PREFIX_BYTES))
#define CHRIX_EVENT_ACTIVE 0u
#define CHRIX_EVENT_ACQUIRE 1u
#define CHRIX_EVENT_NOTE 2u
#define CHRIX_EVENT_RELEASE 3u
/* These leaf operations are independent of the public capture policy. */
#define CHRIX_EVENT_ACCOUNT_FEATURES 4u
#define CHRIX_EVENT_MEMORY_BYTES 5u
#define CHRIX_EVENT_ACCOUNT_MEMORY 1u
#define CHRIX_EVENT_ACCOUNT_RETIRED 2u
#define CHRIX_EVENT_EXEC 1u
#define CHRIX_EVENT_WRITE 2u
#define CHRIX_EVENT_CONNECT 3u
#define CHRIX_EVENT_UNKNOWN_TGID 0xffffffffu

struct chrix_event_prefix {
    unsigned short length;
    unsigned char bytes[CHRIX_EVENT_PREFIX_BYTES];
};
struct chrix_event_policy {
    unsigned long long revision;
    unsigned char enabled, prefixes, reserved[6];
    struct chrix_event_prefix write[CHRIX_EVENT_PREFIXES];
};

#ifndef CHRIX_EVENT_NO_MATCH
/* The input bytes contain no Windows pathname semantics. Only the prefix index leaves Linux. */
static inline int chrix_event_match(const struct chrix_event_policy *p,
                                   const unsigned char *path, unsigned int len)
{
    unsigned int i, best = 0;
    int match = -1;
    for (i = 0; i < p->prefixes; i++) {
        unsigned int n = p->write[i].length, j;
        if (n <= best || n > len || (n > 1 && len != n && path[n] != '/'))
            continue;
        for (j = 0; j < n && path[j] == p->write[i].bytes[j]; j++) { }
        if (j == n) {
            match = (int)i;
            best = n;
        }
    }
    return match;
}
#endif
#endif
