/* SPDX-License-Identifier: MIT */
/* Private to vtest-stdio.c. Mesa 26.0.8 sends unused state objects at EGL
 * teardown, then immediately deletes them. Recognize this one terminal
 * transaction after readback. No part of it may enter virgl_renderer_submit_cmd.
 * A different driver, an incomplete transaction or further requests fail closed. */

enum { MESA_RETIRE_WORDS = 134 };

static bool matches_state_record(uint32_t *payload, ULONG bytes, const char *expected)
{
    unsigned char digest[32];
    static const char hex[] = "0123456789abcdef";
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)payload, bytes, digest, sizeof(digest)))
        return false;
    for (size_t i = 0; i < sizeof(digest); ++i) {
        if (expected[2 * i] != hex[digest[i] >> 4] || expected[2 * i + 1] != hex[digest[i] & 15])
            return false;
    }
    return true;
}

static int expect_retirement_frame(struct session *s, uint32_t op, const uint32_t *body, uint32_t bytes)
{
    uint32_t header[VTEST_HDR_SIZE], payload[36];
    if (++s->requests > MAX_REQUESTS || bytes > sizeof(payload))
        return finish(s, EXIT_PROTOCOL, "Mesa cleanup limit exceeded");
    int status = read_bytes(s, header, sizeof(header), false);
    if (status)
        return status;
    s->op = header[VTEST_CMD_ID];
    if (s->op != op || header[VTEST_CMD_LEN] != bytes / sizeof(uint32_t))
        return finish(s, EXIT_PROTOCOL, "unexpected frame in Mesa cleanup");
    status = read_bytes(s, payload, bytes, false);
    if (status)
        return status;
    if (memcmp(payload, body, bytes))
        return finish(s, EXIT_PROTOCOL, "unexpected payload in Mesa cleanup");
    return 0;
}

static int retire_mesa(struct session *s, uint32_t p[MESA_RETIRE_WORDS])
{
    struct framebuffer *fb = &s->framebuffer;
    const struct surface *bound = find_surface(fb, fb->bound);
    const uint32_t fragment = p[3], vertex = p[41];
    /* The two SHA-256 values pin every word after each object ID, including
     * the stage, TGSI declaration, instruction data and padding. No text is parsed. */
    if (!bound || !fb->bound || bound->resource != s->readback_id ||
        p[0] != VIRGL_CMD0(VIRGL_CCMD_SET_SUB_CTX, 0, 1) || p[1] != 1 ||
        p[2] != VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SHADER, 37) ||
        p[40] != VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SHADER, 93) ||
        !fragment || !vertex || fragment == vertex || fragment > INT32_MAX || vertex > INT32_MAX ||
        find_surface(fb, fragment) || find_surface(fb, vertex) ||
        !matches_state_record(&p[4], 36 * sizeof(*p), "5271209fa227fef00efdae45a830c97dfba3376bff913f83e88f43c891b8674b") ||
        !matches_state_record(&p[42], 92 * sizeof(*p), "7fd948d40e21ca3101655d4953b7ff66bf93752da97f318d84cddb68fc948cf1"))
        return finish(s, EXIT_PROTOCOL, "invalid terminal Mesa state records");

    uint32_t token = 0;
    for (size_t i = 0; i < MAX_RESOURCES; ++i) {
        const struct resource *r = &s->resources[i];
        if (!r->id || r->id == bound->resource)
            continue;
        if (token || !r->fence || r->fence != s->retired_fence)
            return finish(s, EXIT_PROTOCOL, "unexpected live resource at Mesa cleanup");
        token = r->id;
    }
    for (size_t i = 0; i < MAX_SURFACES; ++i) {
        if (fb->surfaces[i].id && fb->surfaces[i].id != fb->bound)
            return finish(s, EXIT_PROTOCOL, "unexpected live surface at Mesa cleanup");
    }
    if (!token || s->submitted_fence != s->retired_fence)
        return finish(s, EXIT_PROTOCOL, "missing completed fence at Mesa cleanup");

    const uint32_t discard[] = {
        VIRGL_CMD0(VIRGL_CCMD_SET_SUB_CTX, 0, 1), 1,
        VIRGL_CMD0(VIRGL_CCMD_DESTROY_OBJECT, VIRGL_OBJECT_SHADER, 1), vertex,
        VIRGL_CMD0(VIRGL_CCMD_DESTROY_OBJECT, VIRGL_OBJECT_SHADER, 1), fragment
    };
    const uint32_t reset[] = {
        VIRGL_CMD0(VIRGL_CCMD_SET_SUB_CTX, 0, 1), 1,
        VIRGL_CMD0(VIRGL_CCMD_BIND_OBJECT, VIRGL_OBJECT_BLEND, 1), 0,
        VIRGL_CMD0(VIRGL_CCMD_BIND_OBJECT, VIRGL_OBJECT_RASTERIZER, 1), 0,
        VIRGL_CMD0(VIRGL_CCMD_BIND_OBJECT, VIRGL_OBJECT_DSA, 1), 0,
        VIRGL_CMD0(VIRGL_CCMD_SET_STENCIL_REF, 0, 1), 0,
        VIRGL_CMD0(VIRGL_CCMD_BIND_SHADER, 0, 2), 0, 1,
        VIRGL_CMD0(VIRGL_CCMD_SET_CONSTANT_BUFFER, 0, 2), 1, 0,
        VIRGL_CMD0(VIRGL_CCMD_BIND_SHADER, 0, 2), 0, 0,
        VIRGL_CMD0(VIRGL_CCMD_SET_CONSTANT_BUFFER, 0, 2), 0, 0,
        VIRGL_CMD0(VIRGL_CCMD_BIND_SHADER, 0, 2), 0, 2,
        VIRGL_CMD0(VIRGL_CCMD_BIND_OBJECT, VIRGL_OBJECT_VERTEX_ELEMENTS, 1), 0,
        VIRGL_CMD0(VIRGL_CCMD_DESTROY_OBJECT, VIRGL_OBJECT_SURFACE, 1), fb->bound,
        VIRGL_CMD0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, 2), 0, 0,
        VIRGL_CMD0(VIRGL_CCMD_SET_SAMPLE_MASK, 0, 1), UINT32_MAX,
        VIRGL_CMD0(VIRGL_CCMD_DESTROY_SUB_CTX, 0, 1), 1
    };
    int status = expect_retirement_frame(s, VCMD_SUBMIT_CMD, discard, sizeof(discard));
    if (!status)
        status = expect_retirement_frame(s, VCMD_RESOURCE_UNREF, &bound->resource, sizeof(bound->resource));
    if (!status)
        status = expect_retirement_frame(s, VCMD_SUBMIT_CMD, reset, sizeof(reset));
    if (!status)
        status = expect_retirement_frame(s, VCMD_RESOURCE_UNREF, &token, sizeof(token));
    if (status)
        return status;

    /* The two temporaries were never bound. Reclaim all native state on the
     * owner thread and require EOF. No new command can follow the discard. */
    s->retiring = true;
    return 0;
}
