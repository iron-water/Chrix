/* SPDX-License-Identifier: MIT */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <virgl/virglrenderer.h>
#include <virgl/virgl_hw.h>
#include <virgl/virgl_protocol.h>

#include "chrix-virgl-wgl.h"

/* Match the win64 virglrenderer transfer ABI in src/vrend/vrend_iov.h. */
struct iovec {
    void *iov_base;
    size_t iov_len;
};

enum {
    capset_virgl = 1, capset_virgl2 = 2,
    width = 16, height = 12, stride = width * 4, context = 1, resource = 1, surface = 1,
    texture_2d = 2, clear_color0 = 1 << 2
};

static int check(const char *step, int status)
{
    if (status)
        fprintf(stderr, "FAIL %s code=%d\n", step, status);
    return status;
}

static bool check_capset(uint32_t id, size_t expected_size)
{
    uint32_t version = 0, size = 0;
    union virgl_caps caps = {0};
    virgl_renderer_get_cap_set(id, &version, &size);
    if (!version || size != expected_size || size > sizeof(caps)) {
        fprintf(stderr, "FAIL capset=%u version=%u bytes=%u expected=%zu\n", id, version, size, expected_size);
        return false;
    }
    virgl_renderer_fill_caps(id, version, &caps);
    const unsigned format = VIRGL_FORMAT_B8G8R8A8_UNORM;
    if (caps.max_version != version || !caps.v1.max_render_targets ||
        !(caps.v1.render.bitmask[format / 32] & (1u << (format % 32)))) {
        fprintf(stderr, "FAIL capset=%u max_version=%u render_targets=%u BGRA=%08x\n",
                id, caps.max_version, caps.v1.max_render_targets, (unsigned)caps.v1.render.bitmask[format / 32]);
        return false;
    }
    printf("PASS capset=%u version=%u bytes=%u glsl=%u render_targets=%u BGRA8=renderable\n",
           id, version, size, caps.v1.glsl_level, caps.v1.max_render_targets);
    return true;
}

static bool verify_clear(const float rgba[4], const unsigned char expected[4])
{
    _Alignas(8) uint32_t cmd[] = {
        VIRGL_CMD0(VIRGL_CCMD_CLEAR, 0, VIRGL_OBJ_CLEAR_SIZE), clear_color0,
        0, 0, 0, 0, /* RGBA float bit patterns */
        0, 0, 0      /* depth and stencil */
    };
    memcpy(&cmd[2], rgba, 4 * sizeof(float));
    if (check("submit VirGL CLEAR", virgl_renderer_submit_cmd(cmd, context, sizeof(cmd) / sizeof(cmd[0]))))
        return false;

    unsigned char pixels[height][width][4];
    memset(pixels, 0xa5, sizeof(pixels));
    struct iovec iov = { pixels, sizeof(pixels) };
    struct virgl_box box = { .w = width, .h = height, .d = 1 };
    if (check("transfer read", virgl_renderer_transfer_read_iov(resource, context, 0, stride, 0, &box, 0, &iov, 1)))
        return false;
    for (unsigned y = 0; y < height; ++y) {
        for (unsigned x = 0; x < width; ++x) {
            const unsigned char *p = pixels[y][x];
            if (memcmp(p, expected, 4) != 0) {
                fprintf(stderr, "FAIL pixel (%u,%u) BGRA=%02x%02x%02x%02x expected=%02x%02x%02x%02x\n",
                        x, y, p[0], p[1], p[2], p[3], expected[0], expected[1], expected[2], expected[3]);
                return false;
            }
        }
    }
    printf("PASS VirGL framebuffer readback %dx%d pixels=%d bytes=%zu BGRA=%02x%02x%02x%02x\n",
           width, height, width * height, sizeof(pixels), expected[0], expected[1], expected[2], expected[3]);
    return true;
}

static bool verify_frames(void)
{
    const char name[] = "local-frame-check";
    if (check("create VirGL context", virgl_renderer_context_create(context, sizeof(name) - 1, name)))
        return false;
    struct virgl_renderer_resource_create_args args = {
        .handle = resource, .target = texture_2d, .format = VIRGL_FORMAT_B8G8R8A8_UNORM,
        .bind = VIRGL_BIND_RENDER_TARGET, .width = width, .height = height, .depth = 1, .array_size = 1
    };
    bool created = !check("create VirGL resource", virgl_renderer_resource_create(&args, NULL, 0));
    bool ok = false;
    if (created) {
        virgl_renderer_ctx_attach_resource(context, resource);
        _Alignas(8) uint32_t cmd[] = {
            VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, VIRGL_OBJ_SURFACE_SIZE),
            surface, resource, VIRGL_FORMAT_B8G8R8A8_UNORM, 0, 0,
            VIRGL_CMD0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, VIRGL_SET_FRAMEBUFFER_STATE_SIZE(1)),
            1, 0, surface
        };
        ok = !check("create and bind VirGL framebuffer", virgl_renderer_submit_cmd(cmd, context, sizeof(cmd) / sizeof(cmd[0]))) &&
             verify_clear((const float[]){1, 0, 0, 1}, (const unsigned char[]){0, 0, 255, 255}) &&
             verify_clear((const float[]){0, 0, 1, 0}, (const unsigned char[]){255, 0, 0, 0});
        virgl_renderer_ctx_detach_resource(context, resource);
    }
    virgl_renderer_context_destroy(context);
    if (created)
        virgl_renderer_resource_unref(resource);
    return ok;
}

static bool verify_fence(struct chrix_virgl_wgl *session)
{
    const uint32_t fence = 42;
    if (check("create fence", virgl_renderer_create_fence(fence, 0)))
        return false;
    const ULONGLONG end = GetTickCount64() + 2000;
    while (GetTickCount64() < end) {
        uint32_t retired = 0;
        if (check("poll fence", chrix_virgl_wgl_poll(session, &retired)))
            return false;
        if (retired == fence) {
            printf("PASS VirGL fence retired id=%u\n", retired);
            return true;
        }
        Sleep(1);
    }
    fprintf(stderr, "FAIL fence timeout id=%u\n", fence);
    return false;
}

int main(void)
{
    struct chrix_virgl_wgl *session;
    struct chrix_virgl_gl_info info;
    int status = chrix_virgl_wgl_open(&session, &info);
    if (status != CHRIX_VIRGL_OK) {
        const DWORD error = GetLastError();
        fprintf(stderr, "FAIL WGL/virgl init status=%d win32=%lu pixel_format_flags=0x%08x\n",
                status, error, info.pixel_format_flags);
        return 1;
    }
    printf("PASS virgl_renderer_init WGL pixel_format=0x%08x vendor=%s renderer=%s gl=%s\n",
           info.pixel_format_flags, info.vendor, info.renderer, info.version);
    struct chrix_virgl_wgl *duplicate;
    struct chrix_virgl_gl_info duplicate_info;
    int duplicate_status = chrix_virgl_wgl_open(&duplicate, &duplicate_info);
    bool ok = duplicate_status == CHRIX_VIRGL_BUSY && duplicate == NULL;
    if (!ok)
        fprintf(stderr, "FAIL duplicate renderer open status=%d\n", duplicate_status);
    ok = ok && check_capset(capset_virgl, sizeof(struct virgl_caps_v1)) &&
         check_capset(capset_virgl2, sizeof(struct virgl_caps_v2)) &&
         verify_frames() && verify_fence(session);
    if (check("close renderer", chrix_virgl_wgl_close(session)) || !ok)
        return 1;
    if (check("reopen renderer", chrix_virgl_wgl_open(&session, &info)))
        return 1;
    if (check("close reopened renderer", chrix_virgl_wgl_close(session)))
        return 1;
    puts("PASS renderer lifecycle duplicate rejected, close and reopen succeeded");
    return 0;
}
