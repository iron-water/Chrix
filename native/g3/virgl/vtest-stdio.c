/* SPDX-License-Identifier: MIT */
#define _WIN32_WINNT 0x0a00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <process.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <virgl/virglrenderer.h>
#include <virgl/virgl_hw.h>
#include <virgl/virgl_protocol.h>
#include <virgl/vtest_protocol.h>

#include "chrix-virgl-wgl.h"

/* Win64 ABI used by virglrenderer 1.3.0 src/vrend/vrend_iov.h. */
struct iovec {
    void *iov_base;
    size_t iov_len;
};

enum {
    SESSION_EOF = -1, EXIT_USAGE = 64, EXIT_PROTOCOL = 65,
    EXIT_RENDERER = 70, EXIT_PIPE = 74, EXIT_TIMEOUT = 75,
    FRAME_MS = 15000, SESSION_MS = 300000, FENCE_MS = 2000, CANCEL_MS = 3000,
    MAX_REQUESTS = 1024, MAX_LABEL = 64, MAX_SUBMIT_WORDS = 4096, MAX_INSTRUCTIONS = 128,
    MAX_RESOURCES = 16, MAX_SURFACES = 32, MAX_DIMENSION = 1024, PIXEL_BYTES = 4,
    MAX_STRIDE = MAX_DIMENSION * PIXEL_BYTES, MAX_TRANSFER_BYTES = MAX_STRIDE * MAX_DIMENSION,
    MAX_RESOURCE_BYTES = 16 * 1024 * 1024, MAX_PIPE_BYTES = 64 * 1024 * 1024,
    MAX_GPU_WORK_BYTES = 128 * 1024 * 1024,
    CONTEXT_ID = 1, TEXTURE_2D = 2, CLEAR_COLOR0 = 1 << 2, FORMAT = VIRGL_FORMAT_B8G8R8A8_UNORM
};

struct resource {
    uint32_t id, width, height;
    uint32_t fence; /* Nonzero for a Mesa wait token, never a usable texture. */
};

struct surface {
    uint32_t id, resource;
};

struct framebuffer {
    struct surface surfaces[MAX_SURFACES];
    uint32_t bound;
    enum { FRESH, ROOT_ONLY, MESA_SUBCTX, SUBCTX_CLOSED } mode;
};

struct session {
    HANDLE in, out;
    volatile LONG cancelled;
    volatile LONG64 frame_deadline;
    struct chrix_virgl_wgl *gl;
    union virgl_caps caps[2];
    struct resource resources[MAX_RESOURCES];
    struct framebuffer framebuffer;
    uint32_t dimension, resource_bytes, work_bytes;
    uint32_t requests, op, input_bytes, output_bytes;
    uint32_t submitted_fence, retired_fence;
    uint32_t readback_id;
    bool retiring;
};

static int finish(struct session *s, int status, const char *reason)
{
    fprintf(stderr, "chrix-virgl-vtest request=%u op=%u exit=%d: %s\n",
            s->requests, s->op, status, reason);
    return status;
}

static bool cancelled(struct session *s)
{
    return InterlockedCompareExchange(&s->cancelled, 0, 0) != 0;
}

static void next_frame(struct session *s)
{
    InterlockedExchange64(&s->frame_deadline, (LONG64)(GetTickCount64() + FRAME_MS));
}

static int read_bytes(struct session *s, void *dst, uint32_t size, bool between_frames)
{
    if (!between_frames && size > MAX_PIPE_BYTES - s->input_bytes)
        return finish(s, EXIT_PROTOCOL, "input byte budget exceeded");
    uint32_t offset = 0;
    while (offset < size) {
        if (cancelled(s))
            return EXIT_TIMEOUT;
        DWORD count = 0;
        if (!ReadFile(s->in, (unsigned char *)dst + offset, size - offset, &count, NULL)) {
            DWORD error = GetLastError();
            if (error == ERROR_OPERATION_ABORTED && cancelled(s))
                return EXIT_TIMEOUT;
            if (error != ERROR_BROKEN_PIPE && error != ERROR_HANDLE_EOF)
                return finish(s, EXIT_PIPE, "stdin pipe read failed");
            count = 0;
        }
        if (!count) {
            if (!offset && between_frames)
                return SESSION_EOF;
            return finish(s, EXIT_PROTOCOL, "truncated request");
        }
        if (count > MAX_PIPE_BYTES - s->input_bytes)
            return finish(s, EXIT_PROTOCOL, "input byte budget exceeded");
        offset += count;
        s->input_bytes += count;
    }
    return 0;
}

static int write_bytes(struct session *s, const void *src, uint32_t size)
{
    if (size > MAX_PIPE_BYTES - s->output_bytes)
        return finish(s, EXIT_PROTOCOL, "output byte budget exceeded");
    uint32_t offset = 0;
    while (offset < size) {
        if (cancelled(s))
            return EXIT_TIMEOUT;
        DWORD count = 0;
        if (!WriteFile(s->out, (const unsigned char *)src + offset, size - offset, &count, NULL) || !count) {
            if (cancelled(s))
                return EXIT_TIMEOUT;
            return finish(s, EXIT_PIPE, "stdout pipe write failed");
        }
        offset += count;
        s->output_bytes += count;
    }
    return 0;
}

static int reply_word(struct session *s, uint32_t word)
{
    const uint32_t reply[] = {1, s->op, word};
    return write_bytes(s, reply, sizeof(reply));
}

static struct resource *find_resource(struct session *s, uint32_t id)
{
    for (size_t i = 0; i < MAX_RESOURCES; ++i) {
        if (s->resources[i].id == id)
            return &s->resources[i];
    }
    return NULL;
}

static struct surface *find_surface(struct framebuffer *fb, uint32_t id)
{
    for (size_t i = 0; i < MAX_SURFACES; ++i) {
        if (fb->surfaces[i].id == id)
            return &fb->surfaces[i];
    }
    return NULL;
}

static bool contains(const struct resource *r, uint32_t x, uint32_t y, uint32_t w, uint32_t h)
{
    return r && r->id && w && h && x < r->width && y < r->height &&
           w <= r->width - x && h <= r->height - y;
}

static uint32_t resource_size(const struct resource *r)
{
    return r->width * r->height * PIXEL_BYTES;
}

static int charge_work(struct session *s, uint32_t bytes)
{
    if (bytes > MAX_GPU_WORK_BYTES - s->work_bytes)
        return finish(s, EXIT_PROTOCOL, "GPU work budget exceeded");
    s->work_bytes += bytes;
    return 0;
}

static int poll_gpu(struct session *s, bool wait, uint32_t *busy)
{
    const ULONGLONG deadline = GetTickCount64() + FENCE_MS;
    while (s->submitted_fence != s->retired_fence) {
        if (cancelled(s))
            return EXIT_TIMEOUT;
        if (chrix_virgl_wgl_poll(s->gl, &s->retired_fence))
            return finish(s, EXIT_RENDERER, "VirGL fence poll failed");
        if (!wait || s->submitted_fence == s->retired_fence)
            break;
        if (GetTickCount64() >= deadline)
            return finish(s, EXIT_TIMEOUT, "VirGL fence timed out");
        Sleep(1);
    }
    if (busy)
        *busy = s->submitted_fence != s->retired_fence;
    return 0;
}

static int create_fence(struct session *s)
{
    /* At most one fence is outstanding. The request limit keeps its ID below INT_MAX. */
    if (virgl_renderer_create_fence((int)++s->submitted_fence, CONTEXT_ID))
        return finish(s, EXIT_RENDERER, "VirGL fence creation failed");
    return 0;
}

static bool supports_bgra8(const struct virgl_supported_format_mask *mask)
{
    return (mask->bitmask[FORMAT / 32] & (1u << (FORMAT % 32))) != 0;
}

static void set_bgra8(struct virgl_supported_format_mask *mask)
{
    mask->bitmask[FORMAT / 32] = 1u << (FORMAT % 32);
}

static int open_renderer(struct session *s, uint32_t length)
{
    unsigned char label[MAX_LABEL];
    if (!length || length > sizeof(label))
        return finish(s, EXIT_PROTOCOL, "invalid CREATE_RENDERER label length");
    int status = read_bytes(s, label, length, false);
    if (status)
        return status;
    if (memchr(label, 0, length) != &label[length - 1])
        return finish(s, EXIT_PROTOCOL, "invalid CREATE_RENDERER label terminator");

    /* The client label is consumed for wire compatibility and never used or logged. */
    struct chrix_virgl_gl_info info;
    status = chrix_virgl_wgl_open(&s->gl, &info);
    if (status) {
        const DWORD error = GetLastError();
        fprintf(stderr, "WGL open status=%d win32=%lu\n", status, error);
        return finish(s, EXIT_RENDERER, "VirGL WGL initialization failed");
    }
    if (info.pixel_format_flags & PFD_GENERIC_FORMAT)
        return finish(s, EXIT_RENDERER, "WGL hardware pixel format required");

    uint32_t caps2_size = 0, version = 0;
    virgl_renderer_get_cap_set(2, &version, &caps2_size);
    union virgl_caps host = {0};
    if (!version || caps2_size != sizeof(host.v2))
        return finish(s, EXIT_RENDERER, "unexpected host VIRGL2 capset ABI");
    virgl_renderer_fill_caps(2, 1, &host);
    if (!host.v1.max_render_targets || !host.v2.max_texture_2d_size || !supports_bgra8(&host.v1.render))
        return finish(s, EXIT_RENDERER, "host cannot render the BGRA8 subset");
    s->dimension = host.v2.max_texture_2d_size < MAX_DIMENSION ? host.v2.max_texture_2d_size : MAX_DIMENSION;
    uint32_t caps1_size = 0;
    virgl_renderer_get_cap_set(1, &version, &caps1_size);
    if (!version || caps1_size != sizeof(host.v1))
        return finish(s, EXIT_RENDERER, "unexpected host VIRGL capset ABI");

    /* Advertise only the 2D subset accepted by the command and resource validators. */
    s->caps[0].max_version = version;
    s->caps[0].v1.max_render_targets = 1;
    set_bgra8(&s->caps[0].v1.render);
    /* Mesa's virgl_is_format_supported checks the sampler mask even for color attachments. */
    if (supports_bgra8(&host.v1.sampler))
        set_bgra8(&s->caps[0].v1.sampler);
    s->caps[1].v1 = s->caps[0].v1;
    s->caps[1].max_version = host.max_version;
    s->caps[1].v2.max_texture_2d_size = s->dimension;
    if (supports_bgra8(&host.v2.supported_readback_formats))
        set_bgra8(&s->caps[1].v2.supported_readback_formats);

    const char name[] = "chrix-vtest-local";
    if (virgl_renderer_context_create(CONTEXT_ID, sizeof(name) - 1, name))
        return finish(s, EXIT_RENDERER, "VirGL context creation failed");
    fprintf(stderr, "WGL hardware renderer=%s vendor=%s gl=%s\n", info.renderer, info.vendor, info.version);
    return 0;
}

static int send_caps(struct session *s, bool second)
{
    const uint32_t size = second ? sizeof(s->caps[1].v2) : sizeof(s->caps[0].v1);
    /* Older vtest capset replies use byte length + 1, with capset ID as the reply opcode. */
    const uint32_t header[] = {size + 1, second ? 2 : 1};
    if (sizeof(header) + size > MAX_PIPE_BYTES - s->output_bytes)
        return finish(s, EXIT_PROTOCOL, "capset exceeds output byte budget");
    int status = write_bytes(s, header, sizeof(header));
    return status ? status : write_bytes(s, &s->caps[second], size);
}

static int resource_create(struct session *s, const uint32_t p[VCMD_RES_CREATE_SIZE])
{
    const uint32_t id = p[VCMD_RES_CREATE_RES_HANDLE];
    const uint32_t width = p[VCMD_RES_CREATE_WIDTH], height = p[VCMD_RES_CREATE_HEIGHT];
    if (!id || id > INT32_MAX || find_resource(s, id))
        return finish(s, EXIT_PROTOCOL, "invalid or duplicate resource ID");
    struct resource *slot = find_resource(s, 0);
    if (!slot)
        return finish(s, EXIT_PROTOCOL, "live resource budget exceeded");
    const uint32_t bind = p[VCMD_RES_CREATE_BIND];
    /* Mesa 26 vtest uses this exact 8-byte R8 descriptor to wait on a submission.
     * Keep a reference to its real VirGL fence, without allocating a general buffer. */
    if (bind == VIRGL_BIND_CUSTOM) {
        if (s->framebuffer.mode != MESA_SUBCTX || !s->submitted_fence ||
            p[VCMD_RES_CREATE_TARGET] || p[VCMD_RES_CREATE_FORMAT] != VIRGL_FORMAT_R8_UNORM ||
            width != 8 || height != 1 || p[VCMD_RES_CREATE_DEPTH] != 1 ||
            p[VCMD_RES_CREATE_ARRAY_SIZE] || p[VCMD_RES_CREATE_LAST_LEVEL] || p[VCMD_RES_CREATE_NR_SAMPLES])
            return finish(s, EXIT_PROTOCOL, "invalid Mesa fence token");
        *slot = (struct resource){.id = id, .fence = s->submitted_fence};
        return 0;
    }
    if (p[VCMD_RES_CREATE_TARGET] != TEXTURE_2D || p[VCMD_RES_CREATE_FORMAT] != FORMAT ||
        (bind != VIRGL_BIND_RENDER_TARGET &&
         !(bind == (VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW) && supports_bgra8(&s->caps[0].v1.sampler))) ||
        p[VCMD_RES_CREATE_DEPTH] != 1 ||
        p[VCMD_RES_CREATE_ARRAY_SIZE] != 1 || p[VCMD_RES_CREATE_LAST_LEVEL] || p[VCMD_RES_CREATE_NR_SAMPLES] ||
        !width || width > s->dimension || !height || height > s->dimension)
        return finish(s, EXIT_PROTOCOL, "unsupported resource shape, format or bind");
    const uint32_t size = width * height * PIXEL_BYTES;
    if (size > MAX_RESOURCE_BYTES - s->resource_bytes)
        return finish(s, EXIT_PROTOCOL, "live resource budget exceeded");
    int status = charge_work(s, size);
    if (!status)
        status = poll_gpu(s, true, NULL);
    if (status)
        return status;

    struct virgl_renderer_resource_create_args args = {
        .handle = id, .target = TEXTURE_2D, .format = FORMAT, .bind = bind,
        .width = width, .height = height, .depth = 1, .array_size = 1
    };
    if (virgl_renderer_resource_create(&args, NULL, 0))
        return finish(s, EXIT_RENDERER, "VirGL resource creation failed");
    virgl_renderer_ctx_attach_resource(CONTEXT_ID, (int)id);
    *slot = (struct resource){.id = id, .width = width, .height = height};
    s->resource_bytes += size;

    /* Define every pixel before a transfer or copy can read the new texture. */
    struct iovec zeros = {calloc(1, size), size};
    if (!zeros.iov_base)
        return finish(s, EXIT_RENDERER, "texture initialization allocation failed");
    struct virgl_box box = {.w = width, .h = height, .d = 1};
    int ret = virgl_renderer_transfer_write_iov(id, CONTEXT_ID, 0, width * PIXEL_BYTES, 0, &box, 0, &zeros, 1);
    free(zeros.iov_base);
    return ret ? finish(s, EXIT_RENDERER, "VirGL texture initialization failed") : create_fence(s);
}

static int resource_unref(struct session *s, uint32_t id)
{
    struct resource *r = id ? find_resource(s, id) : NULL;
    if (!r)
        return finish(s, EXIT_PROTOCOL, "unknown resource ID");
    if (r->fence) {
        *r = (struct resource){0};
        return 0;
    }
    for (size_t i = 0; i < MAX_SURFACES; ++i) {
        if (s->framebuffer.surfaces[i].resource == id)
            return finish(s, EXIT_PROTOCOL, "resource still referenced by a surface");
    }
    int status = poll_gpu(s, true, NULL);
    if (status)
        return status;
    virgl_renderer_ctx_detach_resource(CONTEXT_ID, (int)id);
    virgl_renderer_resource_unref(id);
    s->resource_bytes -= resource_size(r);
    *r = (struct resource){0};
    return 0;
}

static int transfer(struct session *s, uint32_t length, bool upload)
{
    if (length < VCMD_TRANSFER_HDR_SIZE ||
        length > VCMD_TRANSFER_HDR_SIZE + MAX_TRANSFER_BYTES / sizeof(uint32_t) ||
        (!upload && length != VCMD_TRANSFER_HDR_SIZE))
        return finish(s, EXIT_PROTOCOL, "invalid transfer request length");
    uint32_t p[VCMD_TRANSFER_HDR_SIZE];
    int status = read_bytes(s, p, sizeof(p), false);
    if (status)
        return status;
    const uint32_t id = p[VCMD_TRANSFER_RES_HANDLE];
    struct virgl_box box = {
        p[VCMD_TRANSFER_X], p[VCMD_TRANSFER_Y], p[VCMD_TRANSFER_Z],
        p[VCMD_TRANSFER_WIDTH], p[VCMD_TRANSFER_HEIGHT], p[VCMD_TRANSFER_DEPTH]
    };
    if (box.z || box.d != 1 || p[VCMD_TRANSFER_LEVEL] || p[VCMD_TRANSFER_LAYER_STRIDE] ||
        !contains(find_resource(s, id), box.x, box.y, box.w, box.h))
        return finish(s, EXIT_PROTOCOL, "transfer rectangle or resource out of range");
    const uint32_t row_size = box.w * PIXEL_BYTES;
    const uint32_t wire_stride = p[VCMD_TRANSFER_STRIDE];
    if (wire_stride && (wire_stride < row_size || wire_stride > MAX_STRIDE || wire_stride % PIXEL_BYTES))
        return finish(s, EXIT_PROTOCOL, "invalid transfer stride");
    /* Mesa vtest uses tightly packed rows for a one-row copy even if stride is supplied. */
    const uint32_t stride = wire_stride && box.h > 1 ? wire_stride : row_size;
    const uint32_t size = stride * box.h;
    if (p[VCMD_TRANSFER_DATA_SIZE] != size || (upload && length != VCMD_TRANSFER_HDR_SIZE + size / sizeof(uint32_t)))
        return finish(s, EXIT_PROTOCOL, "inconsistent transfer byte count");
    if (size > (upload ? MAX_PIPE_BYTES - s->input_bytes : MAX_PIPE_BYTES - s->output_bytes))
        return finish(s, EXIT_PROTOCOL, "transfer exceeds pipe byte budget");
    status = charge_work(s, size);
    if (status)
        return status;

    /* Clear readback padding before passing the full rows to the client. */
    struct iovec iov = {upload ? malloc(size) : calloc(1, size), size};
    if (!iov.iov_base)
        return finish(s, EXIT_RENDERER, "transfer allocation failed");
    if (upload)
        status = read_bytes(s, iov.iov_base, size, false);
    if (!status)
        status = poll_gpu(s, true, NULL);
    if (!status && upload) {
        if (virgl_renderer_transfer_write_iov(id, CONTEXT_ID, 0, stride, 0, &box, 0, &iov, 1))
            status = finish(s, EXIT_RENDERER, "VirGL transfer upload failed");
        else
            status = create_fence(s);
    } else if (!status) {
        if (virgl_renderer_transfer_read_iov(id, CONTEXT_ID, 0, stride, 0, &box, 0, &iov, 1))
            status = finish(s, EXIT_RENDERER, "VirGL transfer readback failed");
        else {
            status = write_bytes(s, iov.iov_base, size);
            if (!status)
                s->readback_id = id;
        }
    }
    free(iov.iov_base);
    return status;
}

static bool valid_clear(const uint32_t *p)
{
    if (p[VIRGL_OBJ_CLEAR_BUFFERS] != CLEAR_COLOR0 || p[VIRGL_OBJ_CLEAR_STENCIL])
        return false;
    for (size_t i = 0; i < 4; ++i) {
        float color;
        memcpy(&color, &p[VIRGL_OBJ_CLEAR_COLOR_0 + i], sizeof(color));
        if (!(color >= 0.0f && color <= 1.0f))
            return false;
    }
    double depth;
    memcpy(&depth, &p[VIRGL_OBJ_CLEAR_DEPTH_0], sizeof(depth));
    return depth >= 0.0 && depth <= 1.0;
}

static bool validate_instruction(struct session *s, struct framebuffer *fb, const uint32_t *p, uint32_t len,
                                 uint32_t remaining, uint32_t *work)
{
    const uint32_t op = p[0] & 0xff, type = (p[0] >> 8) & 0xff;
    /* One Mesa subcontext per session. Never mix its surface IDs with root objects. */
    if (op == VIRGL_CCMD_CREATE_SUB_CTX) {
        if (fb->mode != FRESH || type || len != 1 || p[1] != 1 || remaining < 4 ||
            p[2] != VIRGL_CMD0(VIRGL_CCMD_SET_SUB_CTX, 0, 1) || p[3] != 1)
            return false;
        fb->mode = MESA_SUBCTX;
        return true;
    }
    if (fb->mode == SUBCTX_CLOSED)
        return false;
    if (fb->mode == FRESH)
        fb->mode = ROOT_ONLY;
    switch (op) {
    case VIRGL_CCMD_SET_SUB_CTX:
        return fb->mode == MESA_SUBCTX && !type && len == 1 && p[1] == 1;
    case VIRGL_CCMD_DESTROY_SUB_CTX:
        if (fb->mode != MESA_SUBCTX || type || len != 1 || p[1] != 1 || remaining != 2)
            return false;
        *fb = (struct framebuffer){.mode = SUBCTX_CLOSED};
        return true;
    case VIRGL_CCMD_NOP:
        return !type && !len;
    case VIRGL_CCMD_CREATE_OBJECT: {
        if (type != VIRGL_OBJECT_SURFACE || len != VIRGL_OBJ_SURFACE_SIZE)
            return false;
        const struct resource *r = find_resource(s, p[VIRGL_OBJ_SURFACE_RES_HANDLE]);
        if (!r || !r->id || r->fence || !p[VIRGL_OBJ_SURFACE_HANDLE] || p[VIRGL_OBJ_SURFACE_HANDLE] > INT32_MAX ||
            p[VIRGL_OBJ_SURFACE_FORMAT] != FORMAT || p[VIRGL_OBJ_SURFACE_TEXTURE_LEVEL] ||
            p[VIRGL_OBJ_SURFACE_TEXTURE_LAYERS] || find_surface(fb, p[VIRGL_OBJ_SURFACE_HANDLE]))
            return false;
        struct surface *slot = find_surface(fb, 0);
        if (!slot)
            return false;
        *slot = (struct surface){p[VIRGL_OBJ_SURFACE_HANDLE], p[VIRGL_OBJ_SURFACE_RES_HANDLE]};
        return true;
    }
    case VIRGL_CCMD_DESTROY_OBJECT: {
        if (type != VIRGL_OBJECT_SURFACE || len != 1 || !p[VIRGL_OBJ_DESTROY_HANDLE] ||
            p[VIRGL_OBJ_DESTROY_HANDLE] == fb->bound)
            return false;
        struct surface *surface = find_surface(fb, p[VIRGL_OBJ_DESTROY_HANDLE]);
        if (!surface)
            return false;
        *surface = (struct surface){0};
        return true;
    }
    case VIRGL_CCMD_SET_FRAMEBUFFER_STATE: {
        if (type || len < 2 || p[VIRGL_SET_FRAMEBUFFER_STATE_NR_ZSURF_HANDLE])
            return false;
        const uint32_t count = p[VIRGL_SET_FRAMEBUFFER_STATE_NR_CBUFS];
        if (count > 1 || len != VIRGL_SET_FRAMEBUFFER_STATE_SIZE(count))
            return false;
        const uint32_t surface = count ? p[VIRGL_SET_FRAMEBUFFER_STATE_CBUF_HANDLE(0)] : 0;
        if (count && (!surface || !find_surface(fb, surface)))
            return false;
        fb->bound = surface;
        return true;
    }
    case VIRGL_CCMD_CLEAR: {
        if (type || len != VIRGL_OBJ_CLEAR_SIZE || !fb->bound || !valid_clear(p))
            return false;
        const struct surface *surface = find_surface(fb, fb->bound);
        *work = resource_size(find_resource(s, surface->resource));
        return true;
    }
    case VIRGL_CCMD_RESOURCE_COPY_REGION: {
        if (type || len != VIRGL_CMD_RESOURCE_COPY_REGION_SIZE || p[VIRGL_CMD_RCR_DST_LEVEL] ||
            p[VIRGL_CMD_RCR_DST_Z] || p[VIRGL_CMD_RCR_SRC_LEVEL] || p[VIRGL_CMD_RCR_SRC_Z] ||
            p[VIRGL_CMD_RCR_SRC_D] != 1 || p[VIRGL_CMD_RCR_DST_RES_HANDLE] == p[VIRGL_CMD_RCR_SRC_RES_HANDLE])
            return false;
        const uint32_t w = p[VIRGL_CMD_RCR_SRC_W], h = p[VIRGL_CMD_RCR_SRC_H];
        if (!contains(find_resource(s, p[VIRGL_CMD_RCR_SRC_RES_HANDLE]),
                      p[VIRGL_CMD_RCR_SRC_X], p[VIRGL_CMD_RCR_SRC_Y], w, h) ||
            !contains(find_resource(s, p[VIRGL_CMD_RCR_DST_RES_HANDLE]),
                      p[VIRGL_CMD_RCR_DST_X], p[VIRGL_CMD_RCR_DST_Y], w, h))
            return false;
        *work = w * h * PIXEL_BYTES;
        return true;
    }
    default:
        return false;
    }
}

#include "mesa-retire.h"

static int submit(struct session *s, uint32_t length)
{
    if (!length || length > MAX_SUBMIT_WORDS)
        return finish(s, EXIT_PROTOCOL, "invalid SUBMIT_CMD length");
    _Alignas(8) uint32_t commands[MAX_SUBMIT_WORDS];
    int status = read_bytes(s, commands, length * sizeof(*commands), false);
    if (status)
        return status;

    if (s->readback_id && s->framebuffer.mode == MESA_SUBCTX && length == MESA_RETIRE_WORDS &&
        commands[2] == VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SHADER, 37))
        return retire_mesa(s, commands);
    s->readback_id = 0;
    /* Validate the entire batch against provisional state before entering the renderer. */
    struct framebuffer fb = s->framebuffer;
    uint32_t cursor = 0, count = 0, work_left = MAX_GPU_WORK_BYTES - s->work_bytes;
    while (cursor < length) {
        if (++count > MAX_INSTRUCTIONS)
            return finish(s, EXIT_PROTOCOL, "VirGL instruction count exceeded");
        const uint32_t len = commands[cursor] >> 16;
        if (len > length - cursor - 1)
            return finish(s, EXIT_PROTOCOL, "truncated VirGL instruction");
        uint32_t work = 0;
        if (!validate_instruction(s, &fb, &commands[cursor], len, length - cursor, &work))
            return finish(s, EXIT_PROTOCOL, "unsupported or invalid VirGL instruction");
        if (work > work_left)
            return finish(s, EXIT_PROTOCOL, "GPU work budget exceeded");
        work_left -= work;
        cursor += 1 + len;
    }
    status = poll_gpu(s, true, NULL);
    if (status)
        return status;
    if (virgl_renderer_submit_cmd(commands, CONTEXT_ID, (int)length))
        return finish(s, EXIT_RENDERER, "VirGL rejected the validated submission");
    s->framebuffer = fb;
    s->work_bytes = MAX_GPU_WORK_BYTES - work_left;
    return create_fence(s);
}

static int dispatch(struct session *s, uint32_t length)
{
    if (s->retiring)
        return finish(s, EXIT_PROTOCOL, "request after terminal Mesa cleanup");
    if (s->framebuffer.mode == SUBCTX_CLOSED && s->op != VCMD_RESOURCE_UNREF)
        return finish(s, EXIT_PROTOCOL, "request after subcontext destruction");
    if (s->op != VCMD_RESOURCE_BUSY_WAIT && s->op != VCMD_SUBMIT_CMD)
        s->readback_id = 0;
    if (!s->gl) {
        if (s->op != VCMD_CREATE_RENDERER)
            return finish(s, EXIT_PROTOCOL, "first request must be CREATE_RENDERER");
        return open_renderer(s, length);
    }
    uint32_t expected;
    switch (s->op) {
    case VCMD_PING_PROTOCOL_VERSION:
    case VCMD_GET_CAPS:
    case VCMD_GET_CAPS2:
        expected = 0;
        break;
    case VCMD_PROTOCOL_VERSION:
        expected = VCMD_PROTOCOL_VERSION_SIZE;
        break;
    case VCMD_RESOURCE_BUSY_WAIT:
        expected = VCMD_BUSY_WAIT_SIZE;
        break;
    case VCMD_RESOURCE_CREATE:
        expected = VCMD_RES_CREATE_SIZE;
        break;
    case VCMD_RESOURCE_UNREF:
        expected = VCMD_RES_UNREF_SIZE;
        break;
    case VCMD_TRANSFER_GET:
    case VCMD_TRANSFER_PUT:
        return transfer(s, length, s->op == VCMD_TRANSFER_PUT);
    case VCMD_SUBMIT_CMD:
        return submit(s, length);
    default:
        return finish(s, EXIT_PROTOCOL, "unsupported vtest opcode");
    }
    if (length != expected)
        return finish(s, EXIT_PROTOCOL, "invalid vtest request length");
    uint32_t p[VCMD_RES_CREATE_SIZE];
    int status = read_bytes(s, p, length * sizeof(*p), false);
    if (status)
        return status;
    switch (s->op) {
    case VCMD_PING_PROTOCOL_VERSION: {
        const uint32_t header[] = {0, VCMD_PING_PROTOCOL_VERSION};
        return write_bytes(s, header, sizeof(header));
    }
    case VCMD_GET_CAPS:
    case VCMD_GET_CAPS2:
        return send_caps(s, s->op == VCMD_GET_CAPS2);
    case VCMD_PROTOCOL_VERSION:
        return reply_word(s, 0);
    case VCMD_RESOURCE_CREATE:
        return resource_create(s, p);
    case VCMD_RESOURCE_UNREF:
        return resource_unref(s, p[VCMD_RES_UNREF_RES_HANDLE]);
    case VCMD_RESOURCE_BUSY_WAIT: {
        const uint32_t handle = p[VCMD_BUSY_WAIT_HANDLE], flags = p[VCMD_BUSY_WAIT_FLAGS];
        if ((handle && !find_resource(s, handle)) || (flags & ~VCMD_BUSY_WAIT_FLAG_WAIT))
            return finish(s, EXIT_PROTOCOL, "invalid busy-wait resource or flags");
        const struct resource *r = handle ? find_resource(s, handle) : NULL;
        if (r && r->fence && r->fence <= s->retired_fence)
            return reply_word(s, 0);
        uint32_t busy;
        status = poll_gpu(s, (flags & VCMD_BUSY_WAIT_FLAG_WAIT) != 0, &busy);
        return status ? status : reply_word(s, busy);
    }
    default:
        return finish(s, EXIT_PROTOCOL, "invalid vtest dispatch");
    }
}

static unsigned __stdcall render_thread(void *arg)
{
    struct session *s = arg;
    int status = 0;
    while (!status && !cancelled(s)) {
        next_frame(s);
        uint32_t header[VTEST_HDR_SIZE];
        s->op = 0;
        status = read_bytes(s, header, sizeof(header), true);
        if (status == SESSION_EOF) {
            status = s->gl ? poll_gpu(s, true, NULL) : 0;
            break;
        }
        if (status)
            break;
        s->op = header[VTEST_CMD_ID];
        if (++s->requests > MAX_REQUESTS) {
            status = finish(s, EXIT_PROTOCOL, "request count exceeded");
            break;
        }
        status = dispatch(s, header[VTEST_CMD_LEN]);
    }
    if (s->gl && chrix_virgl_wgl_close(s->gl) && !status)
        status = finish(s, EXIT_RENDERER, "VirGL cleanup failed");
    return cancelled(s) ? EXIT_TIMEOUT : (unsigned)status;
}

static int supervise(struct session *s)
{
    const ULONGLONG end = GetTickCount64() + SESSION_MS;
    next_frame(s);
    const uintptr_t native = _beginthreadex(NULL, 0, render_thread, s, 0, NULL);
    if (!native)
        return finish(s, EXIT_RENDERER, "could not start the WGL owner thread");
    HANDLE thread = (HANDLE)native;
    for (;;) {
        const DWORD result = WaitForSingleObject(thread, 100);
        if (result == WAIT_OBJECT_0) {
            DWORD code = EXIT_RENDERER;
            GetExitCodeThread(thread, &code);
            CloseHandle(thread);
            return (int)code;
        }
        const ULONGLONG now = GetTickCount64();
        const ULONGLONG deadline = (ULONGLONG)InterlockedCompareExchange64(&s->frame_deadline, 0, 0);
        if (result != WAIT_TIMEOUT || now >= end || now >= deadline)
            break;
    }

    fputs("chrix-virgl-vtest exit=75: frame or session deadline exceeded\n", stderr);
    InterlockedExchange(&s->cancelled, 1);
    const ULONGLONG until = GetTickCount64() + CANCEL_MS;
    do {
        CancelSynchronousIo(thread);
        if (WaitForSingleObject(thread, 100) == WAIT_OBJECT_0) {
            CloseHandle(thread);
            return EXIT_TIMEOUT;
        }
    } while (GetTickCount64() < until);

    /* A blocked graphics driver must not leave an unreachable local child running. */
    fputs("chrix-virgl-vtest exit=75: owner did not unwind after cancellation\n", stderr);
    TerminateProcess(GetCurrentProcess(), EXIT_TIMEOUT);
    ExitProcess(EXIT_TIMEOUT);
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "--stdio") != 0) {
        fputs("usage: chrix-virgl-vtest.exe --stdio (trusted local binary pipes)\n", stderr);
        return EXIT_USAGE;
    }
    struct session s = {.in = GetStdHandle(STD_INPUT_HANDLE), .out = GetStdHandle(STD_OUTPUT_HANDLE)};
    if (GetFileType(s.in) != FILE_TYPE_PIPE || GetFileType(s.out) != FILE_TYPE_PIPE ||
        s.in == s.out || s.out == GetStdHandle(STD_ERROR_HANDLE)) {
        fputs("chrix-virgl-vtest requires separate inherited stdin/stdout pipes and stderr\n", stderr);
        return EXIT_USAGE;
    }
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32))
        return finish(&s, EXIT_RENDERER, "could not set process DLL search directories");
    return supervise(&s);
}
