/* SPDX-License-Identifier: MIT */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <epoxy/gl.h>
#include <epoxy/wgl.h>
#include <virgl/virglrenderer.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#include "chrix-virgl-wgl.h"

static const wchar_t window_class[] = L"ChrixVirGLWglLocalRenderer";
static volatile LONG active_session;

struct chrix_virgl_wgl {
    DWORD owner;
    HINSTANCE instance;
    ATOM window_class;
    HWND window;
    HDC dc;
    HGLRC bootstrap;
    HGLRC share;
    PFNWGLCREATECONTEXTATTRIBSARBPROC create_attribs;
    DWORD context_error;
    uint32_t last_fence;
};

static virgl_renderer_gl_context create_context(void *cookie, int scanout,
                                               struct virgl_renderer_gl_ctx_param *param)
{
    struct chrix_virgl_wgl *s = cookie;
    if (scanout != 0 || (param->shared && !s->share))
        return NULL;

    int attributes[] = {
        WGL_CONTEXT_MAJOR_VERSION_ARB, param->major_ver,
        WGL_CONTEXT_MINOR_VERSION_ARB, param->minor_ver,
        0, 0, 0
    };
    if (param->major_ver > 3 || (param->major_ver == 3 && param->minor_ver >= 2)) {
        attributes[4] = WGL_CONTEXT_PROFILE_MASK_ARB;
        attributes[5] = param->compat_ctx ? WGL_CONTEXT_COMPATIBILITY_PROFILE_BIT_ARB
                                         : WGL_CONTEXT_CORE_PROFILE_BIT_ARB;
    }

    HGLRC ctx = s->create_attribs(s->dc, param->shared ? s->share : NULL, attributes);
    if (!ctx)
        s->context_error = GetLastError();
    else if (!param->shared)
        s->share = ctx;
    return ctx;
}

static void destroy_context(void *cookie, virgl_renderer_gl_context context)
{
    struct chrix_virgl_wgl *s = cookie;
    HGLRC ctx = context;
    if (wglGetCurrentContext() == ctx && !wglMakeCurrent(s->dc, s->bootstrap))
        s->context_error = GetLastError();
    if (!wglDeleteContext(ctx))
        s->context_error = GetLastError();
    if (s->share == ctx)
        s->share = NULL;
}

static int make_current(void *cookie, int scanout, virgl_renderer_gl_context context)
{
    struct chrix_virgl_wgl *s = cookie;
    if (scanout != 0)
        return -EINVAL;
    if (wglMakeCurrent(context ? s->dc : NULL, context))
        return 0;
    s->context_error = GetLastError();
    return -EIO;
}

static void retire_fence(void *cookie, uint32_t fence)
{
    struct chrix_virgl_wgl *s = cookie;
    s->last_fence = fence;
}

static struct virgl_renderer_callbacks callbacks = {
    .version = VIRGL_RENDERER_CALLBACKS_VERSION,
    .write_fence = retire_fence,
    .create_gl_context = create_context,
    .destroy_gl_context = destroy_context,
    .make_current = make_current
};

static void free_window(struct chrix_virgl_wgl *s)
{
    if (s->bootstrap) {
        if (wglGetCurrentDC() == s->dc)
            wglMakeCurrent(NULL, NULL);
        wglDeleteContext(s->bootstrap);
    }
    if (s->dc)
        ReleaseDC(s->window, s->dc);
    if (s->window)
        DestroyWindow(s->window);
    if (s->window_class)
        UnregisterClassW(window_class, s->instance);
    free(s);
    InterlockedExchange(&active_session, 0);
}

int chrix_virgl_wgl_open(struct chrix_virgl_wgl **session, struct chrix_virgl_gl_info *info)
{
    if (!session || !info)
        return CHRIX_VIRGL_INVALID;
    *session = NULL;
    *info = (struct chrix_virgl_gl_info){0};
    if (wglGetCurrentContext() || InterlockedCompareExchange(&active_session, 1, 0) != 0)
        return CHRIX_VIRGL_BUSY;

    struct chrix_virgl_wgl *s = calloc(1, sizeof(*s));
    if (!s) {
        InterlockedExchange(&active_session, 0);
        return CHRIX_VIRGL_NO_MEMORY;
    }
    s->owner = GetCurrentThreadId();
    s->instance = GetModuleHandleW(NULL);
    WNDCLASSW wc = {
        .style = CS_OWNDC,
        .lpfnWndProc = DefWindowProcW,
        .hInstance = s->instance,
        .lpszClassName = window_class
    };
    int status = CHRIX_VIRGL_WINDOW;
    DWORD error;
    s->window_class = RegisterClassW(&wc);
    if (!s->window_class)
        goto fail;
    s->window = CreateWindowExW(0, window_class, L"", WS_POPUP, 0, 0, 32, 32,
                                NULL, NULL, s->instance, NULL);
    if (!s->window)
        goto fail;
    s->dc = GetDC(s->window);
    if (!s->dc)
        goto fail;
    PIXELFORMATDESCRIPTOR request = {
        .nSize = sizeof(request), .nVersion = 1,
        .dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
        .iPixelType = PFD_TYPE_RGBA, .cColorBits = 24, .cAlphaBits = 8,
        .iLayerType = PFD_MAIN_PLANE
    };
    PIXELFORMATDESCRIPTOR format;
    int index = ChoosePixelFormat(s->dc, &request);
    if (!index || !DescribePixelFormat(s->dc, index, sizeof(format), &format) ||
        !SetPixelFormat(s->dc, index, &format))
        goto fail;
    info->pixel_format_flags = format.dwFlags;

    status = CHRIX_VIRGL_CONTEXT;
    s->bootstrap = wglCreateContext(s->dc);
    if (!s->bootstrap || !wglMakeCurrent(s->dc, s->bootstrap))
        goto fail;
    PROC proc = wglGetProcAddress("wglCreateContextAttribsARB");
    intptr_t value = (intptr_t)proc;
    if (value == 0 || value == 1 || value == 2 || value == 3 || value == -1) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        goto fail;
    }
    s->create_attribs = (PFNWGLCREATECONTEXTATTRIBSARBPROC)proc;

    status = CHRIX_VIRGL_RENDERER;
    /* Flags zero select the supplied WGL callbacks and owner-thread fencing. */
    if (virgl_renderer_init(s, 0, &callbacks) != 0)
        goto fail;
    virgl_renderer_force_ctx_0();
    const GLubyte *vendor = glGetString(GL_VENDOR);
    const GLubyte *renderer = glGetString(GL_RENDERER);
    const GLubyte *version = glGetString(GL_VERSION);
    if (!vendor || !renderer || !version) {
        virgl_renderer_cleanup(s);
        SetLastError(ERROR_INVALID_STATE);
        goto fail;
    }
    snprintf(info->vendor, sizeof(info->vendor), "%s", (const char *)vendor);
    snprintf(info->renderer, sizeof(info->renderer), "%s", (const char *)renderer);
    snprintf(info->version, sizeof(info->version), "%s", (const char *)version);
    *session = s;
    return CHRIX_VIRGL_OK;

fail:
    error = s->context_error ? s->context_error : GetLastError();
    free_window(s);
    SetLastError(error);
    return status;
}

int chrix_virgl_wgl_poll(struct chrix_virgl_wgl *session, uint32_t *last_fence)
{
    if (!session || !last_fence)
        return CHRIX_VIRGL_INVALID;
    if (session->owner != GetCurrentThreadId())
        return CHRIX_VIRGL_WRONG_THREAD;
    virgl_renderer_poll();
    *last_fence = session->last_fence;
    return CHRIX_VIRGL_OK;
}

int chrix_virgl_wgl_close(struct chrix_virgl_wgl *session)
{
    if (!session)
        return CHRIX_VIRGL_INVALID;
    if (session->owner != GetCurrentThreadId())
        return CHRIX_VIRGL_WRONG_THREAD;
    virgl_renderer_cleanup(session);
    free_window(session);
    return CHRIX_VIRGL_OK;
}
