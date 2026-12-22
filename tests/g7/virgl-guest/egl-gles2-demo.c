// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * egl-gles2-demo — guest EGL/GLES2 smoke for the Chrix virpipe (vtest) path.
 *
 * Self-contained: no EGL/GLES headers and no build-time link against Mesa. The
 * libraries are dlopen'ed at runtime (libEGL.so.1 + libGLESv2.so.2) so the same
 * binary runs against a guest Mesa install or an extracted private package tree.
 *
 * What it does:
 *   - opens an EGL surfaceless display, binds OpenGL ES 2 and makes a context;
 *   - prints EGL/GL vendor, renderer and version strings and classifies the
 *     renderer (software llvmpipe/softpipe/swrast vs virpipe vtest client vs other);
 *   - creates a 16x16 RGBA8 framebuffer, glClearColor(0.25, 0.5, 0.75, 1.0),
 *     glClear, glFinish, glReadPixels and checks every pixel;
 *   - exits 0 only when the expected pixels came back.
 *
 * Usage: egl-gles2-demo [--require-software] [--expect-renderer SUBSTR]
 *   --require-software      fail unless the renderer class is software:* (llvmpipe,
 *                           softpipe or swrast)
 *   --expect-renderer S     fail unless GL_RENDERER contains S
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLContext;
typedef void *EGLSurface;
typedef int32_t EGLint;
typedef uint32_t EGLBoolean;
typedef uint32_t EGLenum;

typedef unsigned int GLenum;
typedef unsigned int GLuint;
typedef int GLint;
typedef int GLsizei;
typedef unsigned char GLubyte;

#define EGL_PLATFORM_SURFACELESS_MESA 0x31DD
#define EGL_NONE 0x3038
#define EGL_OPENGL_ES_API 0x30A0
#define EGL_OPENGL_ES2_BIT 0x0004
#define EGL_RENDERABLE_TYPE 0x3040
#define EGL_SURFACE_TYPE 0x3033
#define EGL_PBUFFER_BIT 0x0001
#define EGL_RED_SIZE 0x3024
#define EGL_GREEN_SIZE 0x3023
#define EGL_BLUE_SIZE 0x3022
#define EGL_ALPHA_SIZE 0x3021
#define EGL_CONTEXT_CLIENT_VERSION 0x3098
#define EGL_VENDOR 0x3053
#define EGL_VERSION 0x3054
#define EGL_CLIENT_APIS 0x308D

#define GL_COLOR_BUFFER_BIT 0x00004000
#define GL_RGBA 0x1908
#define GL_UNSIGNED_BYTE 0x1401
#define GL_VENDOR 0x1F00
#define GL_RENDERER 0x1F01
#define GL_VERSION 0x1F02
#define GL_FRAMEBUFFER 0x8D40
#define GL_RENDERBUFFER 0x8D41
#define GL_COLOR_ATTACHMENT0 0x8CE0
#define GL_RGBA8 0x8058
#define GL_FRAMEBUFFER_COMPLETE 0x8CD5
#define GL_NO_ERROR 0

#define DEMO_SIZE 16

static EGLDisplay (*p_eglGetPlatformDisplayEXT)(EGLenum, void *, const EGLint *);
static EGLDisplay (*p_eglGetDisplay)(void *);
static EGLBoolean (*p_eglInitialize)(EGLDisplay, EGLint *, EGLint *);
static EGLBoolean (*p_eglBindAPI)(EGLenum);
static EGLBoolean (*p_eglChooseConfig)(EGLDisplay, const EGLint *, EGLConfig *, EGLint, EGLint *);
static EGLContext (*p_eglCreateContext)(EGLDisplay, EGLConfig, EGLContext, const EGLint *);
static EGLBoolean (*p_eglMakeCurrent)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
static EGLint (*p_eglGetError)(void);
static const char *(*p_eglQueryString)(EGLDisplay, EGLint);
static EGLBoolean (*p_eglDestroyContext)(EGLDisplay, EGLContext);
static EGLBoolean (*p_eglTerminate)(EGLDisplay);

static const GLubyte *(*p_glGetString)(GLenum);
static void (*p_glViewport)(GLint, GLint, GLsizei, GLsizei);
static void (*p_glClearColor)(float, float, float, float);
static void (*p_glClear)(GLenum);
static void (*p_glFinish)(void);
static void (*p_glReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void *);
static GLenum (*p_glGetError)(void);
static void (*p_glGenFramebuffers)(GLsizei, GLuint *);
static void (*p_glBindFramebuffer)(GLenum, GLuint);
static void (*p_glGenRenderbuffers)(GLsizei, GLuint *);
static void (*p_glBindRenderbuffer)(GLenum, GLuint);
static void (*p_glRenderbufferStorage)(GLenum, GLenum, GLsizei, GLsizei);
static void (*p_glFramebufferRenderbuffer)(GLenum, GLenum, GLenum, GLuint);
static GLenum (*p_glCheckFramebufferStatus)(GLenum);

static void *must_sym(void *lib, const char *name)
{
    void *sym = dlsym(lib, name);
    if (!sym) {
        fprintf(stderr, "egl-gles2-demo: missing symbol %s: %s\n", name, dlerror());
        exit(3);
    }
    return sym;
}

static const char *classify_renderer(const char *renderer)
{
    if (strstr(renderer, "llvmpipe")) return "software:llvmpipe";
    if (strstr(renderer, "softpipe")) return "software:softpipe";
    if (strstr(renderer, "swrast")) return "software:swrast";
    if (strstr(renderer, "virpipe")) return "vtest:virpipe";
    if (strstr(renderer, "zink")) return "zink";
    return "other";
}

int main(int argc, char **argv)
{
    int require_software = 0;
    const char *expect_renderer = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--require-software")) require_software = 1;
        else if (!strcmp(argv[i], "--expect-renderer") && i + 1 < argc) expect_renderer = argv[++i];
        else {
            fprintf(stderr, "usage: egl-gles2-demo [--require-software] [--expect-renderer SUBSTR]\n");
            return 2;
        }
    }
    void *egl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_GLOBAL);
    if (!egl) { fprintf(stderr, "egl-gles2-demo: dlopen libEGL.so.1: %s\n", dlerror()); return 3; }
    void *gles = dlopen("libGLESv2.so.2", RTLD_NOW | RTLD_GLOBAL);
    if (!gles) { fprintf(stderr, "egl-gles2-demo: dlopen libGLESv2.so.2: %s\n", dlerror()); return 3; }
    p_eglGetPlatformDisplayEXT = (void *)dlsym(egl, "eglGetPlatformDisplayEXT");
    p_eglGetDisplay = (void *)must_sym(egl, "eglGetDisplay");
    p_eglInitialize = (void *)must_sym(egl, "eglInitialize");
    p_eglBindAPI = (void *)must_sym(egl, "eglBindAPI");
    p_eglChooseConfig = (void *)must_sym(egl, "eglChooseConfig");
    p_eglCreateContext = (void *)must_sym(egl, "eglCreateContext");
    p_eglMakeCurrent = (void *)must_sym(egl, "eglMakeCurrent");
    p_eglGetError = (void *)must_sym(egl, "eglGetError");
    p_eglQueryString = (void *)must_sym(egl, "eglQueryString");
    p_eglDestroyContext = (void *)must_sym(egl, "eglDestroyContext");
    p_eglTerminate = (void *)must_sym(egl, "eglTerminate");

    p_glGetString = (void *)must_sym(gles, "glGetString");
    p_glViewport = (void *)must_sym(gles, "glViewport");
    p_glClearColor = (void *)must_sym(gles, "glClearColor");
    p_glClear = (void *)must_sym(gles, "glClear");
    p_glFinish = (void *)must_sym(gles, "glFinish");
    p_glReadPixels = (void *)must_sym(gles, "glReadPixels");
    p_glGetError = (void *)must_sym(gles, "glGetError");
    p_glGenFramebuffers = (void *)must_sym(gles, "glGenFramebuffers");
    p_glBindFramebuffer = (void *)must_sym(gles, "glBindFramebuffer");
    p_glGenRenderbuffers = (void *)must_sym(gles, "glGenRenderbuffers");
    p_glBindRenderbuffer = (void *)must_sym(gles, "glBindRenderbuffer");
    p_glRenderbufferStorage = (void *)must_sym(gles, "glRenderbufferStorage");
    p_glFramebufferRenderbuffer = (void *)must_sym(gles, "glFramebufferRenderbuffer");
    p_glCheckFramebufferStatus = (void *)must_sym(gles, "glCheckFramebufferStatus");

    /* Prefer the explicit surfaceless platform so no display server or DRM device is needed. */
    EGLDisplay dpy = NULL;
    if (p_eglGetPlatformDisplayEXT)
        dpy = p_eglGetPlatformDisplayEXT(EGL_PLATFORM_SURFACELESS_MESA, NULL, NULL);
    if (!dpy) {
        if (!getenv("EGL_PLATFORM")) setenv("EGL_PLATFORM", "surfaceless", 0);
        dpy = p_eglGetDisplay(NULL);
    }
    if (!dpy || dpy == (EGLDisplay)-1) {
        fprintf(stderr, "egl-gles2-demo: eglGetDisplay failed (0x%x)\n", p_eglGetError());
        return 4;
    }
    EGLint major = 0, minor = 0;
    if (!p_eglInitialize(dpy, &major, &minor)) {
        fprintf(stderr, "egl-gles2-demo: eglInitialize failed (0x%x)\n", p_eglGetError());
        return 4;
    }
    printf("EGL_VERSION: %d.%d\n", major, minor);
    const char *egl_vendor = p_eglQueryString(dpy, EGL_VENDOR);
    const char *egl_version = p_eglQueryString(dpy, EGL_VERSION);
    const char *egl_apis = p_eglQueryString(dpy, EGL_CLIENT_APIS);
    printf("EGL_VENDOR: %s\n", egl_vendor ? egl_vendor : "(null)");
    printf("EGL_IMPL_VERSION: %s\n", egl_version ? egl_version : "(null)");
    printf("EGL_CLIENT_APIS: %s\n", egl_apis ? egl_apis : "(null)");

    if (!p_eglBindAPI(EGL_OPENGL_ES_API)) {
        fprintf(stderr, "egl-gles2-demo: eglBindAPI(OpenGL ES) failed (0x%x)\n", p_eglGetError());
        return 5;
    }
    EGLint cfg_attr[] = {
        EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
        EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
        EGL_NONE
    };
    EGLConfig cfg = NULL;
    EGLint ncfg = 0;
    if (!p_eglChooseConfig(dpy, cfg_attr, &cfg, 1, &ncfg) || ncfg < 1) {
        EGLint relaxed[] = { EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT, EGL_NONE };
        if (!p_eglChooseConfig(dpy, relaxed, &cfg, 1, &ncfg) || ncfg < 1) {
            EGLint any[] = { EGL_NONE };
            if (!p_eglChooseConfig(dpy, any, &cfg, 1, &ncfg) || ncfg < 1) {
                fprintf(stderr, "egl-gles2-demo: eglChooseConfig found no config (0x%x)\n", p_eglGetError());
                return 5;
            }
        }
    }
    EGLint ctx_attr[] = { EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE };
    EGLContext ctx = p_eglCreateContext(dpy, cfg, NULL, ctx_attr);
    if (!ctx) {
        fprintf(stderr, "egl-gles2-demo: eglCreateContext failed (0x%x)\n", p_eglGetError());
        return 5;
    }
    if (!p_eglMakeCurrent(dpy, NULL, NULL, ctx)) {
        fprintf(stderr, "egl-gles2-demo: eglMakeCurrent(surfaceless) failed (0x%x)\n", p_eglGetError());
        return 5;
    }

    const char *gl_vendor = (const char *)p_glGetString(GL_VENDOR);
    const char *gl_renderer = (const char *)p_glGetString(GL_RENDERER);
    const char *gl_version = (const char *)p_glGetString(GL_VERSION);
    if (!gl_vendor || !gl_renderer || !gl_version) {
        fprintf(stderr, "egl-gles2-demo: glGetString returned null (gl error 0x%x)\n", p_glGetError());
        return 6;
    }
    const char *klass = classify_renderer(gl_renderer);
    printf("GL_VENDOR: %s\n", gl_vendor);
    printf("GL_RENDERER: %s\n", gl_renderer);
    printf("GL_VERSION: %s\n", gl_version);
    printf("RENDERER_CLASS: %s\n", klass);

    GLuint fbo = 0, rb = 0;
    p_glGenFramebuffers(1, &fbo);
    p_glBindFramebuffer(GL_FRAMEBUFFER, fbo);
    p_glGenRenderbuffers(1, &rb);
    p_glBindRenderbuffer(GL_RENDERBUFFER, rb);
    p_glRenderbufferStorage(GL_RENDERBUFFER, GL_RGBA8, DEMO_SIZE, DEMO_SIZE);
    p_glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, rb);
    GLenum st = p_glCheckFramebufferStatus(GL_FRAMEBUFFER);
    if (st != GL_FRAMEBUFFER_COMPLETE) {
        fprintf(stderr, "egl-gles2-demo: framebuffer incomplete (0x%x)\n", st);
        return 6;
    }
    p_glViewport(0, 0, DEMO_SIZE, DEMO_SIZE);
    p_glClearColor(0.25f, 0.5f, 0.75f, 1.0f);
    p_glClear(GL_COLOR_BUFFER_BIT);
    p_glFinish();
    unsigned char px[DEMO_SIZE * DEMO_SIZE * 4];
    memset(px, 0, sizeof px);
    p_glReadPixels(0, 0, DEMO_SIZE, DEMO_SIZE, GL_RGBA, GL_UNSIGNED_BYTE, px);
    GLenum glerr = p_glGetError();
    if (glerr != GL_NO_ERROR) {
        fprintf(stderr, "egl-gles2-demo: GL error 0x%x after glReadPixels\n", glerr);
        return 6;
    }
    /* 0.25/0.5/0.75/1.0 in UNORM8 is 64/128/191/255 with rounding freedom of one. */
    const int want[4] = { 64, 128, 191, 255 };
    int bad = 0, r0 = px[0], g0 = px[1], b0 = px[2], a0 = px[3];
    for (int i = 0; i < DEMO_SIZE * DEMO_SIZE; i++) {
        for (int c = 0; c < 4; c++) {
            int d = (int)px[i * 4 + c] - want[c];
            if (d < -2 || d > 2) bad++;
        }
    }
    printf("READBACK: %dx%d rgba8 = (%d,%d,%d,%d) mismatches=%d\n", DEMO_SIZE, DEMO_SIZE, r0, g0, b0, a0, bad);
    if (bad != 0) {
        fprintf(stderr, "egl-gles2-demo: glReadPixels mismatch on %d channel samples\n", bad);
        return 7;
    }
    int rc = 0;
    if (expect_renderer && !strstr(gl_renderer, expect_renderer)) {
        fprintf(stderr, "egl-gles2-demo: GL_RENDERER '%s' does not contain '%s'\n", gl_renderer, expect_renderer);
        rc = 8;
    }
    if (require_software && strncmp(klass, "software:", 9) != 0) {
        fprintf(stderr, "egl-gles2-demo: renderer class %s is not a software LLVM/softpipe/swrast renderer\n", klass);
        rc = 8;
    }
    if (rc == 0)
        printf("PASS egl-gles2-demo: glClear + glReadPixels verified, renderer_class=%s\n", klass);

    p_eglMakeCurrent(dpy, NULL, NULL, NULL);
    p_eglDestroyContext(dpy, ctx);
    p_eglTerminate(dpy);
    return rc;
}
