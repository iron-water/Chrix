/* SPDX-License-Identifier: MIT */
#ifndef CHRIX_VIRGL_WGL_H
#define CHRIX_VIRGL_WGL_H

#include <stdint.h>

#if defined(CHRIX_VIRGL_WGL_BUILD)
#define CHRIX_VIRGL_API __declspec(dllexport)
#else
#define CHRIX_VIRGL_API __declspec(dllimport)
#endif

#ifdef __cplusplus
extern "C" {
#endif

struct chrix_virgl_wgl;

struct chrix_virgl_gl_info {
    uint32_t pixel_format_flags;
    char vendor[128];
    char renderer[256];
    char version[128];
};

enum chrix_virgl_status {
    CHRIX_VIRGL_OK = 0,
    CHRIX_VIRGL_INVALID = 1,
    CHRIX_VIRGL_BUSY = 2,
    CHRIX_VIRGL_WINDOW = 3,
    CHRIX_VIRGL_CONTEXT = 4,
    CHRIX_VIRGL_RENDERER = 5,
    CHRIX_VIRGL_WRONG_THREAD = 6,
    CHRIX_VIRGL_NO_MEMORY = 7
};

/* One owner thread and one renderer session per process. Call the upstream
 * virgl_renderer_* APIs on this thread between open and close. A thread
 * opening a session must have no current GL context. */
CHRIX_VIRGL_API int chrix_virgl_wgl_open(struct chrix_virgl_wgl **session,
                                      struct chrix_virgl_gl_info *info);
CHRIX_VIRGL_API int chrix_virgl_wgl_poll(struct chrix_virgl_wgl *session,
                                      uint32_t *last_fence);
CHRIX_VIRGL_API int chrix_virgl_wgl_close(struct chrix_virgl_wgl *session);

#ifdef __cplusplus
}
#endif
#endif
