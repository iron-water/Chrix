/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Live PulseAudio regression: exercises the relay's dlopen(libpulse-simple) backend
 * against a real PulseAudio server (null sinks in the WSL test runtime dir).
 * Run with PULSE_SERVER pointing at the private server and a null sink as default. */
#define CHRIX_AUDIO_UNIT
#include "../../../native/g3/guest/chrix-audio.c"
#include <assert.h>
#include <math.h>

static int loud_samples(const int16_t *p, size_t n)
{
    int c = 0;
    for (size_t i = 0; i < n; i++)
        if (p[i] > 800 || p[i] < -800) c++;
    return c;
}

static void make_tone(int16_t *dst, size_t frames)
{
    for (size_t i = 0; i < frames; i++) {
        int16_t v = (int16_t)(12000.0 * sin(2.0 * 3.14159265358979 * 440.0 * (double)i / 48000.0));
        dst[2 * i] = v;
        dst[2 * i + 1] = v;
    }
}

static int play_and_capture(const char *play_device, const char *record_device, const char *label)
{
    size_t frames = 4800; /* 100 ms at 48 kHz stereo */
    int16_t *tone = malloc(frames * 2 * sizeof(int16_t));
    int16_t *buf = malloc(frames * 2 * sizeof(int16_t));
    assert(tone && buf);
    make_tone(tone, frames);
    struct pcm_sink sink;
    struct pcm_source src;
    if (sink_open(&sink, play_device, 48000, 2) != 0) { printf("FAIL %s: sink_open(%s)\n", label, play_device ? play_device : "default"); return 1; }
    if (source_open(&src, record_device, 48000, 2) != 0) { printf("FAIL %s: source_open(%s)\n", label, record_device); return 1; }
    for (int i = 0; i < 4; i++) assert(sink_write(&sink, tone, frames * 4) == 0);
    int found = 0;
    for (int i = 0; i < 14 && !found; i++) {
        if (source_read(&src, buf, frames * 4) != (ssize_t)(frames * 4)) { printf("FAIL %s: source_read\n", label); return 1; }
        if (loud_samples(buf, frames * 2) > (int)frames) found = 1;
    }
    source_close(&src);
    sink_close(&sink);
    free(tone);
    free(buf);
    printf("%s %s: %s\n", found ? "PASS" : "FAIL", label, found ? "tone captured from monitor" : "tone missing");
    return found ? 0 : 1;
}

int main(void)
{
    if (!backend_load()) {
        puts("FAIL: libpulse-simple.so.0 could not be dlopen'd (install pulseaudio or pipewire-pulse)");
        return 1;
    }
    puts("libpulse-simple.so.0 loaded via dlopen");
    int rc = 0;
    rc |= play_and_capture(NULL, "@DEFAULT_MONITOR@", "default sink -> default monitor");
    rc |= play_and_capture("chrix_mic", "chrix_mic.monitor", "chrix_mic sink -> its monitor");
    if (rc == 0) puts("ALL PASS");
    return rc;
}
