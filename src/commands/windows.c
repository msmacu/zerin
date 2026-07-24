#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
    int    count;
} win_enum_ctx_t;

static void json_escape(char *dst, size_t dst_len, const char *src) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 6 < dst_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"')       { dst[j++] = '\\'; dst[j++] = '"'; }
        else if (c == '\\') { dst[j++] = '\\'; dst[j++] = '\\'; }
        else if (c == '\n') { dst[j++] = '\\'; dst[j++] = 'n'; }
        else if (c == '\r') { dst[j++] = '\\'; dst[j++] = 'r'; }
        else if (c == '\t') { dst[j++] = '\\'; dst[j++] = 't'; }
        else if (c < 0x20)  { j += snprintf(dst + j, dst_len - j, "\\u%04x", c); }
        else                { dst[j++] = c; }
    }
    dst[j] = '\0';
}

static BOOL CALLBACK enum_windows_cb(HWND hwnd, LPARAM lParam) {
    win_enum_ctx_t *ctx = (win_enum_ctx_t *)lParam;

    if (!IsWindowVisible(hwnd)) return TRUE;

    // Get window title (wide → UTF-8)
    WCHAR title_w[512] = {0};
    GetWindowTextW(hwnd, title_w, 512);
    char title[1024] = {0};
    WideCharToMultiByte(CP_UTF8, 0, title_w, -1, title, sizeof(title), NULL, NULL);

    // Skip empty titles
    if (title[0] == '\0') return TRUE;

    // Get class name
    WCHAR class_w[256] = {0};
    GetClassNameW(hwnd, class_w, 256);
    char classname[512] = {0};
    WideCharToMultiByte(CP_UTF8, 0, class_w, -1, classname, sizeof(classname), NULL, NULL);

    // Get PID
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);

    // Escape strings for JSON
    char title_esc[2048] = {0};
    char class_esc[1024] = {0};
    json_escape(title_esc, sizeof(title_esc), title);
    json_escape(class_esc, sizeof(class_esc), classname);

    // Format entry
    char entry[4096];
    int entry_len = snprintf(entry, sizeof(entry),
        "%s{\"hwnd\":%llu,\"title\":\"%s\",\"pid\":%lu,\"class\":\"%s\"}",
        ctx->count > 0 ? "," : "",
        (unsigned long long)(uintptr_t)hwnd, title_esc, (unsigned long)pid, class_esc);

    // Grow buffer if needed
    while (ctx->len + (size_t)entry_len + 2 >= ctx->cap) {
        ctx->cap *= 2;
        char *new_buf = (char *)realloc(ctx->buf, ctx->cap);
        if (!new_buf) return FALSE;
        ctx->buf = new_buf;
    }

    memcpy(ctx->buf + ctx->len, entry, entry_len);
    ctx->len += entry_len;
    ctx->count++;

    return TRUE;
}

int cmd_windows(const task_t *task, task_result_t *result, char *cwd) {
    (void)task; (void)cwd;

    win_enum_ctx_t ctx;
    ctx.cap = 8192;
    ctx.len = 0;
    ctx.count = 0;
    ctx.buf = (char *)malloc(ctx.cap);
    if (!ctx.buf) return -1;

    // Opening bracket
    ctx.buf[ctx.len++] = '[';

    EnumWindows(enum_windows_cb, (LPARAM)&ctx);

    // Closing bracket
    if (ctx.len + 2 >= ctx.cap) {
        ctx.cap += 16;
        char *new_buf = (char *)realloc(ctx.buf, ctx.cap);
        if (!new_buf) { free(ctx.buf); return -1; }
        ctx.buf = new_buf;
    }
    ctx.buf[ctx.len++] = ']';
    ctx.buf[ctx.len] = '\0';

    result->success = true;
    result->output = ctx.buf;
    return 0;
}
