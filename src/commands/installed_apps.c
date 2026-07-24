#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// Escape a UTF-8 string for safe JSON embedding.
static void json_escape_str(char *dst, size_t dst_len, const char *src) {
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

// Convert a wide string to UTF-8.  Returns a malloc'd buffer or NULL.
static char *wide_to_utf8(const wchar_t *wide) {
    if (!wide || !wide[0]) {
        char *e = (char *)malloc(1);
        if (e) e[0] = '\0';
        return e;
    }
    int len = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (len <= 0) return NULL;
    char *buf = (char *)malloc((size_t)len);
    if (!buf) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, buf, len, NULL, NULL);
    return buf;
}

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int count;
} app_ctx_t;

static void ensure_cap(app_ctx_t *ctx, size_t needed) {
    while (ctx->len + needed >= ctx->cap) {
        ctx->cap *= 2;
        char *new_buf = (char *)realloc(ctx->buf, ctx->cap);
        if (!new_buf) return;
        ctx->buf = new_buf;
    }
}

static void enum_uninstall_key(app_ctx_t *ctx, HKEY root, const wchar_t *subkey) {
    HKEY hKey;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &hKey) != ERROR_SUCCESS)
        return;

    wchar_t keyName[256];
    DWORD keyNameLen;
    DWORD index = 0;

    while (1) {
        keyNameLen = 256;
        if (RegEnumKeyExW(hKey, index++, keyName, &keyNameLen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;

        HKEY hSubKey;
        if (RegOpenKeyExW(hKey, keyName, 0, KEY_READ, &hSubKey) != ERROR_SUCCESS)
            continue;

        wchar_t displayName[512] = {0};
        wchar_t displayVersion[128] = {0};
        wchar_t publisher[256] = {0};
        wchar_t installDate[32] = {0};

        DWORD size = sizeof(displayName);
        RegQueryValueExW(hSubKey, L"DisplayName", NULL, NULL, (LPBYTE)displayName, &size);

        if (displayName[0] == L'\0') {
            RegCloseKey(hSubKey);
            continue;
        }

        size = sizeof(displayVersion);
        RegQueryValueExW(hSubKey, L"DisplayVersion", NULL, NULL, (LPBYTE)displayVersion, &size);

        size = sizeof(publisher);
        RegQueryValueExW(hSubKey, L"Publisher", NULL, NULL, (LPBYTE)publisher, &size);

        size = sizeof(installDate);
        RegQueryValueExW(hSubKey, L"InstallDate", NULL, NULL, (LPBYTE)installDate, &size);

        RegCloseKey(hSubKey);

        // Convert to UTF-8
        char *name_u8 = wide_to_utf8(displayName);
        char *ver_u8  = wide_to_utf8(displayVersion);
        char *pub_u8  = wide_to_utf8(publisher);
        char *date_u8 = wide_to_utf8(installDate);

        if (!name_u8) { free(ver_u8); free(pub_u8); free(date_u8); continue; }

        // JSON-escape the UTF-8 strings
        size_t ne_sz = strlen(name_u8) * 2 + 4;
        size_t ve_sz = (ver_u8 ? strlen(ver_u8) * 2 : 0) + 4;
        size_t pe_sz = (pub_u8 ? strlen(pub_u8) * 2 : 0) + 4;
        size_t de_sz = (date_u8 ? strlen(date_u8) * 2 : 0) + 4;
        char *name_esc = (char *)malloc(ne_sz);
        char *ver_esc  = (char *)malloc(ve_sz);
        char *pub_esc  = (char *)malloc(pe_sz);
        char *date_esc = (char *)malloc(de_sz);

        if (name_esc) json_escape_str(name_esc, ne_sz, name_u8);
        if (ver_esc)  json_escape_str(ver_esc,  ve_sz, ver_u8  ? ver_u8  : "");
        if (pub_esc)  json_escape_str(pub_esc,  pe_sz, pub_u8  ? pub_u8  : "");
        if (date_esc) json_escape_str(date_esc, de_sz, date_u8 ? date_u8 : "");

        char entry[2048];
        int entry_len = snprintf(entry, sizeof(entry),
            "%s{\"name\":\"%s\",\"version\":\"%s\",\"publisher\":\"%s\",\"install_date\":\"%s\"}",
            ctx->count > 0 ? "," : "",
            name_esc ? name_esc : "",
            ver_esc  ? ver_esc  : "",
            pub_esc  ? pub_esc  : "",
            date_esc ? date_esc : "");

        ensure_cap(ctx, (size_t)entry_len + 2);
        memcpy(ctx->buf + ctx->len, entry, entry_len);
        ctx->len += entry_len;
        ctx->count++;

        free(name_u8);  free(ver_u8);  free(pub_u8);  free(date_u8);
        free(name_esc); free(ver_esc); free(pub_esc); free(date_esc);
    }

    RegCloseKey(hKey);
}

int cmd_installed_apps(const task_t *task, task_result_t *result, char *cwd) {
    (void)task; (void)cwd;

    app_ctx_t ctx;
    ctx.cap = 16384;
    ctx.len = 0;
    ctx.count = 0;
    ctx.buf = (char *)malloc(ctx.cap);
    if (!ctx.buf) return -1;

    ctx.buf[ctx.len++] = '[';

    enum_uninstall_key(&ctx, HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    enum_uninstall_key(&ctx, HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    enum_uninstall_key(&ctx, HKEY_CURRENT_USER,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall");

    ensure_cap(&ctx, 2);
    ctx.buf[ctx.len++] = ']';
    ctx.buf[ctx.len] = '\0';

    result->success = true;
    result->output = ctx.buf;
    return 0;
}
