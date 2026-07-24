#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

int cmd_ls(const task_t *task, task_result_t *result, char *cwd) {
    const char *path = (task->num_args > 0 && task->args[0]) ? task->args[0] : cwd;

    char search_path[MAX_PATH];
    if (path[0] == '\0') {
        GetCurrentDirectoryA(MAX_PATH, search_path);
        search_path[MAX_PATH - 1] = '\0';
    } else {
        strncpy(search_path, path, MAX_PATH - 3);
        search_path[MAX_PATH - 3] = '\0';
    }

    // Append \* for FindFirstFile
    size_t sp_len = strlen(search_path);
    if (sp_len == 0) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("Empty search path");
        return -1;
    }
    if (search_path[sp_len - 1] != '\\') {
        search_path[sp_len++] = '\\';
    }
    search_path[sp_len++] = '*';
    search_path[sp_len] = '\0';

    WIN32_FIND_DATAA fd;
    HANDLE find = FindFirstFileA(search_path, &fd);
    if (find == INVALID_HANDLE_VALUE) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Directory not found");
        return -1;
    }

    size_t cap = 8192;
    size_t len = 0;
    char *output = (char *)malloc(cap);
    if (!output) { FindClose(find); return -1; }

    len += snprintf(output + len, cap - len, "%-12s %-20s %s\n",
                    "SIZE", "MODIFIED", "NAME");
    len += snprintf(output + len, cap - len,
                    "------------ -------------------- ----\n");

    do {
        if (len + 512 >= cap) {
            cap *= 2;
            char *new_out = (char *)realloc(output, cap);
            if (!new_out) break;
            output = new_out;
        }

        // Convert FILETIME to readable string
        SYSTEMTIME st;
        FileTimeToSystemTime(&fd.ftLastWriteTime, &st);
        char time_str[32];
        snprintf(time_str, sizeof(time_str), "%04d-%02d-%02d %02d:%02d:%02d",
                 st.wYear, st.wMonth, st.wDay,
                 st.wHour, st.wMinute, st.wSecond);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            len += snprintf(output + len, cap - len, "%-12s %-20s %s/\n",
                            "<DIR>", time_str, fd.cFileName);
        } else {
            ULARGE_INTEGER size;
            size.LowPart = fd.nFileSizeLow;
            size.HighPart = fd.nFileSizeHigh;
            len += snprintf(output + len, cap - len, "%-12llu %-20s %s\n",
                            size.QuadPart, time_str, fd.cFileName);
        }
    } while (FindNextFileA(find, &fd));

    FindClose(find);
    output[len] = '\0';

    result->success = true;
    result->output = output;
    return 0;
}

int cmd_cd(const task_t *task, task_result_t *result, char *cwd) {
    if (task->num_args < 1 || !task->args[0]) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("No path specified");
        return -1;
    }

    // Resolve absolute path
    char resolved[MAX_PATH];
    if (strlen(task->args[0]) < 2) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("Path too short");
        return -1;
    }
    if (task->args[0][0] == '\\' || task->args[0][0] == '/' ||
        (task->args[0][1] == ':')) {
        // Absolute path
        strncpy(resolved, task->args[0], MAX_PATH);
        resolved[MAX_PATH - 1] = '\0';
    } else {
        // Relative to current cwd
        snprintf(resolved, MAX_PATH, "%s\\%s", cwd, task->args[0]);
    }

    // Verify directory exists
    DWORD attr = GetFileAttributesA(resolved);
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        result->success = false;
        result->error_code = 2;
        result->error_message = _strdup("Directory not found");
        return -1;
    }

    // Get full canonical path
    char full[MAX_PATH];
    GetFullPathNameA(resolved, MAX_PATH, full, NULL);
    strncpy(cwd, full, MAX_PATH);
    cwd[MAX_PATH - 1] = '\0';

    result->success = true;
    result->output = _strdup(cwd);
    return 0;
}

int cmd_pwd(const task_t *task, task_result_t *result, char *cwd) {
    (void)task;
    result->success = true;
    result->output = _strdup(cwd[0] ? cwd : "C:\\");
    return 0;
}

int cmd_upload(const task_t *task, task_result_t *result, char *cwd) {
    if (task->num_args < 1 || !task->args[0]) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("No file path specified");
        return -1;
    }
    if (!task->data || task->data_len == 0) {
        result->success = false;
        result->error_code = 2;
        result->error_message = _strdup("No file data provided");
        return -1;
    }

    // Resolve path
    char filepath[MAX_PATH];
    if (strlen(task->args[0]) < 2) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("File path too short");
        return -1;
    }
    if (task->args[0][1] == ':' || task->args[0][0] == '\\') {
        strncpy(filepath, task->args[0], MAX_PATH);
        filepath[MAX_PATH - 1] = '\0';
    } else {
        snprintf(filepath, MAX_PATH, "%s\\%s", cwd, task->args[0]);
    }

    HANDLE file = CreateFileA(filepath, GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to create file");
        return -1;
    }

    DWORD written;
    BOOL ok = WriteFile(file, task->data, (DWORD)task->data_len, &written, NULL);
    CloseHandle(file);

    if (!ok || written != (DWORD)task->data_len) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to write file");
        return -1;
    }

    char msg[512];
    snprintf(msg, sizeof(msg), "Uploaded %zu bytes to %s", task->data_len, filepath);
    result->success = true;
    result->output = _strdup(msg);
    return 0;
}

int cmd_download(const task_t *task, task_result_t *result, char *cwd) {
    if (task->num_args < 1 || !task->args[0]) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("No file path specified");
        return -1;
    }

    // Resolve path
    char filepath[MAX_PATH];
    if (strlen(task->args[0]) < 2) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("File path too short");
        return -1;
    }
    if (task->args[0][1] == ':' || task->args[0][0] == '\\') {
        strncpy(filepath, task->args[0], MAX_PATH);
        filepath[MAX_PATH - 1] = '\0';
    } else {
        snprintf(filepath, MAX_PATH, "%s\\%s", cwd, task->args[0]);
    }

    HANDLE file = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to open file");
        return -1;
    }

    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(file, &file_size) || file_size.QuadPart > ZERIN_MAX_PAYLOAD) {
        CloseHandle(file);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("File too large");
        return -1;
    }

    size_t size = (size_t)file_size.QuadPart;
    uint8_t *data = (uint8_t *)malloc(size);
    if (!data) { CloseHandle(file); return -1; }

    DWORD bytes_read;
    if (!ReadFile(file, data, (DWORD)size, &bytes_read, NULL) || bytes_read != (DWORD)size) {
        free(data);
        CloseHandle(file);
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to read file");
        return -1;
    }

    CloseHandle(file);

    char msg[512];
    snprintf(msg, sizeof(msg), "Downloaded %zu bytes from %s", size, filepath);
    result->success = true;
    result->output = _strdup(msg);
    result->data = data;
    result->data_len = size;
    return 0;
}

// ── Delete ────────────────────────────────────────────────────────────

int cmd_delete(const task_t *task, task_result_t *result, char *cwd) {
    if (task->num_args < 1 || !task->args[0]) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("No path specified");
        return -1;
    }

    // Resolve path
    char filepath[MAX_PATH];
    if (strlen(task->args[0]) < 2) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("Path too short");
        return -1;
    }
    if (task->args[0][1] == ':' || task->args[0][0] == '\\') {
        strncpy(filepath, task->args[0], MAX_PATH);
        filepath[MAX_PATH - 1] = '\0';
    } else {
        snprintf(filepath, MAX_PATH, "%s\\%s", cwd, task->args[0]);
    }

    DWORD attr = GetFileAttributesA(filepath);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Path not found");
        return -1;
    }

    BOOL ok;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        ok = RemoveDirectoryA(filepath);
    } else {
        ok = DeleteFileA(filepath);
    }

    if (!ok) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to delete");
        return -1;
    }

    char msg[512];
    snprintf(msg, sizeof(msg), "Deleted %s", filepath);
    result->success = true;
    result->output = _strdup(msg);
    return 0;
}

// ── Encrypt ───────────────────────────────────────────────────────────
// Format: [PENC (4B)][version (1B)][salt (12B)][nonce (12B)][ciphertext + tag (N+16B)]

#define PENC_MAGIC      "PENC"
#define PENC_VERSION    0x01
#define PENC_HEADER_LEN (4 + 1 + 12 + 12)  // 29 bytes
#define PENC_SALT_LEN   12
#define PENC_NONCE_LEN  12
#define PENC_TAG_LEN    16
#define PENC_MIN_FILE   (PENC_HEADER_LEN + PENC_TAG_LEN)  // 45 bytes

int cmd_encrypt(const task_t *task, task_result_t *result, char *cwd) {
    if (task->num_args < 2 || !task->args[0] || !task->args[1]) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("Usage: encrypt <path> <password>");
        return -1;
    }

    // Resolve path
    char filepath[MAX_PATH];
    if (strlen(task->args[0]) < 2) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("File path too short");
        return -1;
    }
    if (task->args[0][1] == ':' || task->args[0][0] == '\\') {
        strncpy(filepath, task->args[0], MAX_PATH);
        filepath[MAX_PATH - 1] = '\0';
    } else {
        snprintf(filepath, MAX_PATH, "%s\\%s", cwd, task->args[0]);
    }

    const char *password = task->args[1];

    // Read file
    HANDLE file = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to open file");
        return -1;
    }

    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(file, &file_size) || file_size.QuadPart > ZERIN_MAX_PAYLOAD) {
        CloseHandle(file);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("File too large");
        return -1;
    }

    size_t plain_len = (size_t)file_size.QuadPart;
    uint8_t *plaintext = (uint8_t *)malloc(plain_len);
    if (!plaintext) { CloseHandle(file); return -1; }

    DWORD bytes_read;
    if (!ReadFile(file, plaintext, (DWORD)plain_len, &bytes_read, NULL) ||
        bytes_read != (DWORD)plain_len) {
        free(plaintext);
        CloseHandle(file);
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to read file");
        return -1;
    }
    CloseHandle(file);

    // Generate salt + nonce
    uint8_t salt[PENC_SALT_LEN];
    uint8_t nonce[PENC_NONCE_LEN];
    crypto_random_bytes(salt, PENC_SALT_LEN);
    crypto_random_bytes(nonce, PENC_NONCE_LEN);

    // Derive key via HKDF
    uint8_t key[32];
    if (hkdf_derive(salt, PENC_SALT_LEN,
                    (const uint8_t *)password, strlen(password),
                    (const uint8_t *)"zerin_file_encrypt_v1", 23,
                    key, 32) != 0) {
        SecureZeroMemory(key, 32);
        free(plaintext);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Key derivation failed");
        return -1;
    }

    // Encrypt: ciphertext = plaintext_len + 16 (tag)
    size_t ct_len = plain_len + PENC_TAG_LEN;
    size_t out_len = PENC_HEADER_LEN + ct_len;
    uint8_t *out_buf = (uint8_t *)malloc(out_len);
    if (!out_buf) {
        SecureZeroMemory(key, 32);
        free(plaintext);
        return -1;
    }

    // Write header
    memcpy(out_buf, PENC_MAGIC, 4);
    out_buf[4] = PENC_VERSION;
    memcpy(out_buf + 5, salt, PENC_SALT_LEN);
    memcpy(out_buf + 5 + PENC_SALT_LEN, nonce, PENC_NONCE_LEN);

    // AEAD encrypt (no AAD)
    if (aead_encrypt(key, nonce, NULL, 0,
                     plaintext, plain_len,
                     out_buf + PENC_HEADER_LEN) != 0) {
        SecureZeroMemory(key, 32);
        free(plaintext);
        free(out_buf);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Encryption failed");
        return -1;
    }

    SecureZeroMemory(key, 32);
    SecureZeroMemory(plaintext, plain_len);
    free(plaintext);

    // Overwrite original file
    file = CreateFileA(filepath, GENERIC_WRITE, 0, NULL,
                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        free(out_buf);
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to write encrypted file");
        return -1;
    }

    DWORD written;
    BOOL ok = WriteFile(file, out_buf, (DWORD)out_len, &written, NULL);
    CloseHandle(file);
    free(out_buf);

    if (!ok || written != (DWORD)out_len) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to write encrypted file");
        return -1;
    }

    char msg[512];
    snprintf(msg, sizeof(msg), "Encrypted %s (%zu bytes -> %zu bytes)",
             filepath, plain_len, out_len);
    result->success = true;
    result->output = _strdup(msg);
    return 0;
}

// ── Decrypt ───────────────────────────────────────────────────────────

int cmd_decrypt(const task_t *task, task_result_t *result, char *cwd) {
    if (task->num_args < 2 || !task->args[0] || !task->args[1]) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("Usage: decrypt <path> <password>");
        return -1;
    }

    // Resolve path
    char filepath[MAX_PATH];
    if (strlen(task->args[0]) < 2) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("File path too short");
        return -1;
    }
    if (task->args[0][1] == ':' || task->args[0][0] == '\\') {
        strncpy(filepath, task->args[0], MAX_PATH);
        filepath[MAX_PATH - 1] = '\0';
    } else {
        snprintf(filepath, MAX_PATH, "%s\\%s", cwd, task->args[0]);
    }

    const char *password = task->args[1];

    // Read file
    HANDLE file = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to open file");
        return -1;
    }

    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(file, &file_size) || file_size.QuadPart < PENC_MIN_FILE) {
        CloseHandle(file);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("File too small or not encrypted");
        return -1;
    }

    size_t enc_len = (size_t)file_size.QuadPart;
    uint8_t *enc_buf = (uint8_t *)malloc(enc_len);
    if (!enc_buf) { CloseHandle(file); return -1; }

    DWORD bytes_read;
    if (!ReadFile(file, enc_buf, (DWORD)enc_len, &bytes_read, NULL) ||
        bytes_read != (DWORD)enc_len) {
        free(enc_buf);
        CloseHandle(file);
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to read file");
        return -1;
    }
    CloseHandle(file);

    // Verify magic + version
    if (memcmp(enc_buf, PENC_MAGIC, 4) != 0 || enc_buf[4] != PENC_VERSION) {
        free(enc_buf);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Not a PENC encrypted file");
        return -1;
    }

    // Extract salt, nonce, ciphertext
    const uint8_t *salt  = enc_buf + 5;
    const uint8_t *nonce = enc_buf + 5 + PENC_SALT_LEN;
    const uint8_t *ct    = enc_buf + PENC_HEADER_LEN;
    size_t ct_len = enc_len - PENC_HEADER_LEN;

    if (ct_len < PENC_TAG_LEN) {
        free(enc_buf);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Corrupted encrypted file");
        return -1;
    }

    size_t plain_len = ct_len - PENC_TAG_LEN;

    // Derive key
    uint8_t key[32];
    if (hkdf_derive(salt, PENC_SALT_LEN,
                    (const uint8_t *)password, strlen(password),
                    (const uint8_t *)"zerin_file_encrypt_v1", 23,
                    key, 32) != 0) {
        SecureZeroMemory(key, 32);
        free(enc_buf);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Key derivation failed");
        return -1;
    }

    // Decrypt
    uint8_t *plaintext = (uint8_t *)malloc(plain_len > 0 ? plain_len : 1);
    if (!plaintext) {
        SecureZeroMemory(key, 32);
        free(enc_buf);
        return -1;
    }

    if (aead_decrypt(key, nonce, NULL, 0, ct, ct_len, plaintext) != 0) {
        SecureZeroMemory(key, 32);
        free(enc_buf);
        free(plaintext);
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup("Wrong password or corrupted file");
        return -1;
    }

    SecureZeroMemory(key, 32);
    free(enc_buf);

    // Write plaintext back
    file = CreateFileA(filepath, GENERIC_WRITE, 0, NULL,
                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        SecureZeroMemory(plaintext, plain_len);
        free(plaintext);
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to write decrypted file");
        return -1;
    }

    DWORD written;
    BOOL ok = WriteFile(file, plaintext, (DWORD)plain_len, &written, NULL);
    CloseHandle(file);
    SecureZeroMemory(plaintext, plain_len);
    free(plaintext);

    if (!ok || written != (DWORD)plain_len) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to write decrypted file");
        return -1;
    }

    char msg[512];
    snprintf(msg, sizeof(msg), "Decrypted %s (%zu bytes -> %zu bytes)",
             filepath, enc_len, plain_len);
    result->success = true;
    result->output = _strdup(msg);
    return 0;
}

// ── Execute ───────────────────────────────────────────────────────────

int cmd_execute(const task_t *task, task_result_t *result, char *cwd) {
    if (task->num_args < 1 || !task->args[0]) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("No file path specified");
        return -1;
    }

    // Resolve path
    char filepath[MAX_PATH];
    if (strlen(task->args[0]) < 2) {
        result->success = false;
        result->error_code = 1;
        result->error_message = _strdup("File path too short");
        return -1;
    }
    if (task->args[0][1] == ':' || task->args[0][0] == '\\') {
        strncpy(filepath, task->args[0], MAX_PATH);
        filepath[MAX_PATH - 1] = '\0';
    } else {
        snprintf(filepath, MAX_PATH, "%s\\%s", cwd, task->args[0]);
    }

    // Build command line: "filepath" "arg1" "arg2" ...
    // Each argument is wrapped in double quotes with internal quotes escaped
    // to prevent command injection via crafted arguments.
    char cmdline[4096];
    int pos = snprintf(cmdline, sizeof(cmdline), "\"%s\"", filepath);
    for (uint32_t i = 1; i < task->num_args && task->args[i]; i++) {
        if ((size_t)pos + 4 >= sizeof(cmdline)) break;
        cmdline[pos++] = ' ';
        cmdline[pos++] = '"';
        const char *a = task->args[i];
        while (*a && (size_t)pos + 3 < sizeof(cmdline)) {
            if (*a == '"') {
                cmdline[pos++] = '\\';
                cmdline[pos++] = '"';
            } else if (*a == '\\') {
                /* Escape backslashes that precede a double quote */
                const char *run = a;
                while (*run == '\\') run++;
                if (*run == '"' || *run == '\0') {
                    /* Double each backslash before a quote or end-of-string */
                    while (a < run && (size_t)pos + 3 < sizeof(cmdline)) {
                        cmdline[pos++] = '\\';
                        cmdline[pos++] = '\\';
                        a++;
                    }
                    continue;
                } else {
                    cmdline[pos++] = *a;
                }
            } else {
                cmdline[pos++] = *a;
            }
            a++;
        }
        cmdline[pos++] = '"';
    }
    cmdline[pos] = '\0';

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    if (!CreateProcessA(NULL, cmdline, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, cwd, &si, &pi)) {
        result->success = false;
        result->error_code = GetLastError();
        result->error_message = _strdup("Failed to execute");
        return -1;
    }

    DWORD pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    char msg[512];
    snprintf(msg, sizeof(msg), "Executed %s (PID: %lu)", filepath, (unsigned long)pid);
    result->success = true;
    result->output = _strdup(msg);
    return 0;
}
