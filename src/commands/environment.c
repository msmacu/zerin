#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#ifdef _WIN32

int cmd_env(const task_t *task, task_result_t *result, char *cwd) {
    char *env_block = NULL;
    char *p;
    size_t cap = 8192;
    size_t len = 0;
    char *output = NULL;

    (void)cwd;

    env_block = GetEnvironmentStringsA();
    if (!env_block) {
        result->success = false;
        result->error_message = _strdup("Failed to get environment strings");
        return -1;
    }

    output = (char *)malloc(cap);
    if (!output) {
        FreeEnvironmentStringsA(env_block);
        return -1;
    }

    // Filter by prefix if arg provided
    const char *filter = NULL;
    if (task->num_args >= 1 && task->args[0])
        filter = task->args[0];

    for (p = env_block; *p != '\0'; p += strlen(p) + 1) {
        if (filter) {
            size_t flen = strlen(filter);
            if (_strnicmp(p, filter, flen) != 0)
                continue;
        }

        size_t entry_len = strlen(p);
        if (len + entry_len + 4 >= cap) {
            cap *= 2;
            char *new_out = (char *)realloc(output, cap);
            if (!new_out) break;
            output = new_out;
        }

        len += snprintf(output + len, cap - len, "%s\n", p);
    }

    FreeEnvironmentStringsA(env_block);
    output[len] = '\0';
    result->success = true;
    result->output = output;
    return 0;
}

int cmd_sysinfo(const task_t *task, task_result_t *result, char *cwd) {
    size_t cap = 4096;
    size_t len = 0;
    char *output = NULL;
    char buf[256];
    DWORD buf_size;
    SYSTEM_INFO si;
    MEMORYSTATUSEX mem;

    (void)task; (void)cwd;

    output = (char *)malloc(cap);
    if (!output) return -1;

    // Computer name
    buf_size = sizeof(buf);
    if (GetComputerNameA(buf, &buf_size))
        len += snprintf(output + len, cap - len, "Computer: %s\n", buf);

    // Username
    buf_size = sizeof(buf);
    if (GetUserNameA(buf, &buf_size))
        len += snprintf(output + len, cap - len, "User: %s\n", buf);

    // OS version (use RtlGetVersion to avoid GetVersionEx lies/deprecation)
    {
        typedef NTSTATUS (WINAPI *RtlGetVersion_t)(PRTL_OSVERSIONINFOW);
        RtlGetVersion_t pRtlGetVersion = RESOLVE_API(HASH_NTDLL, HASH_RtlGetVersion, RtlGetVersion_t);
        if (pRtlGetVersion) {
            RTL_OSVERSIONINFOW osvi2;
            osvi2.dwOSVersionInfoSize = sizeof(osvi2);
            if (pRtlGetVersion(&osvi2) == 0) {
                len += snprintf(output + len, cap - len,
                                "OS: Windows %lu.%lu (Build %lu)\n",
                                osvi2.dwMajorVersion, osvi2.dwMinorVersion,
                                osvi2.dwBuildNumber);
            }
        }
    }

    // Architecture
    GetNativeSystemInfo(&si);
    const char *arch = "Unknown";
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: arch = "x64"; break;
        case PROCESSOR_ARCHITECTURE_INTEL: arch = "x86"; break;
        case PROCESSOR_ARCHITECTURE_ARM64: arch = "ARM64"; break;
    }
    len += snprintf(output + len, cap - len,
                    "Architecture: %s\n", arch);
    len += snprintf(output + len, cap - len,
                    "Processors: %lu\n",
                    (unsigned long)si.dwNumberOfProcessors);

    // Memory
    mem.dwLength = sizeof(mem);
    if (GlobalMemoryStatusEx(&mem)) {
        len += snprintf(output + len, cap - len,
                        "Total RAM: %llu MB\n",
                        (unsigned long long)(mem.ullTotalPhys / (1024 * 1024)));
        len += snprintf(output + len, cap - len,
                        "Available RAM: %llu MB\n",
                        (unsigned long long)(mem.ullAvailPhys / (1024 * 1024)));
    }

    // System directory
    if (GetSystemDirectoryA(buf, sizeof(buf)))
        len += snprintf(output + len, cap - len, "System Dir: %s\n", buf);

    // Uptime
    {
        ULONGLONG tick = GetTickCount64();
        ULONGLONG secs = tick / 1000;
        ULONGLONG mins = secs / 60;
        ULONGLONG hours = mins / 60;
        ULONGLONG days = hours / 24;
        len += snprintf(output + len, cap - len,
                        "Uptime: %llud %lluh %llum\n",
                        (unsigned long long)days,
                        (unsigned long long)(hours % 24),
                        (unsigned long long)(mins % 60));
    }

    // Integrity level
    {
        HANDLE token = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            TOKEN_ELEVATION elev;
            DWORD ret_len = 0;
            if (GetTokenInformation(token, TokenElevation, &elev,
                                    sizeof(elev), &ret_len)) {
                len += snprintf(output + len, cap - len,
                                "Elevated: %s\n",
                                elev.TokenIsElevated ? "Yes" : "No");
            }
            CloseHandle(token);
        }
    }

    // PID
    len += snprintf(output + len, cap - len,
                    "PID: %lu\n", (unsigned long)GetCurrentProcessId());

    output[len] = '\0';
    result->success = true;
    result->output = output;
    return 0;
}

#endif // _WIN32
