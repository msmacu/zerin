#include "zerin.h"
#include "obf_strings_gen.h"
#include <string.h>
#include <stdio.h>
#include <shellapi.h>

/* ── Helpers ── */

static BOOL has_elevated_sentinel(void) {
    LPCWSTR cmd = GetCommandLineW();
    return cmd && wcsstr(cmd, L"--elevated") != NULL;
}

/* Verify that an elevated copy of our process is actually running.
 * The elevated copy signals its presence by creating a named mutex
 * after successful init. We poll for it to avoid ExitProcess when
 * Defender/Tamper Protection blocked the bypass. */
static const wchar_t *ELEVATE_MUTEX_NAME = L"Global\\ZerinElevOK";

void signal_elevated_running(void) {
    CreateMutexW(NULL, FALSE, ELEVATE_MUTEX_NAME);
    /* Intentionally leak the handle — keeps mutex alive for process lifetime */
}

static BOOL verify_elevated_copy_running(void) {
    /* Poll for up to 8 seconds (the elevated copy needs time to start + init) */
    for (int i = 0; i < 16; i++) {
        HANDLE h = OpenMutexW(SYNCHRONIZE, FALSE, ELEVATE_MUTEX_NAME);
        if (h) {
            CloseHandle(h);
            return TRUE;
        }
        Sleep(500);
    }
    return FALSE;
}

static void get_exe_path_w(WCHAR *buf, DWORD len) {
    GetModuleFileNameW(NULL, buf, len);
}

/* ── UAC prompt via runas (shows dialog) ── */

static BOOL try_runas(void) {
    WCHAR exe_path[MAX_PATH];
    get_exe_path_w(exe_path, MAX_PATH);

    SHELLEXECUTEINFOW sei;
    ZeroMemory(&sei, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exe_path;
    sei.lpParameters = L"--elevated";
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei))
        return FALSE; /* User clicked No or error */

    if (sei.hProcess) {
        /* Wait briefly for the new process to initialize */
        WaitForSingleObject(sei.hProcess, 3000);
        CloseHandle(sei.hProcess);
    }

    /* Verify the elevated copy actually started before killing ourselves */
    if (!verify_elevated_copy_running())
        return FALSE;

    ExitProcess(0);
    return TRUE; /* unreachable */
}

/* ── Command handler: "elevate" (from dashboard) ── */

int cmd_elevate(const task_t *task, task_result_t *result, char *cwd) {
    (void)task; (void)cwd;

    /* Already running as admin? */
    if (is_elevated()) {
        result->success = true;
        result->output = _strdup("Already running elevated (High IL)");
        return 0;
    }

    /* If we were re-spawned with --elevated but aren't admin, something broke */
    if (has_elevated_sentinel()) {
        result->success = false;
        result->error_code = -1;
        result->error_message = _strdup(
            "Re-spawned with --elevated sentinel but not admin. "
            "Elevation failed on this system.");
        return -1;
    }

    /* Request elevation via UAC prompt */
    if (try_runas()) {
        /* ExitProcess called inside — won't reach here */
    }

    /* UAC prompt was declined or failed */
    result->success = false;
    result->error_code = -1;
    result->error_message = _strdup("Elevation failed: UAC prompt declined or error");
    return -1;
}

/* ── Startup auto-elevation (UAC prompt) ── */

void maybe_auto_elevate(void) {
    /* Don't run if already elevated */
    if (is_elevated())
        return;

    /* Don't run if we were already re-spawned (prevent infinite loop) */
    if (has_elevated_sentinel())
        return;

    /* Request elevation via UAC prompt */
    if (try_runas()) {
        /* ExitProcess called inside — won't reach here */
    }

    /* User declined or error — continue running as non-admin */
}
