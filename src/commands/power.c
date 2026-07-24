#include "zerin.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ── cmd_restart ─────────────────────────────────────────────────────
 * Restart the target machine.
 * args[0] (optional): delay in seconds (default 0)
 * args[1] (optional): reason message
 *
 * Uses InitiateSystemShutdownExW() instead of shelling out to
 * shutdown.exe, eliminating the command injection vector on the
 * reason parameter.
 * ─────────────────────────────────────────────────────────────────── */
int cmd_restart(const task_t *task, task_result_t *result, char *cwd) {
    (void)cwd;

    int delay = 0;
    const char *reason = "System maintenance";

    if (task->num_args >= 1 && task->args[0])
        delay = atoi(task->args[0]);
    if (task->num_args >= 2 && task->args[1])
        reason = task->args[1];

    /* Convert reason from UTF-8 to wide string for Win32 API */
    wchar_t wreason[256];
    int wlen = MultiByteToWideChar(CP_UTF8, 0, reason, -1, wreason,
                                    (int)(sizeof(wreason) / sizeof(wreason[0])));
    if (wlen == 0) {
        wreason[0] = L'\0';
    }

    BOOL ok = InitiateSystemShutdownExW(
        NULL,                   /* lpMachineName: NULL = local machine */
        wreason,                /* lpMessage */
        (DWORD)delay,           /* dwTimeout */
        TRUE,                   /* bForceAppsClosed */
        TRUE,                   /* bRebootAfterShutdown = TRUE for restart */
        SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER  /* dwReason */
    );

    if (!ok) {
        result->success = false;
        result->error_code = (int32_t)GetLastError();
        result->error_message = _strdup("Failed to initiate restart");
        return -1;
    }

    char msg[256];
    snprintf(msg, sizeof(msg), "Restart initiated (delay: %ds)", delay);
    result->success = true;
    result->output  = _strdup(msg);
    return 0;
}

/* ── cmd_shutdown ────────────────────────────────────────────────────
 * Shut down the target machine.
 * args[0] (optional): delay in seconds (default 0)
 * args[1] (optional): reason message
 *
 * Uses InitiateSystemShutdownExW() instead of shelling out to
 * shutdown.exe, eliminating the command injection vector on the
 * reason parameter.
 * ─────────────────────────────────────────────────────────────────── */
int cmd_shutdown(const task_t *task, task_result_t *result, char *cwd) {
    (void)cwd;

    int delay = 0;
    const char *reason = "System maintenance";

    if (task->num_args >= 1 && task->args[0])
        delay = atoi(task->args[0]);
    if (task->num_args >= 2 && task->args[1])
        reason = task->args[1];

    /* Convert reason from UTF-8 to wide string for Win32 API */
    wchar_t wreason[256];
    int wlen = MultiByteToWideChar(CP_UTF8, 0, reason, -1, wreason,
                                    (int)(sizeof(wreason) / sizeof(wreason[0])));
    if (wlen == 0) {
        wreason[0] = L'\0';
    }

    BOOL ok = InitiateSystemShutdownExW(
        NULL,                   /* lpMachineName: NULL = local machine */
        wreason,                /* lpMessage */
        (DWORD)delay,           /* dwTimeout */
        TRUE,                   /* bForceAppsClosed */
        FALSE,                  /* bRebootAfterShutdown = FALSE for shutdown */
        SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER  /* dwReason */
    );

    if (!ok) {
        result->success = false;
        result->error_code = (int32_t)GetLastError();
        result->error_message = _strdup("Failed to initiate shutdown");
        return -1;
    }

    char msg[256];
    snprintf(msg, sizeof(msg), "Shutdown initiated (delay: %ds)", delay);
    result->success = true;
    result->output  = _strdup(msg);
    return 0;
}
