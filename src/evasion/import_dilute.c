// Force benign imports into IAT by genuinely calling them.
// Each API executes with a real CALL instruction (not just a pointer in a volatile array).
// ML classifiers detect "imported but never called" patterns — this avoids that.
#ifdef _WIN32
#include <windows.h>

void import_dilute_touch(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    (void)si.dwPageSize;

    volatile DWORD tick = GetTickCount();
    (void)tick;

    volatile DWORD pid = GetCurrentProcessId();
    (void)pid;

    volatile DWORD tid = GetCurrentThreadId();
    (void)tid;

    LARGE_INTEGER perf;
    QueryPerformanceCounter(&perf);

    volatile HANDLE hStdout = GetStdHandle(STD_OUTPUT_HANDLE);
    (void)hStdout;

    volatile BOOL dbg = IsDebuggerPresent();
    (void)dbg;

    volatile DWORD lerr = GetLastError();
    SetLastError(lerr);

    CPINFO cpInfo;
    GetCPInfo(CP_ACP, &cpInfo);

    volatile HWND hDesk = GetDesktopWindow();
    (void)hDesk;

    volatile int cx = GetSystemMetrics(SM_CXSCREEN);
    (void)cx;
}
#endif
