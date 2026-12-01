#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <windows.h>

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

/* Resolve these APIs at run time so older SDKs can build the fixture. */
typedef HRESULT(WINAPI *create_pseudoconsole_fn)(COORD, HANDLE, HANDLE, DWORD, void **);
typedef void(WINAPI *close_pseudoconsole_fn)(void *);

typedef struct console_close_s
{
    close_pseudoconsole_fn close;
    void                  *console;
} console_close_t;

static void reportError(const char *operation, DWORD error)
{
    fprintf(stderr, "console-close fixture: %s (0x%08lx)\n", operation, error);
}

static HANDLE launchInConsole(void *console, wchar_t *launcher, wchar_t *config, wchar_t *journal)
{
    /* Each argument is a file path, which cannot contain quotes or end with a backslash. */
    wchar_t command[32767];
    int     length =
        swprintf(command, ARRAYSIZE(command), L"\"%ls\" \"-c:%ls\" \"--session-file:%ls\"", launcher, config, journal);
    if (length < 0 || (size_t) length >= ARRAYSIZE(command))
    {
        reportError("format launcher command line", ERROR_FILENAME_EXCED_RANGE);
        return NULL;
    }

    STARTUPINFOEXW      startup = {0};
    PROCESS_INFORMATION process = {0};
    SIZE_T              size    = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    startup.lpAttributeList = malloc(size);
    if (startup.lpAttributeList == NULL)
    {
        reportError("allocate launcher attributes", ERROR_OUTOFMEMORY);
        return NULL;
    }
    if (! InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &size))
    {
        reportError("initialize launcher attributes", GetLastError());
        free(startup.lpAttributeList);
        return NULL;
    }
    startup.StartupInfo.cb = sizeof(startup);
    if (! UpdateProcThreadAttribute(
            startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, console, sizeof(console), NULL, NULL))
        reportError("attach launcher to private pseudoconsole", GetLastError());
    else if (! CreateProcessW(launcher,
                              command,
                              NULL,
                              NULL,
                              FALSE,
                              EXTENDED_STARTUPINFO_PRESENT,
                              NULL,
                              NULL,
                              &startup.StartupInfo,
                              &process))
        reportError("start launcher", GetLastError());

    DeleteProcThreadAttributeList(startup.lpAttributeList);
    free(startup.lpAttributeList);
    if (process.hThread != NULL)
        CloseHandle(process.hThread);
    return process.hProcess;
}

static bool waitForDetachedRuntime(HANDLE launcher, const wchar_t *ready_file)
{
    ULONGLONG deadline = GetTickCount64() + 20000;
    do
    {
        DWORD wait = WaitForSingleObject(launcher, 0);
        if (wait != WAIT_TIMEOUT)
        {
            DWORD status;
            if (wait == WAIT_OBJECT_0 && GetExitCodeProcess(launcher, &status))
                reportError("launcher exited before runtime detached, exit status", status);
            else
                reportError("check launcher while waiting for runtime detach", GetLastError());
            return false;
        }
        DWORD attributes = GetFileAttributesW(ready_file);
        if (attributes != INVALID_FILE_ATTRIBUTES)
        {
            if (attributes & FILE_ATTRIBUTE_DIRECTORY)
            {
                reportError("runtime detach marker is a directory", ERROR_DIRECTORY);
                return false;
            }
            return true;
        }
        DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND)
        {
            reportError("check runtime detach marker", error);
            return false;
        }
        Sleep(20);
    } while (GetTickCount64() < deadline);
    reportError("wait for runtime to detach", ERROR_TIMEOUT);
    return false;
}

static DWORD WINAPI closeConsole(void *context)
{
    console_close_t *closing = context;
    closing->close(closing->console);
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc != 6)
    {
        fputs("Usage: console_close LAUNCHER CONFIG JOURNAL DETACHED_READY_FILE PTY_OUTPUT_FILE\n", stderr);
        return EXIT_FAILURE;
    }
    HMODULE                 kernel = GetModuleHandleW(L"kernel32.dll");
    create_pseudoconsole_fn create =
        (create_pseudoconsole_fn) (uintptr_t) GetProcAddress(kernel, "CreatePseudoConsole");
    close_pseudoconsole_fn close = (close_pseudoconsole_fn) (uintptr_t) GetProcAddress(kernel, "ClosePseudoConsole");
    if (create == NULL || close == NULL)
    {
        fputs("console-close fixture: Windows ConPTY APIs require Windows 10 version 1809 or later\n", stderr);
        return EXIT_FAILURE;
    }
    if (GetFileAttributesW(argv[4]) != INVALID_FILE_ATTRIBUTES)
    {
        reportError("runtime detach marker already exists", ERROR_ALREADY_EXISTS);
        return EXIT_FAILURE;
    }
    DWORD marker_error = GetLastError();
    if (marker_error != ERROR_FILE_NOT_FOUND)
    {
        reportError("check runtime detach marker path", marker_error);
        return EXIT_FAILURE;
    }

    HANDLE input_read, input_write;
    if (! CreatePipe(&input_read, &input_write, NULL, 0))
    {
        reportError("create pseudoconsole input pipe", GetLastError());
        return EXIT_FAILURE;
    }
    /* A synchronous output file keeps ConPTY draining without a bounded pipe buffer. */
    HANDLE output = CreateFileW(argv[5],
                                GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL,
                                CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL,
                                NULL);
    if (output == INVALID_HANDLE_VALUE)
    {
        reportError("open pseudoconsole output file", GetLastError());
        CloseHandle(input_read);
        CloseHandle(input_write);
        return EXIT_FAILURE;
    }

    console_close_t closing  = {close, NULL};
    COORD           size     = {80, 25};
    HRESULT         result   = create(size, input_read, output, 0, &closing.console);
    HANDLE          launcher = NULL;
    if (FAILED(result))
        reportError("create private pseudoconsole", (DWORD) result);
    else
        launcher = launchInConsole(closing.console, argv[1], argv[2], argv[3]);
    CloseHandle(input_read);
    CloseHandle(output);
    if (FAILED(result))
    {
        CloseHandle(input_write);
        return EXIT_FAILURE;
    }

    bool ready = launcher != NULL && waitForDetachedRuntime(launcher, argv[4]);
    /* Older Windows blocks in ClosePseudoConsole. Keep the launcher wait bounded. */
    HANDLE closer = CreateThread(NULL, 0, closeConsole, &closing, 0, NULL);
    if (closer == NULL)
        reportError("start pseudoconsole close", GetLastError());

    DWORD status   = EXIT_FAILURE;
    bool  finished = false;
    if (ready && closer != NULL)
    {
        DWORD wait = WaitForSingleObject(launcher, 15000);
        DWORD launcher_status;
        if (wait == WAIT_OBJECT_0 && GetExitCodeProcess(launcher, &launcher_status))
        {
            status   = launcher_status;
            finished = true;
        }
        else
            reportError("wait for launcher after pseudoconsole close",
                        wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError());
    }
    if (launcher != NULL)
    {
        if (! finished && WaitForSingleObject(launcher, 0) != WAIT_OBJECT_0)
        {
            BOOL  terminated = TerminateProcess(launcher, EXIT_FAILURE);
            DWORD error      = terminated ? ERROR_SUCCESS : GetLastError();
            DWORD wait       = WaitForSingleObject(launcher, 3000);
            if (wait != WAIT_OBJECT_0)
                reportError("terminate launcher after fixture failure", error != ERROR_SUCCESS ? error : ERROR_TIMEOUT);
        }
        CloseHandle(launcher);
    }
    if (closer != NULL)
    {
        DWORD wait = WaitForSingleObject(closer, 3000);
        if (wait != WAIT_OBJECT_0)
        {
            reportError("finish closing pseudoconsole", wait == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError());
            status = EXIT_FAILURE;
            /* The close thread may still be inside a Windows API. Skip DLL detach on this failure path. */
            TerminateProcess(GetCurrentProcess(), status);
        }
        CloseHandle(closer);
    }
    CloseHandle(input_write);
    ExitProcess(status);
}
