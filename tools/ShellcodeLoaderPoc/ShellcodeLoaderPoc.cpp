#include <windows.h>

#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>

#include <vector>

/*
 * ShellcodeLoaderPoc
 * ==================
 * 仅用于在隔离测试机 / 虚拟机里给 NmiCallbackShellcodeDetector 做本地验证：
 *
 *   - 固定读取当前工作目录下的 payload.bin（不取命令行路径）；
 *   - 在当前进程自己分配的私有可执行内存中执行，不注入其它进程；
 *   - 不包含、不解码、不下载任何 shellcode，payload 完全由使用者提供；
 *   - 没有持久化、反调试、反虚拟机、提权或规避检测的逻辑。
 *
 * 为了让驱动能够命中，这里故意把缓冲区设为 PAGE_EXECUTE_READWRITE，使
 * NMI 回调采样到的 RIP 落在 MEM_PRIVATE 的可执行页中。这不是安全加载器的
 * 推荐写法，只是本 PoC 的测试目标；不要把它用于不受信任的代码。
 */

namespace {

constexpr size_t kMaxPayloadBytes = 16u * 1024u * 1024u;
constexpr DWORD kLingerAfterExitMs = 5000u;

enum ExitCode : int {
    kExitOk = 0,
    kExitPayloadOpen = 2,
    kExitPayloadSize = 3,
    kExitPayloadRead = 4,
    kExitVirtualAlloc = 5,
    kExitThreadCreate = 6,
    kExitThreadWait = 7,
};

void PrintWin32Error(const wchar_t* operation, DWORD error)
{
    fwprintf(stderr, L"[-] %ls 失败，Win32 错误 %lu (0x%08lX)\n", operation, error, error);
}

bool ReadPayload(std::vector<uint8_t>* payload, const wchar_t* path)
{
    HANDLE file = CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        PrintWin32Error(L"CreateFileW(payload.bin)", error);
        if (error == ERROR_FILE_NOT_FOUND) {
            fwprintf(stderr, L"    请把 payload.bin 放到当前工作目录。\n");
        }
        return false;
    }

    LARGE_INTEGER fileSize = {};
    if (!GetFileSizeEx(file, &fileSize)) {
        PrintWin32Error(L"GetFileSizeEx(payload.bin)", GetLastError());
        CloseHandle(file);
        return false;
    }
    if (fileSize.QuadPart <= 0 ||
        static_cast<unsigned long long>(fileSize.QuadPart) > kMaxPayloadBytes) {
        fwprintf(stderr, L"[-] payload.bin 大小必须是 1..%zu 字节，实际为 %lld 字节。\n",
                 kMaxPayloadBytes, static_cast<long long>(fileSize.QuadPart));
        CloseHandle(file);
        return false;
    }

    payload->resize(static_cast<size_t>(fileSize.QuadPart));
    size_t totalRead = 0;
    while (totalRead < payload->size()) {
        DWORD chunk = 0;
        const DWORD remaining = static_cast<DWORD>(payload->size() - totalRead);
        if (!ReadFile(
                file,
                payload->data() + totalRead,
                remaining,
                &chunk,
                nullptr)) {
            PrintWin32Error(L"ReadFile(payload.bin)", GetLastError());
            CloseHandle(file);
            return false;
        }
        if (chunk == 0) {
            fwprintf(stderr, L"[-] 读取 payload.bin 时提前到达文件尾。\n");
            CloseHandle(file);
            return false;
        }
        totalRead += chunk;
    }

    CloseHandle(file);
    return true;
}

void PrintPreview(const std::vector<uint8_t>& payload)
{
    wprintf(L"[+] payload.bin 已读取，共 %zu 字节；开头字节：", payload.size());
    const size_t preview = payload.size() < 16 ? payload.size() : 16;
    for (size_t i = 0; i < preview; i++) {
        wprintf(L"%02X ", payload[i]);
    }
    if (payload.size() > preview) {
        wprintf(L"...");
    }
    wprintf(L"\n");
}

void GetModuleBaseNameForAddress(
    _In_ ULONG_PTR address,
    _Out_writes_(nameCount) wchar_t* name,
    _In_ size_t nameCount
    )
{
    HMODULE module = nullptr;
    if (GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(address),
            &module) != 0 &&
        module != nullptr) {
        wchar_t fullPath[MAX_PATH] = {};
        if (GetModuleFileNameW(module, fullPath, static_cast<DWORD>(_countof(fullPath))) != 0) {
            const wchar_t* baseName = wcsrchr(fullPath, L'\\');
            baseName = baseName != nullptr ? baseName + 1 : fullPath;
            wcsncpy_s(name, nameCount, baseName, _TRUNCATE);
            return;
        }
    }
    wcscpy_s(name, nameCount, L"<no module>");
}

} // namespace

int wmain()
{
    /*
     * 输出统一使用 UTF-8，便于 Windows Terminal / PowerShell 管道查看中文。
     */
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdout), _O_U8TEXT);
    _setmode(_fileno(stderr), _O_U8TEXT);

    wchar_t currentDirectory[MAX_PATH] = {};
    const DWORD currentLength = GetCurrentDirectoryW(
        static_cast<DWORD>(sizeof(currentDirectory) / sizeof(currentDirectory[0])),
        currentDirectory);
    if (currentLength == 0 || currentLength >= MAX_PATH) {
        wcscpy_s(currentDirectory, L"<unknown>");
    }

    wprintf(L"=== ShellcodeLoaderPoc ===\n");
    wprintf(L"[*] PID=%lu  当前工作目录=%ls\n",
            GetCurrentProcessId(), currentDirectory);
    wprintf(L"[*] 固定加载当前目录的 payload.bin；请只在隔离测试机/VM 中运行。\n");
    wprintf(L"[*] 提示：驱动默认每 1 ms 采样一次，也可用 NmiShellcodeCtl enable 调整周期。\n");

    std::vector<uint8_t> payload;
    if (!ReadPayload(&payload, L"payload.bin")) {
        return kExitPayloadOpen;
    }
    PrintPreview(payload);

    /*
     * 刻意使用 RWX 私有内存，让 NmiCallbackShellcodeDetector 能观察到
     * MEM_PRIVATE 的可执行 RIP；执行结束后立即 VirtualFree。
     */
    void* code = VirtualAlloc(
        nullptr,
        payload.size(),
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE);
    if (code == nullptr) {
        PrintWin32Error(L"VirtualAlloc(PAGE_EXECUTE_READWRITE)", GetLastError());
        return kExitVirtualAlloc;
    }

    memcpy(code, payload.data(), payload.size());
    FlushInstructionCache(GetCurrentProcess(), code, payload.size());

    wprintf(L"[+] 私有可执行内存 base=%p size=%zu protection=PAGE_EXECUTE_READWRITE\n",
            code, payload.size());
    wprintf(L"[*] 正在创建线程并从 base 开始执行 payload...\n");
    fflush(stdout);

    /* 不再绑定 CPU：payload 线程由 Windows 调度器自由放置。 */
    DWORD threadId = 0;
    HANDLE thread = CreateThread(
        nullptr,
        0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(code),
        nullptr,
        0,
        &threadId);
    if (thread == nullptr) {
        PrintWin32Error(L"CreateThread", GetLastError());
        VirtualFree(code, 0, MEM_RELEASE);
        return kExitThreadCreate;
    }

    wprintf(L"[+] 线程已创建 TID=%lu，等待 payload 返回...\n", threadId);
    fflush(stdout);

    /*
     * 纯用户态诊断：前 10 秒每 100 ms 短暂 SuspendThread 一次，用
     * GetThreadContext 直接读 payload 线程的 RIP，并定期打印该线程的 CPU
     * 时间。它不是堆栈回溯，也不会改变 RIP；目的只是确认该线程到底在私有
     * payload 页里执行，还是在某个映像模块里执行，或者几乎不消耗 CPU。
     * 这组数据可以和驱动 status 的 每 CPU 用户态样本 直接对照。
     */
    const ULONGLONG monitorStart = GetTickCount64();
    const ULONGLONG monitorEnd = monitorStart + 10000ULL;
    ULONGLONG nextSummary = monitorStart + 2000ULL;
    ULONG contextSamples = 0;
    ULONG inPayloadSamples = 0;
    ULONG64 lastRip = 0;
    wchar_t lastRipModule[260] = L"<none>";
    BOOL threadExited = FALSE;

    while (GetTickCount64() < monitorEnd) {
        const DWORD waitResult = WaitForSingleObject(thread, 100);
        if (waitResult == WAIT_OBJECT_0) {
            threadExited = TRUE;
            break;
        }
        if (waitResult != WAIT_TIMEOUT) {
            PrintWin32Error(L"WaitForSingleObject(payload thread, monitoring)", GetLastError());
            CloseHandle(thread);
            VirtualFree(code, 0, MEM_RELEASE);
            return kExitThreadWait;
        }

        if (SuspendThread(thread) != static_cast<DWORD>(-1)) {
            CONTEXT context = {};
            context.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(thread, &context)) {
                contextSamples++;
                lastRip = static_cast<ULONG64>(context.Rip);
                const ULONG64 codeStart =
                    static_cast<ULONG64>(reinterpret_cast<ULONG_PTR>(code));
                const ULONG64 codeEnd = codeStart + static_cast<ULONG64>(payload.size());
                if (lastRip >= codeStart && lastRip < codeEnd) {
                    inPayloadSamples++;
                    wcscpy_s(lastRipModule, L"<payload.bin>");
                } else {
                    GetModuleBaseNameForAddress(
                        static_cast<ULONG_PTR>(context.Rip),
                        lastRipModule,
                        _countof(lastRipModule));
                }
            }
            ResumeThread(thread);
        }

        const ULONGLONG now = GetTickCount64();
        if (now >= nextSummary) {
            FILETIME creationTime = {};
            FILETIME exitTime = {};
            FILETIME kernelTime = {};
            FILETIME userTime = {};
            ULONG64 userMs = 0;
            ULONG64 kernelMs = 0;
            if (GetThreadTimes(thread, &creationTime, &exitTime, &kernelTime, &userTime)) {
                userMs = ((static_cast<ULONG64>(userTime.dwHighDateTime) << 32) |
                          static_cast<ULONG64>(userTime.dwLowDateTime)) / 10000ULL;
                kernelMs = ((static_cast<ULONG64>(kernelTime.dwHighDateTime) << 32) |
                            static_cast<ULONG64>(kernelTime.dwLowDateTime)) / 10000ULL;
            }
            wprintf(
                L"[MON] elapsed=%I64ums ctxSamples=%lu inPayload=%lu "
                L"lastRip=0x%I64X module=%ls userCPU=%I64ums kernelCPU=%I64ums\n",
                now - monitorStart,
                contextSamples,
                inPayloadSamples,
                lastRip,
                lastRipModule,
                userMs,
                kernelMs);
            fflush(stdout);
            nextSummary = now + 2000ULL;
        }
    }

    if (!threadExited) {
        wprintf(L"[*] 10 秒用户态监视结束，继续等待 payload 线程返回（不再读取 RIP）...\n");
        fflush(stdout);
        const DWORD waitResult = WaitForSingleObject(thread, INFINITE);
        if (waitResult != WAIT_OBJECT_0) {
            PrintWin32Error(L"WaitForSingleObject(payload thread)", GetLastError());
            CloseHandle(thread);
            VirtualFree(code, 0, MEM_RELEASE);
            return kExitThreadWait;
        }
    }

    DWORD exitCode = 0;
    if (!GetExitCodeThread(thread, &exitCode)) {
        PrintWin32Error(L"GetExitCodeThread", GetLastError());
        exitCode = 0;
    }
    CloseHandle(thread);

    wprintf(L"[+] payload 线程已返回，线程退出码=0x%08lX。\n", exitCode);
    wprintf(L"[*] 保持进程 %lu ms，然后释放可执行内存并退出。\n", kLingerAfterExitMs);
    fflush(stdout);
    Sleep(kLingerAfterExitMs);

    VirtualFree(code, 0, MEM_RELEASE);
    wprintf(L"[+] 已释放 payload 内存并正常退出。\n");
    return kExitOk;
}
