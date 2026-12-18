#include <windows.h>
#include <winioctl.h>

#include <fcntl.h>
#include <io.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <set>
#include <string>
#include <vector>

#include "NmiCallbackShellcodeDetectorIoctl.h"

namespace {

void PrintLastError(const wchar_t* operation)
{
    const DWORD error = GetLastError();
    fwprintf(stderr, L"%ls 失败，Win32 错误 %lu (0x%08lX)\n", operation, error, error);
}

HANDLE OpenDetector()
{
    HANDLE device = CreateFileW(
        NMI_SHELLCODE_WIN32_PATH,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (device == INVALID_HANDLE_VALUE) {
        PrintLastError(L"打开控制设备");
        if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            fwprintf(stderr, L"请先确认 NmiCallbackShellcodeDetector.sys 已加载。\n");
        } else if (GetLastError() == ERROR_ACCESS_DENIED) {
            fwprintf(stderr, L"控制设备只允许 SYSTEM/Administrators，请用管理员终端。\n");
        }
    }
    return device;
}

bool QueryStatus(HANDLE device, NMI_SHELLCODE_STATUS* status)
{
    DWORD returned = 0;
    ZeroMemory(status, sizeof(*status));

    if (!DeviceIoControl(
            device,
            IOCTL_NMI_SHELLCODE_GET_STATUS,
            nullptr,
            0,
            status,
            sizeof(*status),
            &returned,
            nullptr)) {
        PrintLastError(L"IOCTL_NMI_SHELLCODE_GET_STATUS");
        return false;
    }
    if (returned < sizeof(*status) || status->Version != NMI_SHELLCODE_ABI_VERSION) {
        fwprintf(stderr, L"驱动状态 ABI 不匹配（返回 %lu 字节，version=%lu）。\n",
                 returned, status->Version);
        return false;
    }
    return true;
}

const wchar_t* MemoryTypeName(ULONG type)
{
    switch (type) {
    case MEM_IMAGE:
        return L"MEM_IMAGE";
    case MEM_MAPPED:
        return L"MEM_MAPPED";
    case MEM_PRIVATE:
        return L"MEM_PRIVATE";
    default:
        return L"other";
    }
}

void PrintStatus(const NMI_SHELLCODE_STATUS& s)
{
    wprintf(L"=== NmiCallbackShellcodeDetector 状态 ===\n");
    wprintf(L"%-34ls 0x%08lX (1.0.7 应为 0x00010007)\n", L"驱动构建号", s.DriverBuild);
    wprintf(L"%-34ls %ls\n", L"监控", s.Enabled ? L"启用" : L"暂停");
    wprintf(L"%-34ls %lu ms\n", L"采样周期", s.SamplingPeriodMs);
    wprintf(L"%-34ls %lu（报告容量 %lu）\n", L"逻辑 CPU 数 / 报告容量", s.ProcessorCount, s.ReportCapacity);
    wprintf(L"%-34ls %lu\n", L"当前候选报告数", s.ReportsStored);
    wprintf(L"%-34ls %I64u\n", L"NMI 回调进入次数", s.CallbackInvocations);
    wprintf(L"%-34ls %I64u\n", L"捕获的用户态 RIP 采样数", s.UserSamplesCaptured);
    wprintf(L"%-34ls %I64u\n", L"跳过：被中断上下文是内核态", s.CallbackSkippedNonUser);
    wprintf(L"%-34ls %I64u\n", L"跳过：其它处理器组", s.CallbackSkippedOtherGroup);
    wprintf(L"%-34ls %I64u\n", L"已进入 PASSIVE 内存判定", s.SamplesAnalyzed);
    wprintf(L"%-34ls %I64u\n", L"判定为 MEM_IMAGE 可执行", s.ImageSamples);
    wprintf(L"%-34ls %I64u\n", L"判定为不可执行/未提交", s.NonExecutableSamples);
    wprintf(L"%-34ls %I64u\n", L"非映像可执行内存候选（含重复）", s.CandidateSamples);
    wprintf(L"%-34ls %I64u\n", L"分析失败（进程退出/查询失败）", s.AnalysisFailures);
    wprintf(L"%-34ls %I64u\n", L"环形缓冲覆盖丢失采样", s.RingOverruns);
    wprintf(L"%-34ls %I64u\n", L"生命周期新增报告数", s.ReportsAdded);
    wprintf(L"%-34ls %I64u\n", L"报告环覆盖旧报告数", s.ReportsDropped);
    wprintf(L"\n=== 每 CPU NMI 诊断（总发送轮次=%I64u）===\n", s.TotalSamplingRounds);
    wprintf(L"LBR(辅助归因，不影响是否候选): 支持=%ls 已启用CPU=%lu/%lu 深度=%lu\n",
            s.LbrSupported ? L"是" : L"否",
            s.LbrEnabledCpus,
            s.ProcessorCount,
            s.LbrDepth);
    wprintf(L"LBR: 带LBR条目的用户样本=%I64u 归因成功=%I64u 来源映像=%I64u 来源私有=%I64u 来源其他=%I64u\n",
            s.LbrSamples,
            s.LbrAttributedSamples,
            s.LbrOriginImage,
            s.LbrOriginPrivate,
            s.LbrOriginOther);
    for (ULONG i = 0; i < s.ProcessorCount && i < NMI_SHELLCODE_MAX_CPUS; i++) {
        wprintf(L"CPU%lu: 回调=%I64u 用户态RIP样本=%I64u 作为发送者=%I64u\n",
                i,
                s.Cpus[i].CallbackCount,
                s.Cpus[i].UserSamplesPublished,
                s.Cpus[i].SenderRounds);
    }
}

void PrintEvidence(const NMI_SHELLCODE_DETECTION& d)
{
    wprintf(L"    证据字节 @RIP (%lu): ", d.EvidenceLength);
    for (ULONG i = 0; i < d.EvidenceLength && i < NMI_SHELLCODE_EVIDENCE_MAX; i++) {
        wprintf(L"%02X ", d.Evidence[i]);
    }
    wprintf(L"\n");
}

void PrintDetection(ULONG ordinal, const NMI_SHELLCODE_DETECTION& d)
{
    wprintf(L"[%lu] PID=%lu TID=%lu CPU=%lu 命中=%lu  CS=0x%04X %ls\n",
            ordinal, d.ProcessId, d.ThreadId, d.ProcessorNumber, d.HitCount,
            d.SegmentCs, d.Code32 ? L"(WOW64 32-bit)" : L"(x64)");
    wprintf(L"    RIP=0x%016I64X RSP=0x%016I64X\n", d.Rip, d.Rsp);
    if ((d.LbrOriginFlags & NMI_SHELLCODE_LBR_ORIGIN_KNOWN) != 0) {
        const wchar_t* kind = L"other";
        if ((d.LbrOriginFlags & NMI_SHELLCODE_LBR_ORIGIN_IMAGE) != 0) {
            kind = L"MEM_IMAGE";
        } else if ((d.LbrOriginFlags & NMI_SHELLCODE_LBR_ORIGIN_PRIVATE) != 0) {
            kind = L"MEM_PRIVATE";
        } else if ((d.LbrOriginFlags & NMI_SHELLCODE_LBR_ORIGIN_MAPPED) != 0) {
            kind = L"MEM_MAPPED";
        }
        wprintf(L"    LBR归因: 0x%016I64X -> 0x%016I64X  来源=%ls",
                d.LbrFrom, d.LbrTo, kind);
        if (d.LbrOriginModule[0] != 0) {
            wprintf(L"  模块=%ls", d.LbrOriginModule);
        }
        if ((d.LbrOriginFlags & NMI_SHELLCODE_LBR_ORIGIN_SYSTEM_IMAGE) != 0) {
            wprintf(L"  [Windows映像/系统模块]");
        }
        wprintf(L"\n");
        wprintf(L"    LBR来源分配基址=0x%016I64X flags=0x%lX\n",
                d.LbrOriginAllocationBase, d.LbrOriginFlags);
    } else {
        wprintf(L"    LBR归因: 无（LBR不可用或未找到跨边界分支；不影响此RIP候选）\n");
    }
    wprintf(L"    alloc=0x%I64X region=0x%I64X + 0x%I64X\n",
            d.AllocationBase, d.RegionBase, d.RegionSize);
    wprintf(L"    state=0x%lX type=0x%lX(%ls) protect=0x%lX allocProtect=0x%lX\n",
            d.RegionState, d.MemoryType, MemoryTypeName(d.MemoryType),
            d.Protection, d.AllocationProtect);
    wprintf(L"    firstSeen=%I64u lastSeen=%I64u (100ns since boot)\n",
            d.FirstSeenInterruptTime, d.LastSeenInterruptTime);
    PrintEvidence(d);
}

bool FetchDetections(HANDLE device, std::vector<BYTE>* buffer, NMI_SHELLCODE_DETECTION_BATCH** batch)
{
    NMI_SHELLCODE_STATUS status;
    if (!QueryStatus(device, &status)) {
        return false;
    }

    const ULONG capacity = status.ReportCapacity != 0 ? status.ReportCapacity : 128;
    const size_t bytes = NMI_SHELLCODE_BATCH_HEADER_SIZE +
                         static_cast<size_t>(capacity) * sizeof(NMI_SHELLCODE_DETECTION);
    buffer->assign(bytes, 0);

    DWORD returned = 0;
    if (!DeviceIoControl(
            device,
            IOCTL_NMI_SHELLCODE_GET_DETECTIONS,
            nullptr,
            0,
            buffer->data(),
            static_cast<DWORD>(buffer->size()),
            &returned,
            nullptr)) {
        PrintLastError(L"IOCTL_NMI_SHELLCODE_GET_DETECTIONS");
        return false;
    }
    if (returned < NMI_SHELLCODE_BATCH_HEADER_SIZE) {
        fwprintf(stderr, L"GET_DETECTIONS 返回长度不足。\n");
        return false;
    }

    *batch = reinterpret_cast<NMI_SHELLCODE_DETECTION_BATCH*>(buffer->data());
    if ((*batch)->Version != NMI_SHELLCODE_ABI_VERSION ||
        (*batch)->RecordSize != sizeof(NMI_SHELLCODE_DETECTION)) {
        fwprintf(stderr, L"检测结果 ABI 不匹配。\n");
        return false;
    }
    if ((*batch)->ReturnedCount > capacity) {
        fwprintf(stderr, L"检测结果数量异常。\n");
        return false;
    }
    return true;
}

void PrintUsage()
{
    wprintf(L"用法：\n");
    wprintf(L"  NmiShellcodeCtl status              显示配置和采样统计\n");
    wprintf(L"  NmiShellcodeCtl list                列出当前“非映像可执行内存”候选\n");
    wprintf(L"  NmiShellcodeCtl clear               清空当前候选（不重置累计统计）\n");
    wprintf(L"  NmiShellcodeCtl enable [period_ms]  启用采样，默认 1 ms，可选 1..60000 ms\n");
    wprintf(L"                                      周期 <=50 ms 时用 QPC 忙等保证高精度（会占一个 CPU 核）\n");
    wprintf(L"  NmiShellcodeCtl disable             暂停主动采样\n");
    wprintf(L"  NmiShellcodeCtl watch [interval_ms] 持续轮询，只打印新报告\n");
    wprintf(L"  LBR只对已命中的RIP候选做来源归因；LBR不可用时仍按当前RIP报告。\n");
    wprintf(L"\n注意：报告是“待确认线索”，JIT/脚本引擎等合法可执行私有页也会命中。\n");
}

int CommandList(HANDLE device, bool clearAfter)
{
    std::vector<BYTE> buffer;
    NMI_SHELLCODE_DETECTION_BATCH* batch = nullptr;
    if (!FetchDetections(device, &buffer, &batch)) {
        return 1;
    }

    wprintf(L"当前候选 %lu 条，返回 %lu 条：\n",
            batch->TotalReports, batch->ReturnedCount);
    for (ULONG i = 0; i < batch->ReturnedCount; i++) {
        PrintDetection(i + 1, batch->Entries[i]);
    }

    if (clearAfter) {
        DWORD returned = 0;
        if (!DeviceIoControl(
                device,
                IOCTL_NMI_SHELLCODE_CLEAR_DETECTIONS,
                nullptr,
                0,
                nullptr,
                0,
                &returned,
                nullptr)) {
            PrintLastError(L"IOCTL_NMI_SHELLCODE_CLEAR_DETECTIONS");
            return 1;
        }
        wprintf(L"已清空 %lu 条候选。\n", batch->TotalReports);
    }
    return 0;
}

bool SetConfig(HANDLE device, ULONG enabled, ULONG periodMs)
{
    NMI_SHELLCODE_CONFIG config;
    ZeroMemory(&config, sizeof(config));
    config.Version = NMI_SHELLCODE_ABI_VERSION;
    config.Enabled = enabled;
    config.SamplingPeriodMs = periodMs;

    DWORD returned = 0;
    if (!DeviceIoControl(
            device,
            IOCTL_NMI_SHELLCODE_SET_CONFIG,
            &config,
            sizeof(config),
            &config,
            sizeof(config),
            &returned,
            nullptr)) {
        PrintLastError(L"IOCTL_NMI_SHELLCODE_SET_CONFIG");
        return false;
    }
    wprintf(L"配置成功：监控=%ls，周期=%lu ms。\n",
            config.Enabled ? L"启用" : L"暂停", config.SamplingPeriodMs);
    return true;
}

int CommandWatch(HANDLE device, DWORD intervalMs)
{
    if (intervalMs < 50) {
        intervalMs = 50;
    }

    std::set<std::wstring> seen;
    wprintf(L"开始轮询（%lu ms）；按 Ctrl+C 退出。\n", intervalMs);
    for (;;) {
        std::vector<BYTE> buffer;
        NMI_SHELLCODE_DETECTION_BATCH* batch = nullptr;
        if (!FetchDetections(device, &buffer, &batch)) {
            return 1;
        }

        for (ULONG i = 0; i < batch->ReturnedCount; i++) {
            const NMI_SHELLCODE_DETECTION& d = batch->Entries[i];
            wchar_t key[160];
            swprintf_s(key, L"%lu:%I64u:%I64u", d.ProcessId, d.AllocationBase,
                       d.FirstSeenInterruptTime);
            if (seen.insert(key).second) {
                PrintDetection(static_cast<ULONG>(seen.size()), d);
            }
        }
        fflush(stdout);
        Sleep(intervalMs);
    }
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    /*
     * 统一输出 UTF-8：既能在 Windows Terminal / 新版控制台正确显示中文，
     * 也能在 PowerShell 管道和日志重定向中保留中文，而不是写出 UTF-16 的
     * NUL 交错字节。SetConsoleOutputCP 在非控制台环境下失败可以忽略。
     */
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdout), _O_U8TEXT);
    _setmode(_fileno(stderr), _O_U8TEXT);

    if (argc < 2) {
        PrintUsage();
        return 0;
    }

    const std::wstring command = argv[1];
    if (command == L"help" || command == L"-h" || command == L"--help") {
        PrintUsage();
        return 0;
    }

    HANDLE device = OpenDetector();
    if (device == INVALID_HANDLE_VALUE) {
        return 1;
    }

    int exitCode = 0;
    if (command == L"status") {
        NMI_SHELLCODE_STATUS status;
        if (QueryStatus(device, &status)) {
            PrintStatus(status);
        } else {
            exitCode = 1;
        }
    } else if (command == L"list") {
        exitCode = CommandList(device, false);
    } else if (command == L"clear") {
        exitCode = CommandList(device, true);
    } else if (command == L"enable" || command == L"disable") {
        NMI_SHELLCODE_STATUS status;
        if (!QueryStatus(device, &status)) {
            exitCode = 1;
        } else {
            ULONG period = status.SamplingPeriodMs;
            if (command == L"enable" && argc >= 3) {
                wchar_t* end = nullptr;
                const unsigned long value = wcstoul(argv[2], &end, 10);
                if (end == argv[2] || *end != L'\0' ||
                    value < NMI_SHELLCODE_MIN_PERIOD_MS ||
                    value > NMI_SHELLCODE_MAX_PERIOD_MS) {
                    fwprintf(stderr, L"period_ms 必须是 %u..%u 的整数。\n",
                             NMI_SHELLCODE_MIN_PERIOD_MS, NMI_SHELLCODE_MAX_PERIOD_MS);
                    exitCode = 2;
                } else {
                    period = value;
                }
            }
            if (exitCode == 0 && !SetConfig(device, command == L"enable" ? 1u : 0u, period)) {
                exitCode = 1;
            }
        }
    } else if (command == L"watch") {
        DWORD interval = 1000;
        if (argc >= 3) {
            interval = wcstoul(argv[2], nullptr, 10);
        }
        exitCode = CommandWatch(device, interval);
    } else {
        fwprintf(stderr, L"未知命令：%ls\n", argv[1]);
        PrintUsage();
        exitCode = 2;
    }

    CloseHandle(device);
    return exitCode;
}
