#include "driver.h"

/*
 * ntifs.h/wdm.h 的公开内核头没有声明这两个 mm 接口：MmCopyVirtualMemory
 * 由 ntoskrnl.lib 导出但没有原型，MEM_IMAGE 只在用户态 winnt.h 中定义。
 * 这里给出与 WDK 文档一致的声明和架构固定值，避免依赖未公开的内核内部头。
 */
NTKERNELAPI
NTSTATUS
MmCopyVirtualMemory(
    _In_ PEPROCESS SourceProcess,
    _In_ PVOID SourceAddress,
    _In_ PEPROCESS TargetProcess,
    _In_ PVOID TargetAddress,
    _In_ SIZE_T BufferSize,
    _In_ KPROCESSOR_MODE PreviousMode,
    _Out_ PSIZE_T ReturnSize
    );

#ifndef MEM_IMAGE
#define MEM_IMAGE 0x01000000UL
#endif

/* WDK 的 MEMORY_INFORMATION_CLASS 只公开了 MemoryBasicInformation。 */
#define NMI_MEMORY_MAPPED_FILENAME_INFORMATION ((MEMORY_INFORMATION_CLASS)2)

/*
 * ============================================================================
 * 应用层判定路径（IRQL = PASSIVE_LEVEL，任意进程上下文）
 * ============================================================================
 *
 * 这里处理的是 NMI 回调在 HIGH_LEVEL 捕获到的“用户态 RIP 快照”。绝不能把
 * 下面的 ZwQueryVirtualMemory、KeStackAttachProcess、MmCopyVirtualMemory 搬进
 * NMI 回调：它们可能触发缺页、附加地址空间或等待，只适合在 PASSIVE_LEVEL
 * 的系统工作线程中执行。
 *
 * 判定标准（启发式，而非恶意代码判决）：
 *   命中 = 被中断时正在执行用户态 RIP，且该 RIP 当前所在页：
 *          MEM_COMMIT、具备执行权限、类型不是 MEM_IMAGE。
 *
 * MEM_IMAGE 是可加载 PE 映像的映射；MEM_PRIVATE / MEM_MAPPED 可执行内存
 * 常见于 JIT、.NET/脚本引擎生成代码、手工映射 PE 以及进程注入 shellcode。
 * 所以本驱动报告的是“非映像可执行内存候选”，需要上层结合进程信誉/模块
 * 列表/字节特征进一步判定，不能仅凭本驱动直接认定恶意。
 */

static
VOID
NmiAddCounter(
    _Inout_ volatile LONG64 *Counter,
    _In_ LONG64 Value
    )
{
    LONG64 old;

    do {
        old = InterlockedCompareExchange64(Counter, 0, 0);
    } while (InterlockedCompareExchange64(Counter, old + Value, old) != old);
}

static
BOOLEAN
NmiIsExecutableProtection(
    _In_ ULONG Protect
    )
{
    ULONG executeMask;

    executeMask = PAGE_EXECUTE |
                  PAGE_EXECUTE_READ |
                  PAGE_EXECUTE_READWRITE |
                  PAGE_EXECUTE_WRITECOPY;

    /*
     * PAGE_GUARD 页在真正执行时会触发异常；PAGE_NOACCESS 也不可能正在执行。
     * 若查询时保护属性已经变成非执行，说明采样到分析之间内存属性发生了变化，
     * 这类采样按“当前不可执行”跳过，报告只保留仍处于可执行状态的候选。
     */
    if ((Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
        return FALSE;
    }
    return ((Protect & executeMask) != 0);
}

static
ULONG
NmiCopyEvidence(
    _In_ PEPROCESS Process,
    _In_ ULONG64 Rip,
    _In_ ULONG64 RegionEnd,
    _Out_writes_bytes_(NMI_SHELLCODE_EVIDENCE_MAX) UCHAR *Evidence
    )
{
    SIZE_T copied = 0;
    ULONG64 available;
    ULONG request;
    NTSTATUS status;

    RtlZeroMemory(Evidence, NMI_SHELLCODE_EVIDENCE_MAX);
    if (RegionEnd <= Rip) {
        return 0;
    }

    available = RegionEnd - Rip;
    request = NMI_SHELLCODE_EVIDENCE_MAX;
    if (available < (ULONG64)request) {
        request = (ULONG)available;
    }
    if (request == 0) {
        return 0;
    }

    /*
     * 仅对已经判定为非映像可执行内存的命中做证据读取，正常映像命中不读，
     * 避免给每个采样增加无谓的高开销路径。此调用可在 PASSIVE_LEVEL 的
     * 任意进程上下文执行；SourceProcess 的引用由调用方通过 PsLookup 持有。
     */
    status = MmCopyVirtualMemory(
        Process,
        (PVOID)(ULONG_PTR)Rip,
        PsGetCurrentProcess(),
        Evidence,
        request,
        KernelMode,
        &copied);
    if (!NT_SUCCESS(status)) {
        return 0;
    }
    if (copied > NMI_SHELLCODE_EVIDENCE_MAX) {
        copied = NMI_SHELLCODE_EVIDENCE_MAX;
    }
    return (ULONG)copied;
}

/*
 * 把一条候选更新到报告环。返回 TRUE 表示这次创建了新报告（而不是增加已有
 * 报告的 HitCount），仅用于一次性 DbgPrint 日志，避免重复命中刷屏。
 * 报告环的替换和去重都在自旋锁下完成；NMI 回调不会经过这里。
 */
static
BOOLEAN
NmiStoreCandidate(
    _Inout_ PNMI_STATE State,
    _In_ const NMI_SHELLCODE_DETECTION *Candidate
    )
{
    KIRQL oldIrql;
    ULONG index;
    ULONG slotIndex;
    PNMI_SHELLCODE_DETECTION existing;
    BOOLEAN addedNew = FALSE;

    KeAcquireSpinLock(&State->Lock, &oldIrql);

    /*
     * 如果分析期间用户关闭了监控，就不再把样本写入报告。统计里的
     * SamplesAnalyzed/CandidateSamples 仍然是实际发生过的累计值。
     */
    if (State->Enabled == 0) {
        KeReleaseSpinLock(&State->Lock, oldIrql);
        return FALSE;
    }

    /*
     * 去重键：进程 + 分配基址 + 内存类型。同一个 VirtualAlloc 区域内即使
     * shellcode 在多个页之间跳转，也只会占一条报告；HitCount 反映反复执行。
     */
    for (index = 0; index < State->ReportCount; index++) {
        existing = &State->Reports[index];
        if (existing->ProcessId == Candidate->ProcessId &&
            existing->AllocationBase == Candidate->AllocationBase &&
            existing->MemoryType == Candidate->MemoryType) {

            existing->HitCount++;
            existing->ThreadId = Candidate->ThreadId;
            existing->ProcessorNumber = Candidate->ProcessorNumber;
            existing->Rip = Candidate->Rip;
            existing->Rsp = Candidate->Rsp;
            existing->Protection = Candidate->Protection;
            existing->AllocationProtect = Candidate->AllocationProtect;
            existing->RegionState = Candidate->RegionState;
            existing->RegionBase = Candidate->RegionBase;
            existing->RegionSize = Candidate->RegionSize;
            existing->LastSeenInterruptTime = Candidate->LastSeenInterruptTime;
            existing->EvidenceLength = Candidate->EvidenceLength;
            existing->SegmentCs = Candidate->SegmentCs;
            existing->Code32 = Candidate->Code32;
            RtlCopyMemory(
                existing->Evidence,
                Candidate->Evidence,
                NMI_SHELLCODE_EVIDENCE_MAX);
            if ((Candidate->LbrOriginFlags &
                 NMI_SHELLCODE_LBR_ORIGIN_KNOWN) != 0) {
                existing->LbrOriginFlags = Candidate->LbrOriginFlags;
                existing->LbrOriginState = Candidate->LbrOriginState;
                existing->LbrOriginAllocationBase =
                    Candidate->LbrOriginAllocationBase;
                existing->LbrFrom = Candidate->LbrFrom;
                existing->LbrTo = Candidate->LbrTo;
                RtlCopyMemory(
                    existing->LbrOriginModule,
                    Candidate->LbrOriginModule,
                    sizeof(existing->LbrOriginModule));
            }

            KeReleaseSpinLock(&State->Lock, oldIrql);
            return FALSE;
        }
    }

    if (State->ReportCount < NMI_REPORT_CAPACITY) {
        slotIndex = State->ReportNext;
        State->ReportCount++;
        addedNew = TRUE;
    } else {
        /*
         * 报告环满后覆盖最旧的槽位，而不是永久丢弃新候选：监控工具更关心
         * 最近出现的执行行为。ReportsDropped 是生命周期累计覆盖次数。
         */
        slotIndex = State->ReportNext;
        State->ReportsDropped++;
        addedNew = TRUE;
    }

    State->ReportsAdded++;
    State->Reports[slotIndex] = *Candidate;
    State->ReportNext = (slotIndex + 1) % NMI_REPORT_CAPACITY;

    KeReleaseSpinLock(&State->Lock, oldIrql);
    return addedNew;
}

static
BOOLEAN
NmiContainsIgnoreCase(
    _In_reads_(BufferChars) const WCHAR *Buffer,
    _In_ ULONG BufferChars,
    _In_z_ const WCHAR *Needle
    )
{
    ULONG needleChars = 0;
    ULONG i;
    ULONG j;

    while (Needle[needleChars] != 0) {
        needleChars++;
    }
    if (needleChars == 0 || BufferChars < needleChars) {
        return FALSE;
    }
    for (i = 0; i + needleChars <= BufferChars; i++) {
        for (j = 0; j < needleChars; j++) {
            WCHAR a = Buffer[i + j];
            WCHAR b = Needle[j];
            if (a >= L'a' && a <= L'z') {
                a = (WCHAR)(a - L'a' + L'A');
            }
            if (b >= L'a' && b <= L'z') {
                b = (WCHAR)(b - L'a' + L'A');
            }
            if (a != b) {
                break;
            }
        }
        if (j == needleChars) {
            return TRUE;
        }
    }
    return FALSE;
}

/*
 * 对 MEM_IMAGE 来源查询 MemoryMappedFilenameInformation，取模块基名，并
 * 用路径里是否包含 "\Windows\" 做 SYSTEM_IMAGE 的粗分类（如 ntdll/clr）。
 * 该函数必须在目标进程上下文中、PASSIVE_LEVEL 调用。
 */
static
BOOLEAN
NmiQueryMappedImageInfo(
    _In_ ULONG64 Address,
    _Out_writes_(NameChars) WCHAR *BaseName,
    _In_ ULONG NameChars,
    _Out_ PBOOLEAN SystemImage
    )
{
    UCHAR buffer[1024];
    PUNICODE_STRING mappedName;
    SIZE_T returnLength = 0;
    NTSTATUS status;
    ULONG chars;
    ULONG i;
    ULONG start;
    ULONG count;
    PUCHAR base = buffer;

    *SystemImage = FALSE;
    RtlZeroMemory(BaseName, (SIZE_T)NameChars * sizeof(WCHAR));
    RtlZeroMemory(buffer, sizeof(buffer));
    status = ZwQueryVirtualMemory(
        NtCurrentProcess(),
        (PVOID)(ULONG_PTR)Address,
        NMI_MEMORY_MAPPED_FILENAME_INFORMATION,
        buffer,
        sizeof(buffer),
        &returnLength);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    mappedName = (PUNICODE_STRING)buffer;
    if (mappedName->Length == 0 ||
        mappedName->Buffer == NULL ||
        (mappedName->Length & 1u) != 0) {
        return FALSE;
    }
    if ((PUCHAR)mappedName->Buffer < base ||
        (PUCHAR)mappedName->Buffer + mappedName->Length > base + sizeof(buffer)) {
        return FALSE;
    }
    chars = mappedName->Length / sizeof(WCHAR);
    *SystemImage = NmiContainsIgnoreCase(
        mappedName->Buffer,
        chars,
        L"\\Windows\\");

    start = 0;
    for (i = 0; i < chars; i++) {
        if (mappedName->Buffer[i] == L'\\') {
            start = i + 1;
        }
    }
    if (start >= chars) {
        start = 0;
    }
    count = chars - start;
    if (count >= NameChars) {
        count = NameChars - 1;
    }
    RtlCopyMemory(
        BaseName,
        mappedName->Buffer + start,
        (SIZE_T)count * sizeof(WCHAR));
    BaseName[count] = 0;
    return TRUE;
}

/*
 * 用 LBR 给单个 RIP 候选做来源归因：
 *   - LBR 条目 0 是最新; 每条是最近执行的 taken branch 的 From -> To;
 *   - 从新到旧找第一条 "To 落在当前候选 MBI 区域，From 在区域外" 的条目；
 *   - From 指向目标进程的 MBI：MEM_IMAGE 查模块名/路径，MEM_PRIVATE 直接
 *     标记为 unbacked/private 来源，MEM_MAPPED 标记为 mapped 来源。
 *
 * 这里只是在已有候选报告上附加字段；找不到跨边界条目时什么都不改，
 * 报告仍由当前 RIP 逻辑生成，所以 LBR 不是硬依赖。
 * LBR 是每 CPU 的最近分支记录，可能来自同一 CPU 上刚刚运行过的其他线程；
 * 调用方已经用当前候选区域约束 To，但归因仍只是辅助线索，不是证明。
 */
static
VOID
NmiAttributeLbrOrigin(
    _Inout_ PNMI_STATE State,
    _In_reads_(1) const NMI_SAMPLE_PAYLOAD *Sample,
    _In_ const MEMORY_BASIC_INFORMATION *CandidateMbi,
    _Inout_ NMI_SHELLCODE_DETECTION *Candidate
    )
{
    ULONG limit;
    ULONG index;
    ULONG64 regionBase;
    ULONG64 regionEnd;

    if (Sample->LbrValidEntries == 0) {
        return;
    }
    limit = Sample->LbrValidEntries;
    if (limit > NMI_LBR_MAX_ENTRIES) {
        limit = NMI_LBR_MAX_ENTRIES;
    }
    regionBase = (ULONG64)(ULONG_PTR)CandidateMbi->BaseAddress;
    regionEnd = regionBase + (ULONG64)CandidateMbi->RegionSize;

    for (index = 0; index < limit; index++) {
        ULONG64 from = Sample->Lbr[index].From;
        ULONG64 to = Sample->Lbr[index].To;
        MEMORY_BASIC_INFORMATION fromMbi;
        SIZE_T returnLength = 0;
        NTSTATUS status;
        ULONG64 allocationBase;

        if (to < regionBase || to >= regionEnd) {
            continue;
        }
        if (from >= regionBase && from < regionEnd) {
            /* 同一区域内部的循环/跳转；继续看更早的跨边界分支。 */
            continue;
        }
        if (from < 0x10000ULL || from > 0x00007FFFFFFFFFFFULL) {
            continue;
        }

        RtlZeroMemory(&fromMbi, sizeof(fromMbi));
        status = ZwQueryVirtualMemory(
            NtCurrentProcess(),
            (PVOID)(ULONG_PTR)from,
            MemoryBasicInformation,
            &fromMbi,
            sizeof(fromMbi),
            &returnLength);
        if (!NT_SUCCESS(status)) {
            continue;
        }
        if (fromMbi.State != MEM_COMMIT ||
            !NmiIsExecutableProtection(fromMbi.Protect)) {
            continue;
        }

        Candidate->LbrFrom = from;
        Candidate->LbrTo = to;
        Candidate->LbrOriginState = fromMbi.Type;
        Candidate->LbrOriginFlags |= NMI_SHELLCODE_LBR_ORIGIN_KNOWN;
        allocationBase = (ULONG64)(ULONG_PTR)fromMbi.AllocationBase;
        if (allocationBase == 0) {
            allocationBase = (ULONG64)(ULONG_PTR)fromMbi.BaseAddress;
        }
        Candidate->LbrOriginAllocationBase = allocationBase;

        if ((ULONG)fromMbi.Type == MEM_IMAGE) {
            BOOLEAN systemImage = FALSE;
            Candidate->LbrOriginFlags |= NMI_SHELLCODE_LBR_ORIGIN_IMAGE;
            if (NmiQueryMappedImageInfo(
                    from,
                    Candidate->LbrOriginModule,
                    (ULONG)RTL_NUMBER_OF(Candidate->LbrOriginModule),
                    &systemImage) &&
                systemImage) {
                Candidate->LbrOriginFlags |=
                    NMI_SHELLCODE_LBR_ORIGIN_SYSTEM_IMAGE;
            }
        } else if ((ULONG)fromMbi.Type == MEM_PRIVATE) {
            Candidate->LbrOriginFlags |= NMI_SHELLCODE_LBR_ORIGIN_PRIVATE;
        } else if ((ULONG)fromMbi.Type == MEM_MAPPED) {
            Candidate->LbrOriginFlags |= NMI_SHELLCODE_LBR_ORIGIN_MAPPED;
        }

        InterlockedIncrement64(&State->LbrAttributedSamples);
        if ((Candidate->LbrOriginFlags & NMI_SHELLCODE_LBR_ORIGIN_IMAGE) != 0) {
            InterlockedIncrement64(&State->LbrOriginImage);
        } else if ((Candidate->LbrOriginFlags &
                    NMI_SHELLCODE_LBR_ORIGIN_PRIVATE) != 0) {
            InterlockedIncrement64(&State->LbrOriginPrivate);
        } else {
            InterlockedIncrement64(&State->LbrOriginOther);
        }
        return;
    }
}

static
VOID
NmiAnalyzeSample(
    _Inout_ PNMI_STATE State,
    _In_reads_(1) const NMI_SAMPLE_PAYLOAD *Sample
    )
{
    PEPROCESS process = NULL;
    KAPC_STATE apcState;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T returnLength = 0;
    NTSTATUS status;
    ULONG64 allocationBase;
    ULONG64 regionBase;
    ULONG64 regionEnd;
    NMI_SHELLCODE_DETECTION candidate;

    InterlockedIncrement64(&State->SamplesAnalyzed);
    if (Sample->LbrValidEntries != 0) {
        InterlockedIncrement64(&State->LbrSamples);
    }

    /*
     * 快照里只有 PID，不持有 EPROCESS 指针。分析线程重新查找并获取引用：
     *   - 进程已退出 => PsLookup 失败，安全跳过；
     *   - 进程仍存活但内存已释放 => 后面的 VirtualQuery 会返回 FREE/失败；
     *   - PID 在采样后被复用 => 极少数情况下会把新进程内存属性当作旧样本，
     *     这是用户态采样器固有的时间差限制，报告仍应视为待复核线索。
     */
    status = PsLookupProcessByProcessId(
        (HANDLE)(ULONG_PTR)Sample->ProcessId,
        &process);
    if (!NT_SUCCESS(status)) {
        InterlockedIncrement64(&State->AnalysisFailures);
        return;
    }

    /*
     * 必须在目标进程的地址空间上下文中查询 RIP 对应的 VAD/MBI。
     * 当前工作线程可以在任意进程上下文运行，所以先附加目标进程。
     */
    RtlZeroMemory(&mbi, sizeof(mbi));
    KeStackAttachProcess(process, &apcState);
    status = ZwQueryVirtualMemory(
        NtCurrentProcess(),
        (PVOID)(ULONG_PTR)Sample->Rip,
        MemoryBasicInformation,
        &mbi,
        sizeof(mbi),
        &returnLength);
    KeUnstackDetachProcess(&apcState);

    if (!NT_SUCCESS(status)) {
        InterlockedIncrement64(&State->AnalysisFailures);
        ObDereferenceObject(process);
        return;
    }

    if (mbi.State != MEM_COMMIT || !NmiIsExecutableProtection(mbi.Protect)) {
        InterlockedIncrement64(&State->NonExecutableSamples);
        ObDereferenceObject(process);
        return;
    }

    if ((ULONG)mbi.Type == MEM_IMAGE) {
        InterlockedIncrement64(&State->ImageSamples);
        ObDereferenceObject(process);
        return;
    }

    /*
     * 到这里：用户态 RIP 落在一个已提交、当前仍可执行、但不是 MEM_IMAGE
     * 的页里。MEM_PRIVATE 是刚分配的 RWX 页、JIT 代码页等的典型类型，
     * MEM_MAPPED 是文件/节映射的候选。两者都作为“待进一步确认”报告。
     */
    InterlockedIncrement64(&State->CandidateSamples);

    RtlZeroMemory(&candidate, sizeof(candidate));
    allocationBase = (ULONG64)(ULONG_PTR)mbi.AllocationBase;
    regionBase = (ULONG64)(ULONG_PTR)mbi.BaseAddress;
    if (allocationBase == 0) {
        allocationBase = regionBase;
    }
    regionEnd = regionBase + (ULONG64)mbi.RegionSize;

    candidate.Version = NMI_SHELLCODE_ABI_VERSION;
    candidate.RecordSize = sizeof(NMI_SHELLCODE_DETECTION);
    candidate.ProcessId = Sample->ProcessId;
    candidate.ThreadId = Sample->ThreadId;
    candidate.ProcessorNumber = Sample->ProcessorNumber;
    candidate.Protection = mbi.Protect;
    candidate.AllocationProtect = mbi.AllocationProtect;
    candidate.MemoryType = mbi.Type;
    candidate.RegionState = mbi.State;
    candidate.HitCount = 1;
    candidate.SegmentCs = Sample->SegmentCs;
    candidate.Code32 = Sample->Code32;
    candidate.Rip = Sample->Rip;
    candidate.Rsp = Sample->Rsp;
    candidate.AllocationBase = allocationBase;
    candidate.RegionBase = regionBase;
    candidate.RegionSize = (ULONG64)mbi.RegionSize;
    candidate.FirstSeenInterruptTime = Sample->InterruptTime;
    candidate.LastSeenInterruptTime = Sample->InterruptTime;

    if (Sample->LbrValidEntries != 0) {
        /*
         * 只在已确认的 RIP 候选上做 LBR 归因（可选、较弱）：重新附加目标
         * 进程，查询 LBR 来源地址的 MBI/模块名，然后继续复制证据字节。
         */
        KeStackAttachProcess(process, &apcState);
        NmiAttributeLbrOrigin(State, Sample, &mbi, &candidate);
        KeUnstackDetachProcess(&apcState);
    }

    candidate.EvidenceLength = NmiCopyEvidence(
        process,
        Sample->Rip,
        regionEnd,
        candidate.Evidence);

    if (NmiStoreCandidate(State, &candidate)) {
        /*
         * 只在新增唯一报告时输出一次内核调试日志；不能放在 NMI 回调中。
         * 这里已经是 PASSIVE_LEVEL，DbgPrintEx 可以安全使用。
         */
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "NmiCallbackShellcodeDetector: candidate pid=%lu tid=%lu cpu=%lu "
            "rip=0x%I64x alloc=0x%I64x prot=0x%lx type=0x%lx\n",
            candidate.ProcessId,
            candidate.ThreadId,
            candidate.ProcessorNumber,
            candidate.Rip,
            candidate.AllocationBase,
            candidate.Protection,
            candidate.MemoryType);
    }

    ObDereferenceObject(process);
}

VOID
NmiDrainAndAnalyze(
    _Inout_ PNMI_STATE State
    )
{
    ULONG cpu;

    for (cpu = 0; cpu < State->ProcessorCount; cpu++) {
        PNMI_CAPTURE_SLOT slot = &State->CpuSlots[cpu];
        LONG64 end = InterlockedCompareExchange64(&slot->PublishedCount, 0, 0);
        LONG64 start = State->NextSequence[cpu];
        LONG64 sequence;

        if (start <= 0) {
            start = 1;
        }

        if (end < start) {
            /*
             * 正常不会发生（PublishedCount 单调递增）；若发生，直接把消费
             * 游标对齐到当前发布位置，不重复分析旧样本。
             */
            State->NextSequence[cpu] = end + 1;
            continue;
        }

        /*
         * 生产者绕环覆盖了读者还没来得及读取的旧样本：跳过被覆盖部分，
         * 仅分析仍在环里的最新 NMI_SAMPLE_RING_SIZE 个样本，并累加丢失数。
         */
        if ((end - start + 1) > (LONG64)NMI_SAMPLE_RING_SIZE) {
            LONG64 missed = (end - start + 1) - (LONG64)NMI_SAMPLE_RING_SIZE;
            NmiAddCounter(&State->RingOverruns, missed);
            start = end - (LONG64)NMI_SAMPLE_RING_SIZE + 1;
        }

        for (sequence = start; sequence <= end; sequence++) {
            PNMI_SAMPLE_ENTRY entry =
                &slot->Entries[(ULONG)((sequence - 1) % NMI_SAMPLE_RING_SIZE)];
            NMI_SAMPLE_PAYLOAD payload;
            LONG64 before;
            LONG64 after;

            /*
             * 读者只有在“读前序列号 == 读后序列号 == 期望序号”时才接受
             * Payload。NMI 写者先清 Sequence、写 Payload、再发布 Sequence，
             * 所以这能检测到环被回绕覆盖时发生的并发修改。
             */
            before = InterlockedCompareExchange64(&entry->Sequence, 0, 0);
            if (before != sequence) {
                continue;
            }

            RtlCopyMemory(&payload, &entry->Payload, sizeof(payload));
            KeMemoryBarrier();

            after = InterlockedCompareExchange64(&entry->Sequence, 0, 0);
            if (after != sequence) {
                continue;
            }

            NmiAnalyzeSample(State, &payload);
        }

        State->NextSequence[cpu] = end + 1;
    }
}
