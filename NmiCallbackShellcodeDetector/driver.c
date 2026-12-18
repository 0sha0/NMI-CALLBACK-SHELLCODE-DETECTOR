#include "driver.h"
#include <intrin.h>

/* 用户态客户端直接用同一 ABI；如果布局被无意改动，在编译期就暴露出来。 */
C_ASSERT(sizeof(NMI_SHELLCODE_STATUS) == 2248);
C_ASSERT(sizeof(NMI_SHELLCODE_DETECTION) == 296);
C_ASSERT(NMI_SHELLCODE_BATCH_HEADER_SIZE == 16);

/* 告诉 WDK 的 SAL/代码分析器这些入口函数的角色与调用约束。 */
DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD NmiDriverUnload;
_Dispatch_type_(IRP_MJ_CREATE)
DRIVER_DISPATCH NmiDispatchCreate;
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH NmiDispatchClose;
_Dispatch_type_(IRP_MJ_CLEANUP)
DRIVER_DISPATCH NmiDispatchCleanup;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
DRIVER_DISPATCH NmiDispatchDeviceControl;

static
VOID
NmiLogEntryFailure(
    _In_z_ PCSTR Stage,
    _In_ NTSTATUS FailureStatus
    )
{
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_ERROR_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] FAIL stage=%s status=0x%08X\n",
        Stage,
        (ULONG)FailureStatus);
}

static
PVOID
NmiResolveSystemRoutine(
    _In_z_ PCWSTR RoutineName
    )
{
    UNICODE_STRING routine;

    RtlInitUnicodeString(&routine, RoutineName);
    return MmGetSystemRoutineAddress(&routine);
}

/*
 * LBR 只是候选 RIP 的辅助归因来源，不是检测硬依赖。
 * DriverEntry 尝试启用；失败/不支持时 LbrEnabledCpus=0，纯 RIP 路径不受
 * 影响。MSR 访问用 SEH 保护，避免错误声明支持的 hypervisor 导致 #GP。
 */
static
BOOLEAN
NmiTryReadMsr(
    _In_ ULONG Msr,
    _Out_ PULONG64 Value
    )
{
    BOOLEAN ok = FALSE;

    __try {
        *Value = __readmsr(Msr);
        ok = TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
    }
    return ok;
}

static
BOOLEAN
NmiTryWriteMsr(
    _In_ ULONG Msr,
    _In_ ULONG64 Value
    )
{
    BOOLEAN ok = FALSE;

    __try {
        __writemsr(Msr, Value);
        ok = TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = FALSE;
    }
    return ok;
}

static
ULONG
NmiDetectArchLbrDepth(VOID)
{
    int regs[4] = {};
    ULONG mask;
    ULONG depth = 0;
    ULONG bit;

    __cpuidex(regs, 0, 0);
    if ((ULONG)regs[0] < 0x1Cu) {
        return 0;
    }
    __cpuidex(regs, 7, 0);
    if (((ULONG)regs[3] & (1UL << 19)) == 0) {
        return 0;
    }
    __cpuidex(regs, 0x1C, 0);
    mask = (ULONG)regs[0] & 0xFFu;
    for (bit = 0; bit < 8; bit++) {
        if ((mask & (1UL << bit)) != 0) {
            depth = (bit + 1) * 8;
        }
    }
    if (depth > NMI_LBR_MAX_ENTRIES) {
        depth = NMI_LBR_MAX_ENTRIES;
    }
    return depth;
}

static
BOOLEAN
NmiArchLbrEnableOnCurrentCpu(
    _Inout_ PNMI_STATE State,
    _In_ ULONG Cpu
    )
{
    ULONG64 originalCtl = 0;
    ULONG64 originalDepth = 0;
    ULONG64 readback = 0;

    if (!NmiTryReadMsr(NMI_ARCH_LBR_CTL_MSR, &originalCtl) ||
        !NmiTryReadMsr(NMI_ARCH_LBR_DEPTH_MSR, &originalDepth)) {
        return FALSE;
    }
    if (!NmiTryWriteMsr(NMI_ARCH_LBR_DEPTH_MSR, State->LbrDepth)) {
        return FALSE;
    }
    if (!NmiTryWriteMsr(NMI_ARCH_LBR_CTL_MSR, NMI_ARCH_LBR_CTL_USER_ONLY)) {
        (VOID)NmiTryWriteMsr(NMI_ARCH_LBR_DEPTH_MSR, originalDepth);
        return FALSE;
    }
    if (!NmiTryReadMsr(NMI_ARCH_LBR_CTL_MSR, &readback) ||
        (readback & NMI_ARCH_LBR_CTL_VALID_MASK) !=
            (NMI_ARCH_LBR_CTL_USER_ONLY & NMI_ARCH_LBR_CTL_VALID_MASK)) {
        (VOID)NmiTryWriteMsr(NMI_ARCH_LBR_CTL_MSR, originalCtl);
        (VOID)NmiTryWriteMsr(NMI_ARCH_LBR_DEPTH_MSR, originalDepth);
        return FALSE;
    }

    State->LbrOriginalCtl[Cpu] = originalCtl;
    State->LbrOriginalDepth[Cpu] = originalDepth;
    InterlockedExchange(&State->LbrCpuEnabled[Cpu], 1);
    return TRUE;
}

VOID
NmiLbrInitialize(
    _Inout_ PNMI_STATE State
    )
{
    KAFFINITY previousAffinity;
    UNICODE_STRING routineName;
    ULONG depth;
    ULONG cpu;
    ULONG enabled = 0;

    depth = NmiDetectArchLbrDepth();
    State->LbrSupported = (depth != 0) ? 1 : 0;
    State->LbrDepth = depth;
    if (depth == 0) {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "NmiCallbackShellcodeDetector: [LBR] not exposed by CPUID (RIP-only mode)\n");
        return;
    }

    RtlInitUnicodeString(&routineName, L"KeSetLastBranchRecordInUse");
    State->KeSetLastBranchRecordInUse =
        (PNMI_KE_SET_LAST_BRANCH_RECORD_IN_USE)MmGetSystemRoutineAddress(&routineName);
    if (State->KeSetLastBranchRecordInUse != NULL) {
        State->KeSetLastBranchRecordInUse(TRUE);
        State->LbrInUseFlagSet = TRUE;
    }

    previousAffinity = KeSetSystemAffinityThreadEx((KAFFINITY)1);
    for (cpu = 0; cpu < State->ProcessorCount; cpu++) {
        if (cpu != 0) {
            (VOID)KeSetSystemAffinityThreadEx((KAFFINITY)((KAFFINITY)1 << cpu));
        }
        if (NmiArchLbrEnableOnCurrentCpu(State, cpu)) {
            enabled++;
        } else {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_WARNING_LEVEL,
                "NmiCallbackShellcodeDetector: [LBR] enable failed on CPU%lu (RIP-only for this CPU)\n",
                cpu);
        }
    }
    KeRevertToUserAffinityThreadEx(previousAffinity);

    State->LbrEnabledCpus = enabled;
    if (enabled == 0) {
        State->LbrDepth = 0;
        if (State->KeSetLastBranchRecordInUse != NULL && State->LbrInUseFlagSet) {
            State->KeSetLastBranchRecordInUse(FALSE);
            State->LbrInUseFlagSet = FALSE;
        }
    }
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        enabled != 0 ? DPFLTR_INFO_LEVEL : DPFLTR_WARNING_LEVEL,
        "NmiCallbackShellcodeDetector: [LBR] attribution helper depth=%lu enabledCpus=%lu/%lu ctl=0x%I64x\n",
        depth,
        enabled,
        State->ProcessorCount,
        (ULONG64)NMI_ARCH_LBR_CTL_USER_ONLY);
}

VOID
NmiLbrCleanup(
    _Inout_ PNMI_STATE State
    )
{
    KAFFINITY previousAffinity;
    ULONG cpu;

    if (State->LbrSupported == 0 && State->LbrEnabledCpus == 0) {
        return;
    }

    if (State->LbrEnabledCpus != 0) {
        previousAffinity = KeSetSystemAffinityThreadEx((KAFFINITY)1);
        for (cpu = 0; cpu < State->ProcessorCount; cpu++) {
            if (cpu != 0) {
                (VOID)KeSetSystemAffinityThreadEx((KAFFINITY)((KAFFINITY)1 << cpu));
            }
            if (InterlockedCompareExchange(&State->LbrCpuEnabled[cpu], 0, 0) != 0) {
                (VOID)NmiTryWriteMsr(NMI_ARCH_LBR_CTL_MSR, State->LbrOriginalCtl[cpu]);
                (VOID)NmiTryWriteMsr(NMI_ARCH_LBR_DEPTH_MSR, State->LbrOriginalDepth[cpu]);
            }
            InterlockedExchange(&State->LbrCpuEnabled[cpu], 0);
        }
        KeRevertToUserAffinityThreadEx(previousAffinity);
    }

    if (State->KeSetLastBranchRecordInUse != NULL && State->LbrInUseFlagSet) {
        State->KeSetLastBranchRecordInUse(FALSE);
        State->LbrInUseFlagSet = FALSE;
    }
    State->LbrEnabledCpus = 0;
    State->LbrDepth = 0;
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [LBR] cleanup complete\n");
}

/*
 * ============================================================================
 * 设备、IOCTL、生命周期（全部在 PASSIVE_LEVEL 的调用方路径）
 * ============================================================================
 *
 * 本驱动只创建一个控制设备，不挂接文件系统或 PnP 栈，也没有用户态 DLL。
 * 用户态通过 DeviceIoControl 读状态/取候选/改配置。NMI 捕获和分析线程的
 * 并发关系见 nmi.c / analysis.c 顶部注释。
 */

static PNMI_STATE g_NmiState = NULL;
static const CHAR g_NmiBuildStamp[] = "1.0.7";

/*
 * 控制接口只允许 SYSTEM 和 Administrators 打开，防止普通用户关闭监控或
 * 清空检测结果。此 GUID 同时作为设备安装类标识（非 PnP 控制设备使用）。
 */
static const GUID g_NmiDeviceClassGuid = {
    0x9e8f6d1a,
    0x7d4b,
    0x4d2c,
    { 0x92, 0xa1, 0x3f, 0x5c, 0x9b, 0x7e, 0x2a, 0x10 }
};

static
NTSTATUS
NmiCompleteSuccess(
    _Inout_ PIRP Irp
    )
{
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS
NmiDispatchCreate(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return NmiCompleteSuccess(Irp);
}

NTSTATUS
NmiDispatchClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return NmiCompleteSuccess(Irp);
}

NTSTATUS
NmiDispatchCleanup(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return NmiCompleteSuccess(Irp);
}

static
VOID
NmiFillStatus(
    _In_ PNMI_STATE State,
    _Out_ PNMI_SHELLCODE_STATUS Status
    )
{
    KIRQL oldIrql;
    ULONG cpu;

    RtlZeroMemory(Status, sizeof(*Status));
    Status->Version = NMI_SHELLCODE_ABI_VERSION;
    Status->DriverBuild = NMI_SHELLCODE_DRIVER_BUILD;
    Status->ProcessorCount = State->ProcessorCount;
    Status->ReportCapacity = NMI_REPORT_CAPACITY;

    KeAcquireSpinLock(&State->Lock, &oldIrql);
    Status->Enabled = (ULONG)(State->Enabled != 0);
    Status->SamplingPeriodMs = State->SamplingPeriodMs;
    Status->ReportsStored = State->ReportCount;
    KeReleaseSpinLock(&State->Lock, oldIrql);

    /*
     * 回调路径可能在读这些计数器的同时继续增加。使用原子读取使每个字段
     * 都是一致的 64 位值；快照各字段之间不要求同一瞬间，状态页只作监控用。
     */
    Status->CallbackInvocations =
        (UINT64)InterlockedCompareExchange64(&State->CallbackInvocations, 0, 0);
    Status->UserSamplesCaptured =
        (UINT64)InterlockedCompareExchange64(&State->UserSamplesCaptured, 0, 0);
    Status->CallbackSkippedNonUser =
        (UINT64)InterlockedCompareExchange64(&State->CallbackSkippedNonUser, 0, 0);
    Status->CallbackSkippedOtherGroup =
        (UINT64)InterlockedCompareExchange64(&State->CallbackSkippedOtherGroup, 0, 0);
    Status->SamplesAnalyzed =
        (UINT64)InterlockedCompareExchange64(&State->SamplesAnalyzed, 0, 0);
    Status->ImageSamples =
        (UINT64)InterlockedCompareExchange64(&State->ImageSamples, 0, 0);
    Status->NonExecutableSamples =
        (UINT64)InterlockedCompareExchange64(&State->NonExecutableSamples, 0, 0);
    Status->CandidateSamples =
        (UINT64)InterlockedCompareExchange64(&State->CandidateSamples, 0, 0);
    Status->AnalysisFailures =
        (UINT64)InterlockedCompareExchange64(&State->AnalysisFailures, 0, 0);
    Status->RingOverruns =
        (UINT64)InterlockedCompareExchange64(&State->RingOverruns, 0, 0);

    KeAcquireSpinLock(&State->Lock, &oldIrql);
    Status->ReportsAdded = State->ReportsAdded;
    Status->ReportsDropped = State->ReportsDropped;
    KeReleaseSpinLock(&State->Lock, oldIrql);

    /*
     * 每 CPU 诊断让 status 可以区分以下情况：
     *   - SenderRounds 分布不均或全为 0：发送 CPU 轮转没有生效/没有采样；
     *   - 某 CPU CallbackCount 很高、UserSamplesPublished 为 0：NMI 到达了
     *     但从未采到该 CPU 的用户态上下文；
     *   - 某 CPU UserSamplesPublished 增长但 CandidateSamples 不增长：样本
     *     进了 PASSIVE 分析，却被判成了 MEM_IMAGE，需要继续看 RIP/MBI。
     */
    Status->TotalSamplingRounds =
        (UINT64)InterlockedCompareExchange64(&State->TotalSamplingRounds, 0, 0);
    for (cpu = 0; cpu < State->ProcessorCount && cpu < NMI_SHELLCODE_MAX_CPUS; cpu++) {
        Status->Cpus[cpu].CallbackCount = (UINT64)InterlockedCompareExchange64(
            &State->CpuSlots[cpu].CallbackCount, 0, 0);
        Status->Cpus[cpu].UserSamplesPublished = (UINT64)InterlockedCompareExchange64(
            &State->CpuSlots[cpu].PublishedCount, 0, 0);
        Status->Cpus[cpu].SenderRounds = (UINT64)InterlockedCompareExchange64(
            &State->SenderRounds[cpu], 0, 0);
    }
    Status->LbrSupported = State->LbrSupported;
    Status->LbrEnabledCpus = State->LbrEnabledCpus;
    Status->LbrDepth = State->LbrDepth;
    Status->LbrSamples = (UINT64)InterlockedCompareExchange64(&State->LbrSamples, 0, 0);
    Status->LbrAttributedSamples =
        (UINT64)InterlockedCompareExchange64(&State->LbrAttributedSamples, 0, 0);
    Status->LbrOriginImage =
        (UINT64)InterlockedCompareExchange64(&State->LbrOriginImage, 0, 0);
    Status->LbrOriginPrivate =
        (UINT64)InterlockedCompareExchange64(&State->LbrOriginPrivate, 0, 0);
    Status->LbrOriginOther =
        (UINT64)InterlockedCompareExchange64(&State->LbrOriginOther, 0, 0);
}

/*
 * GET_STATUS：返回固定大小的状态结构。调用方需要先提供至少
 * sizeof(NMI_SHELLCODE_STATUS) 字节输出缓冲。
 */
static
NTSTATUS
NmiHandleGetStatus(
    _In_ PNMI_STATE State,
    _Out_writes_bytes_(OutputLength) PVOID OutputBuffer,
    _In_ ULONG OutputLength,
    _Out_ PULONG Information
    )
{
    if (OutputLength < sizeof(NMI_SHELLCODE_STATUS) || OutputBuffer == NULL) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    NmiFillStatus(State, (PNMI_SHELLCODE_STATUS)OutputBuffer);
    *Information = sizeof(NMI_SHELLCODE_STATUS);
    return STATUS_SUCCESS;
}

/*
 * GET_DETECTIONS：把受 Lock 保护的报告数组复制到用户提供的可变长缓冲。
 * 若容量不足以放全部报告，只返回能放下的前 ReturnedCount 条；TotalReports
 * 始终告知当前总数，客户端可据此调整缓冲后再次读取。
 */
static
NTSTATUS
NmiHandleGetDetections(
    _In_ PNMI_STATE State,
    _Out_writes_bytes_(OutputLength) PVOID OutputBuffer,
    _In_ ULONG OutputLength,
    _Out_ PULONG Information
    )
{
    PNMI_SHELLCODE_DETECTION_BATCH batch;
    ULONG capacity;
    ULONG total;
    ULONG count;
    KIRQL oldIrql;

    if (OutputLength < NMI_SHELLCODE_BATCH_HEADER_SIZE || OutputBuffer == NULL) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    batch = (PNMI_SHELLCODE_DETECTION_BATCH)OutputBuffer;
    capacity = (OutputLength - NMI_SHELLCODE_BATCH_HEADER_SIZE) /
               (ULONG)sizeof(NMI_SHELLCODE_DETECTION);

    KeAcquireSpinLock(&State->Lock, &oldIrql);
    total = State->ReportCount;
    count = (capacity < total) ? capacity : total;

    batch->Version = NMI_SHELLCODE_ABI_VERSION;
    batch->RecordSize = sizeof(NMI_SHELLCODE_DETECTION);
    batch->TotalReports = total;
    batch->ReturnedCount = count;
    if (count != 0) {
        RtlCopyMemory(
            &batch->Entries[0],
            &State->Reports[0],
            (SIZE_T)count * sizeof(NMI_SHELLCODE_DETECTION));
    }
    KeReleaseSpinLock(&State->Lock, oldIrql);

    *Information = NMI_SHELLCODE_BATCH_HEADER_SIZE +
                   count * (ULONG)sizeof(NMI_SHELLCODE_DETECTION);
    return STATUS_SUCCESS;
}

/*
 * CLEAR_DETECTIONS：只清空当前报告环，不清零生命周期统计计数；
 * 这样安全人员清除旧线索后仍能观察累计采样量是否在增长。
 */
static
NTSTATUS
NmiHandleClearDetections(
    _In_ PNMI_STATE State,
    _Out_ PULONG Information
    )
{
    KIRQL oldIrql;

    KeAcquireSpinLock(&State->Lock, &oldIrql);
    RtlZeroMemory(State->Reports, sizeof(State->Reports));
    State->ReportCount = 0;
    State->ReportNext = 0;
    KeReleaseSpinLock(&State->Lock, oldIrql);

    *Information = 0;
    return STATUS_SUCCESS;
}

/*
 * SET_CONFIG：可同时启停和修改采样周期；返回设置后的配置。
 * 配置写入后唤醒工作线程，使其不必等待旧的超时周期就能看到新配置。
 */
static
NTSTATUS
NmiHandleSetConfig(
    _In_ PNMI_STATE State,
    _In_reads_bytes_(InputLength) PVOID InputBuffer,
    _In_ ULONG InputLength,
    _Out_writes_bytes_(OutputLength) PVOID OutputBuffer,
    _In_ ULONG OutputLength,
    _Out_ PULONG Information
    )
{
    NMI_SHELLCODE_CONFIG config;
    KIRQL oldIrql;

    if (InputBuffer == NULL || InputLength < sizeof(config) ||
        OutputBuffer == NULL || OutputLength < sizeof(config)) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlCopyMemory(&config, InputBuffer, sizeof(config));
    if (config.Version != NMI_SHELLCODE_ABI_VERSION ||
        config.Reserved != 0 ||
        config.Enabled > 1 ||
        config.SamplingPeriodMs < NMI_SHELLCODE_MIN_PERIOD_MS ||
        config.SamplingPeriodMs > NMI_SHELLCODE_MAX_PERIOD_MS) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&State->Lock, &oldIrql);
    State->SamplingPeriodMs = config.SamplingPeriodMs;
    State->Enabled = (LONG)config.Enabled;
    /* 与 NMI 回调的原子读配对：停止后回调不再写入新采样。 */
    InterlockedExchange(&State->CaptureEnabled, config.Enabled ? 1 : 0);
    KeReleaseSpinLock(&State->Lock, oldIrql);

    RtlZeroMemory(OutputBuffer, sizeof(config));
    config.Version = NMI_SHELLCODE_ABI_VERSION;
    config.Reserved = 0;
    RtlCopyMemory(OutputBuffer, &config, sizeof(config));

    KeSetEvent(&State->WakeEvent, IO_NO_INCREMENT, FALSE);

    *Information = sizeof(config);
    return STATUS_SUCCESS;
}

NTSTATUS
NmiDispatchDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp
    )
{
    PIO_STACK_LOCATION irpStack;
    PNMI_STATE state;
    PVOID systemBuffer;
    ULONG inputLength;
    ULONG outputLength;
    ULONG ioControlCode;
    ULONG information = 0;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(DeviceObject);

    irpStack = IoGetCurrentIrpStackLocation(Irp);
    state = g_NmiState;
    systemBuffer = Irp->AssociatedIrp.SystemBuffer;
    inputLength = irpStack->Parameters.DeviceIoControl.InputBufferLength;
    outputLength = irpStack->Parameters.DeviceIoControl.OutputBufferLength;
    ioControlCode = irpStack->Parameters.DeviceIoControl.IoControlCode;

    if (state == NULL) {
        status = STATUS_DEVICE_NOT_READY;
        goto Complete;
    }

    switch (ioControlCode) {
    case IOCTL_NMI_SHELLCODE_GET_STATUS:
        status = NmiHandleGetStatus(
            state,
            systemBuffer,
            outputLength,
            &information);
        break;

    case IOCTL_NMI_SHELLCODE_GET_DETECTIONS:
        status = NmiHandleGetDetections(
            state,
            systemBuffer,
            outputLength,
            &information);
        break;

    case IOCTL_NMI_SHELLCODE_CLEAR_DETECTIONS:
        status = NmiHandleClearDetections(state, &information);
        break;

    case IOCTL_NMI_SHELLCODE_SET_CONFIG:
        status = NmiHandleSetConfig(
            state,
            systemBuffer,
            inputLength,
            systemBuffer,
            outputLength,
            &information);
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

Complete:
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = (ULONG_PTR)information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

/*
 * 逆序释放 DriverEntry 取得的全部资源。允许在初始化中途失败时调用：
 * 各字段为空/未创建则对应步骤自动跳过。
 *
 * 顺序很重要：
 *   1. 先请求工作线程停止并等待它退出，确保它不再调用 HalSendNMI/分析内存；
 *   2. 再注销 NMI 回调，确保 HIGH_LEVEL 路径不会继续触碰 State；
 *   3. 最后才删除设备并释放非分页 State。
 */
static
VOID
NmiTearDown(
    _In_opt_ PNMI_STATE State
    )
{
    if (State == NULL) {
        return;
    }

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [TEARDOWN] begin worker=%p rawHandle=%p callback=%p device=%p\n",
        State->WorkerThread,
        State->WorkerThreadHandle,
        State->NmiRegistrationHandle,
        State->DeviceObject);

    InterlockedExchange(&State->StopRequested, 1);
    KeSetEvent(&State->StopEvent, IO_NO_INCREMENT, FALSE);
    KeSetEvent(&State->WakeEvent, IO_NO_INCREMENT, FALSE);

    if (State->WorkerThread != NULL) {
        KeWaitForSingleObject(
            State->WorkerThread,
            Executive,
            KernelMode,
            FALSE,
            NULL);
        ObDereferenceObject(State->WorkerThread);
        State->WorkerThread = NULL;
    }
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [TEARDOWN] worker stopped\n");

    /*
     * 若 PsCreateSystemThread 成功但 ObReferenceObjectByHandle 失败，只剩
     * 原始线程句柄可等待；正常路径在引用成功后已在本文件下方关闭句柄。
     */
    if (State->WorkerThreadHandle != NULL) {
        ZwWaitForSingleObject(State->WorkerThreadHandle, FALSE, NULL);
        ZwClose(State->WorkerThreadHandle);
        State->WorkerThreadHandle = NULL;
    }

    if (State->NmiRegistrationHandle != NULL) {
        NTSTATUS status = KeDeregisterNmiCallback(State->NmiRegistrationHandle);
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "NmiCallbackShellcodeDetector: KeDeregisterNmiCallback failed 0x%08lx\n",
                status);
        }
        State->NmiRegistrationHandle = NULL;
    }
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [TEARDOWN] NMI callback deregistered\n");

    /* 回调已注销，恢复各 CPU 的 LBR MSR 不会与采样并发。 */
    NmiLbrCleanup(State);

    if (State->SymbolicLinkCreated) {
        UNICODE_STRING symlinkName;
        RtlInitUnicodeString(&symlinkName, NMI_SHELLCODE_SYMLINK_NAME);
        IoDeleteSymbolicLink(&symlinkName);
        State->SymbolicLinkCreated = FALSE;
    }

    if (State->DeviceObject != NULL) {
        IoDeleteDevice(State->DeviceObject);
        State->DeviceObject = NULL;
    }

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [TEARDOWN] complete, freeing NMI_STATE\n");
    ExFreePoolWithTag(State, NMI_POOL_TAG);
}

VOID
NmiDriverUnload(
    _In_ PDRIVER_OBJECT DriverObject
    )
{
    PNMI_STATE state = g_NmiState;

    UNREFERENCED_PARAMETER(DriverObject);

    g_NmiState = NULL;
    NmiTearDown(state);
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    PNMI_STATE state = NULL;
    PDEVICE_OBJECT deviceObject = NULL;
    UNICODE_STRING deviceName;
    UNICODE_STRING symlinkName;
    UNICODE_STRING sddl;
    HANDLE threadHandle = NULL;
    PKTHREAD threadObject = NULL;
    PNMI_EX_ALLOCATE_POOL2 allocatePool2 = NULL;
    PNMI_EX_ALLOCATE_POOL_WITH_TAG allocatePoolWithTag = NULL;
    ULONG processorCount;
    PCSTR failStage = "unknown";
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    /*
     * 启动诊断日志全部在 PASSIVE_LEVEL 的 DriverEntry 路径中输出，绝不放
     * 进 NMI 回调。若连这条 [ENTRY] BEGIN 都看不到，说明驱动在进入
     * DriverEntry 之前就已被加载器/签名/依赖检查拒绝，需查 sc start 错误码
     * 或事件查看器，而不是驱动内部日志。
     */
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] BEGIN DriverObject=%p RegistryPath=%p build=%s\n",
        DriverObject,
        RegistryPath,
        g_NmiBuildStamp);

    /*
     * ExAllocatePool2 是 Win10 2004 才新增的内核导出。先用运行期解析，避免
     * 把它变成导入表硬依赖；解析不到就回退到所有 Windows 10 都有的
     * ExAllocatePoolWithTag。这样旧系统的加载器不会在进入 DriverEntry 前
     * 以 ERROR_PROC_NOT_FOUND (127) 拒绝驱动。
     */
    allocatePool2 = (PNMI_EX_ALLOCATE_POOL2)NmiResolveSystemRoutine(
        L"ExAllocatePool2");
    status = STATUS_INSUFFICIENT_RESOURCES;
    if (allocatePool2 != NULL) {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_INFO_LEVEL,
            "NmiCallbackShellcodeDetector: [ENTRY] ExAllocatePool2 resolved=%p\n",
            allocatePool2);
        state = (PNMI_STATE)allocatePool2(
            POOL_FLAG_NON_PAGED,
            sizeof(NMI_STATE),
            NMI_POOL_TAG);
    } else {
        allocatePoolWithTag =
            (PNMI_EX_ALLOCATE_POOL_WITH_TAG)NmiResolveSystemRoutine(
                L"ExAllocatePoolWithTag");
        if (allocatePoolWithTag != NULL) {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_WARNING_LEVEL,
                "NmiCallbackShellcodeDetector: [ENTRY] ExAllocatePool2 not exported, "
                "fallback=ExAllocatePoolWithTag ptr=%p\n",
                allocatePoolWithTag);
            state = (PNMI_STATE)allocatePoolWithTag(
                NonPagedPoolNx,
                sizeof(NMI_STATE),
                NMI_POOL_TAG);
        } else {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "NmiCallbackShellcodeDetector: [ENTRY] both ExAllocatePool2 and "
                "ExAllocatePoolWithTag are unavailable\n");
            state = NULL;
        }
    }
    if (state == NULL) {
        failStage = "Allocate NMI_STATE";
        NmiLogEntryFailure(failStage, status);
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_ERROR_LEVEL,
            "NmiCallbackShellcodeDetector: [ENTRY] allocation size=%lu bytes tag=0x%08X\n",
            (ULONG)sizeof(NMI_STATE),
            NMI_POOL_TAG);
        return status;
    }
    RtlZeroMemory(state, sizeof(*state));
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] NMI_STATE allocated=%p size=%lu\n",
        state,
        (ULONG)sizeof(NMI_STATE));

    KeInitializeSpinLock(&state->Lock);
    KeInitializeEvent(&state->StopEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&state->WakeEvent, NotificationEvent, FALSE);
    state->SamplingPeriodMs = NMI_SHELLCODE_DEFAULT_PERIOD_MS;
    state->Enabled = 1;
    state->CaptureEnabled = 1;

    /*
     * HalSendNMI 在旧版 Windows 的导出位置与新版不同，也可能是某些精简
     * 内核/虚拟化平台没有的例程。不能硬导入；在 DriverEntry 中解析，若缺失
     * 就带着明确阶段失败，而不是被加载器抢先以 127 拒绝。
     */
    failStage = "ResolveSystemRoutine(HalSendNMI)";
    state->HalSendNMI = (PNMI_HAL_SEND_NMI)NmiResolveSystemRoutine(
        L"HalSendNMI");
    if (state->HalSendNMI == NULL) {
        status = STATUS_PROCEDURE_NOT_FOUND;
        NmiLogEntryFailure(failStage, status);
        goto Fail;
    }
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] HalSendNMI resolved=%p\n",
        state->HalSendNMI);

    /*
     * 当前实现只驱动 Group 0（最多 64 个逻辑处理器）。绝大多数 x64
     * 工作站/服务器虚拟机都在这个范围内；若系统启用了处理器组且 CPU 数
     * 超过 64，Group 1+ 的 NMI 回调会被跳过并计入 CallbackSkippedOtherGroup。
     */
    processorCount = KeQueryActiveProcessorCountEx(0);
    if (processorCount == 0) {
        processorCount = (ULONG)KeQueryActiveProcessorCount(NULL);
    }
    if (processorCount > NMI_MAX_PROCESSORS) {
        processorCount = NMI_MAX_PROCESSORS;
    }
    if (processorCount == 0) {
        status = STATUS_NOT_SUPPORTED;
        failStage = "KeQueryActiveProcessorCountEx(0)";
        NmiLogEntryFailure(failStage, status);
        goto Fail;
    }
    state->ProcessorCount = processorCount;
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] processorCount=%lu maxSlots=%u\n",
        processorCount,
        NMI_MAX_PROCESSORS);

    /* 可选辅助：失败时只记录 LbrEnabledCpus=0，纯 RIP 路径保持不变。 */
    NmiLbrInitialize(state);

    RtlInitUnicodeString(&deviceName, NMI_SHELLCODE_DEVICE_NAME);
    RtlInitUnicodeString(&symlinkName, NMI_SHELLCODE_SYMLINK_NAME);
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");

    /*
     * 使用受限 DACL 创建控制设备，只有 SYSTEM / Administrators 能得到
     * 全部访问权限。文件设备使用 Buffered I/O，资源由 I/O 管理器探测/复制。
     */
    failStage = "IoCreateDeviceSecure";
    status = IoCreateDeviceSecure(
        DriverObject,
        0,
        &deviceName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &sddl,
        &g_NmiDeviceClassGuid,
        &deviceObject);
    if (!NT_SUCCESS(status)) {
        NmiLogEntryFailure(failStage, status);
        goto Fail;
    }
    state->DeviceObject = deviceObject;
    deviceObject->Flags |= DO_BUFFERED_IO;
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] device created=%p\n",
        deviceObject);

    failStage = "IoCreateSymbolicLink";
    status = IoCreateSymbolicLink(&symlinkName, &deviceName);
    if (!NT_SUCCESS(status)) {
        NmiLogEntryFailure(failStage, status);
        goto Fail;
    }
    state->SymbolicLinkCreated = TRUE;
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] symbolic link created\n");

    /*
     * 回调永久注册到卸载为止。注册期间即使主动采样暂停，硬件 NMI 仍会
     * 进入 NmiCaptureCallback；它只返回 TRUE，不访问分页内存，不等待。
     */
    failStage = "KeRegisterNmiCallback";
    state->NmiRegistrationHandle = KeRegisterNmiCallback(
        NmiCaptureCallback,
        state);
    if (state->NmiRegistrationHandle == NULL) {
        status = STATUS_UNSUCCESSFUL;
        NmiLogEntryFailure(failStage, status);
        goto Fail;
    }
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] NMI callback registered handle=%p context=%p\n",
        state->NmiRegistrationHandle,
        state);

    /*
     * NmiCaptureWorker 是系统线程，默认在 PASSIVE_LEVEL 运行。启动前不要
     * 清除 DO_DEVICE_INITIALIZING，否则用户可能在配置/回调尚未完全就绪时
     * 打开设备并下发 IOCTL。
     */
    failStage = "PsCreateSystemThread";
    status = PsCreateSystemThread(
        &threadHandle,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        NmiCaptureWorker,
        state);
    if (!NT_SUCCESS(status)) {
        threadHandle = NULL;
        NmiLogEntryFailure(failStage, status);
        goto Fail;
    }
    state->WorkerThreadHandle = threadHandle;
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] system thread created handle=%p\n",
        threadHandle);

    failStage = "ObReferenceObjectByHandle(worker)";
    status = ObReferenceObjectByHandle(
        threadHandle,
        THREAD_ALL_ACCESS,
        NULL,
        KernelMode,
        (PVOID*)&threadObject,
        NULL);
    if (!NT_SUCCESS(status)) {
        NmiLogEntryFailure(failStage, status);
        goto Fail;
    }
    state->WorkerThread = threadObject;
    threadObject = NULL;
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] worker thread object referenced=%p\n",
        state->WorkerThread);

    ZwClose(threadHandle);
    threadHandle = NULL;
    state->WorkerThreadHandle = NULL;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = NmiDispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = NmiDispatchClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = NmiDispatchCleanup;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = NmiDispatchDeviceControl;
    DriverObject->DriverUnload = NmiDriverUnload;

    g_NmiState = state;
    deviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: loaded, build=%s, sampling %lu logical CPU(s), period=%lums\n",
        g_NmiBuildStamp,
        state->ProcessorCount,
        state->SamplingPeriodMs);

    return STATUS_SUCCESS;

Fail:
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_ERROR_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] cleanup begin stage=%s status=0x%08X state=%p\n",
        failStage,
        (ULONG)status,
        state);

    /*
     * 正常路径在 ObReference 成功后已关闭 threadHandle；失败路径中它可能
     * 仍然有效。把引用对象/原始句柄统一交给 NmiTearDown 处理。
     */
    if (threadHandle != NULL) {
        state->WorkerThreadHandle = threadHandle;
    }
    if (threadObject != NULL) {
        ObDereferenceObject(threadObject);
    }
    if (g_NmiState == state) {
        g_NmiState = NULL;
    }
    NmiTearDown(state);
    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_ERROR_LEVEL,
        "NmiCallbackShellcodeDetector: [ENTRY] FAIL stage=%s status=0x%08X cleanup complete, returning\n",
        failStage,
        (ULONG)status);
    return status;
}
