#ifndef NMI_CALLBACK_SHELLCODE_DETECTOR_DRIVER_H
#define NMI_CALLBACK_SHELLCODE_DETECTOR_DRIVER_H

/*
 * NmiCallbackShellcodeDetector - 内核侧私有定义。
 *
 * 重要：NMI 回调运行在 HIGH_LEVEL，不能使用分页内存、自旋锁、文件/注册表、
 * 分配器、异常处理或任何会等待的例程。因此回调用到的数据全部内嵌在下面这个
 * 非分页 NMI_STATE 中，环形缓冲也是无锁的单生产者/单消费者结构。
 */

#include <ntifs.h>
#include <wdmsec.h>

#include "NmiCallbackShellcodeDetectorIoctl.h"

#if !defined(_AMD64_)
#error "NmiCallbackShellcodeDetector currently supports x64 only (TSS IST3 / hardware interrupt frame layout)."
#endif

#define NMI_POOL_TAG                 'NCSD'
#define NMI_MAX_PROCESSORS           64u     /* 当前只驱动 Group 0，最多 64 个逻辑 CPU */
#define NMI_SAMPLE_RING_SIZE         32u     /* 每个 CPU 的停机采样环容量 */
#define NMI_REPORT_CAPACITY          128u    /* 去重后的候选报告环容量 */
#define NMI_DELIVERY_WAIT_MS         20u     /* 每轮发送 NMI 后等待回调的宽松上限 */
#define NMI_FAST_SPIN_THRESHOLD_MS   50u     /* 小于该周期用忙等获得高精度，不用系统定时器 */
#define NMI_LBR_MAX_ENTRIES          32u     /* Alder Lake 最大架构 LBR 深度 */

/*
 * Intel Architectural LBR（Alder Lake / CPUID.7.0:EDX[19]）。
 * 只置 USR（不置 OS），使 NMI 入口和驱动回调的内核分支不会覆盖 LBR 栈里
 * 最近一次用户态执行的 taken-branch 记录。LBR 仅用于给当前 RIP 命中做
 * 来源归因，LBR 启用失败时仍保留纯 RIP 检测路径。
 */
#define NMI_ARCH_LBR_CTL_MSR         0x14CEu
#define NMI_ARCH_LBR_DEPTH_MSR       0x14CFu
#define NMI_ARCH_LBR_FROM_MSR        0x1500u
#define NMI_ARCH_LBR_TO_MSR          0x1600u
#define NMI_ARCH_LBR_CTL_ENABLE      0x0000000000000001ULL
#define NMI_ARCH_LBR_CTL_OS          0x0000000000000002ULL
#define NMI_ARCH_LBR_CTL_USR         0x0000000000000004ULL
#define NMI_ARCH_LBR_CTL_CALLSTACK   0x0000000000000008ULL
#define NMI_ARCH_LBR_CTL_BRANCHES    0x00000000007F0000ULL
#define NMI_ARCH_LBR_CTL_USER_ONLY   \
    (NMI_ARCH_LBR_CTL_ENABLE | NMI_ARCH_LBR_CTL_USR | NMI_ARCH_LBR_CTL_BRANCHES)
#define NMI_ARCH_LBR_CTL_VALID_MASK  \
    (NMI_ARCH_LBR_CTL_ENABLE | NMI_ARCH_LBR_CTL_OS | NMI_ARCH_LBR_CTL_USR | \
     NMI_ARCH_LBR_CTL_CALLSTACK | NMI_ARCH_LBR_CTL_BRANCHES)

/*
 * WDK 只公开了 KAFFINITY_EX 的不透明指针，没有公开其布局。
 * KeInitializeAffinityEx/KeAddProcessorAffinityEx/HalSendNMI 是 ntoskrnl/hal
 * 的导出例程；这里采用与 ac-master 相同的、足以覆盖 Windows 最大处理器组的
 * 固定布局。只用于 Group 0 的 0..63 号 CPU。
 */
struct _KAFFINITY_EX {
    USHORT Count;
    USHORT Size;
    ULONG Reserved;
    ULONGLONG Bitmap[20];
};

NTKERNELAPI
VOID
KeInitializeAffinityEx(
    _Out_ PKAFFINITY_EX Affinity
    );

NTKERNELAPI
VOID
KeAddProcessorAffinityEx(
    _Inout_ PKAFFINITY_EX Affinity,
    _In_ INT ProcessorNumber
    );

/*
 * HalSendNMI 没有出现在公开 WDK 头文件中，而且它在不同 Windows 版本中的
 * 位置不同（旧版在 HAL.dll，Win10 2004+ 同时由 ntoskrnl 导出）。不能把它
 * 做成硬导入，否则在相应导出缺失的系统上会在加载阶段以 ERROR_PROC_NOT_FOUND
 * (127) 失败，根本进不到 DriverEntry。统一在 PASSIVE_LEVEL 用
 * MmGetSystemRoutineAddress 解析后存入 State。
 */
typedef VOID
(NTAPI *PNMI_HAL_SEND_NMI)(
    _In_ PKAFFINITY_EX Affinity
    );

/*
 * ExAllocatePool2 同样是 Win10 2004 才新增的导出。旧版系统用
 * ExAllocatePoolWithTag 回退，避免在导入解析阶段就加载失败。
 */
typedef PVOID
(NTAPI *PNMI_EX_ALLOCATE_POOL2)(
    _In_ POOL_FLAGS Flags,
    _In_ SIZE_T NumberOfBytes,
    _In_ ULONG Tag
    );

typedef PVOID
(NTAPI *PNMI_EX_ALLOCATE_POOL_WITH_TAG)(
    _In_ POOL_TYPE PoolType,
    _In_ SIZE_T NumberOfBytes,
    _In_ ULONG Tag
    );

typedef VOID
(NTAPI *PNMI_KE_SET_LAST_BRANCH_RECORD_IN_USE)(
    _In_ BOOLEAN InUse
    );

/*
 * 硬件在进入 NMI 时切换到 TSS.IST3 指向的中断栈，并在栈顶压入 5 个 64 位
 * 值：RIP、CS、RFLAGS、RSP、SS。TSS 的布局由 CPU 架构固定，不能按 C 的
 * 自然对齐来定义，所以必须 pack(1)。它和 ac-master 的 TSS_IST_OFFSET 对应。
 */
#pragma pack(push, 1)
typedef struct _NMI_TSS64 {
    ULONG Reserved0;
    ULONG64 Rsp0;
    ULONG64 Rsp1;
    ULONG64 Rsp2;
    ULONG64 Reserved1;
    ULONG64 Ist1;
    ULONG64 Ist2;
    ULONG64 Ist3;
    ULONG64 Ist4;
    ULONG64 Ist5;
    ULONG64 Ist6;
    ULONG64 Ist7;
    ULONG64 Reserved2;
    USHORT Reserved3;
    USHORT IoMapBase;
} NMI_TSS64, *PNMI_TSS64;
#pragma pack(pop)

C_ASSERT(FIELD_OFFSET(NMI_TSS64, Ist3) == 0x34);
C_ASSERT(FIELD_OFFSET(NMI_TSS64, IoMapBase) == 0x66);

typedef struct _NMI_HARDWARE_FRAME {
    ULONG64 Rip;
    ULONG64 Cs;
    ULONG64 RFlags;
    ULONG64 Rsp;
    ULONG64 Ss;
} NMI_HARDWARE_FRAME, *PNMI_HARDWARE_FRAME;

C_ASSERT(sizeof(NMI_HARDWARE_FRAME) == 0x28);

typedef struct _NMI_LBR_PAIR {
    ULONG64 From;
    ULONG64 To;
} NMI_LBR_PAIR;

/*
 * 这是从 NMI 回调交给 PASSIVE_LEVEL 分析线程的快照。它不包含任何内核指针；
 * PID/TID 只是标识符，真正查询进程虚拟内存时会重新 PsLookupProcessByProcessId
 * 并获取进程引用，避免在 NMI 中引用/解引用对象带来的生命周期问题。
 */
typedef struct _NMI_SAMPLE_PAYLOAD {
    ULONG64 Rip;               /* 被中断上下文的 RIP；仅当 SegmentCs.RPL == 3 才是用户态 */
    ULONG64 Rsp;               /* 被中断上下文的 RSP */
    ULONG64 InterruptTime;     /* KeQueryInterruptTime()，100ns 单位 */
    ULONG ProcessId;
    ULONG ThreadId;
    USHORT SegmentCs;          /* 0x33 = x64 用户态；0x23 = WOW64 用户态；RPL 0 = 内核态 */
    USHORT ProcessorNumber;    /* Group 0 内的 CPU 编号 */
    UCHAR Code32;              /* 1 = WOW64 32 位代码 */
    UCHAR LbrValidEntries;     /* 本样本从 IA32_LBR_0.. 读到的有效条目数 */
    UCHAR Reserved[2];
    NMI_LBR_PAIR Lbr[NMI_LBR_MAX_ENTRIES];
} NMI_SAMPLE_PAYLOAD, *PNMI_SAMPLE_PAYLOAD;

C_ASSERT(sizeof(NMI_SAMPLE_PAYLOAD) == 0x228);

/*
 * 每个 CPU 一个单生产者（该 CPU 的 NMI 回调，硬件保证同一 CPU 上 NMI 不会
 * 嵌套）/单消费者（分析线程）的环形缓冲。Sequence 是发布标志：
 *
 *   写者: 先把旧 Sequence 置 0 -> 写 Payload -> 内存屏障 -> Sequence = seq
 *   读者: 读 Sequence == seq -> 复制 Payload -> 内存屏障 -> 再读仍 == seq
 *
 * 只有两次校验都成功才使用该采样，因此读者不会拿到被后续采样半覆盖的数据。
 * PublishedCount 在 Sequence 发布之后再更新，表示已经写出的最新序号。
 */
typedef struct _NMI_SAMPLE_ENTRY {
    volatile LONG64 Sequence;
    NMI_SAMPLE_PAYLOAD Payload;
} NMI_SAMPLE_ENTRY, *PNMI_SAMPLE_ENTRY;

C_ASSERT(sizeof(NMI_SAMPLE_ENTRY) % 8 == 0);

typedef struct _NMI_CAPTURE_SLOT {
    volatile LONG64 CallbackCount;     /* 本 CPU 进入驱动回调的次数（无论是否用户态） */
    volatile LONG64 PublishedCount;    /* 仅在 NMI 回调（本 CPU）中写 */
    NMI_SAMPLE_ENTRY Entries[NMI_SAMPLE_RING_SIZE];
} NMI_CAPTURE_SLOT, *PNMI_CAPTURE_SLOT;

typedef struct _NMI_STATE {
    /*
     * Lock 只保护配置和报告数组，供 PASSIVE_LEVEL 的 IOCTL/分析线程使用。
     * NMI 回调绝对不会获取它；否则会与正持有它的中断上下文死锁。
     */
    KSPIN_LOCK Lock;
    ULONG SamplingPeriodMs;
    LONG Enabled;
    volatile LONG CaptureEnabled;      /* NMI 回调在 HIGH_LEVEL 只读这个标志 */
    volatile LONG StopRequested;

    KEVENT StopEvent;
    KEVENT WakeEvent;

    HANDLE WorkerThreadHandle;
    PKTHREAD WorkerThread;
    PVOID NmiRegistrationHandle;
    PNMI_HAL_SEND_NMI HalSendNMI;      /* DriverEntry 解析成功后才启动工作线程 */
    PNMI_KE_SET_LAST_BRANCH_RECORD_IN_USE KeSetLastBranchRecordInUse;
    BOOLEAN LbrInUseFlagSet;
    ULONG LbrSupported;
    ULONG LbrEnabledCpus;
    ULONG LbrDepth;
    volatile LONG LbrCpuEnabled[NMI_MAX_PROCESSORS];
    ULONG64 LbrOriginalCtl[NMI_MAX_PROCESSORS];
    ULONG64 LbrOriginalDepth[NMI_MAX_PROCESSORS];
    PDEVICE_OBJECT DeviceObject;
    ULONG ProcessorCount;
    BOOLEAN SymbolicLinkCreated;

    /* NMI 回调唯一会写的采样区；必须是非分页内存。 */
    NMI_CAPTURE_SLOT CpuSlots[NMI_MAX_PROCESSORS];
    /* 诊断：工作线程实际发送 NMI 的轮次（总计和按发送 CPU 分布）。 */
    volatile LONG64 TotalSamplingRounds;
    volatile LONG64 SenderRounds[NMI_MAX_PROCESSORS];
    /* 分析线程维护的每 CPU 消费游标；只由 NmiCaptureWorker 读写。 */
    LONG64 NextSequence[NMI_MAX_PROCESSORS];

    /* 去重后的候选报告环，由 Lock 保护。 */
    NMI_SHELLCODE_DETECTION Reports[NMI_REPORT_CAPACITY];
    ULONG ReportCount;
    ULONG ReportNext;
    UINT64 ReportsAdded;
    UINT64 ReportsDropped;

    /* 只增不减的统计量。NMI 回调使用 Interlocked*，读取时也用 Interlocked*。 */
    volatile LONG64 CallbackInvocations;
    volatile LONG64 UserSamplesCaptured;
    volatile LONG64 CallbackSkippedNonUser;
    volatile LONG64 CallbackSkippedOtherGroup;
    volatile LONG64 SamplesAnalyzed;
    volatile LONG64 ImageSamples;
    volatile LONG64 NonExecutableSamples;
    volatile LONG64 CandidateSamples;
    volatile LONG64 AnalysisFailures;
    volatile LONG64 RingOverruns;
    volatile LONG64 LbrSamples;
    volatile LONG64 LbrAttributedSamples;
    volatile LONG64 LbrOriginImage;
    volatile LONG64 LbrOriginPrivate;
    volatile LONG64 LbrOriginOther;
} NMI_STATE, *PNMI_STATE;

/*
 * NMI 回调的返回约定：返回 TRUE 表示本驱动“处理”了这次 NMI，系统不会再调用
 * HAL 默认的 NMI 处理器（默认通常会导致 BUGCHECK）。驱动注册后对所有 NMI
 * 都返回 TRUE，并忽略 Handled，避免无关的硬件 NMI 被误报成蓝屏。
 */
BOOLEAN
NTAPI
NmiCaptureCallback(
    _Inout_opt_ PVOID Context,
    _In_ BOOLEAN Handled
    );

/* 分析线程：周期性发送 NMI、等待本轮发布、然后进入 PASSIVE_LEVEL 内存判定。 */
VOID
NmiCaptureWorker(
    _In_ PVOID Context
    );

/* 读取各 CPU 环形缓冲的新采样并完成进程虚拟内存分类。只能在 PASSIVE_LEVEL 调用。 */
VOID
NmiDrainAndAnalyze(
    _Inout_ PNMI_STATE State
    );

/* 可选架构 LBR：仅用于候选 RIP 的来源归因，失败时驱动退回纯 RIP 检测。 */
VOID
NmiLbrInitialize(
    _Inout_ PNMI_STATE State
    );

VOID
NmiLbrCleanup(
    _Inout_ PNMI_STATE State
    );

#endif /* NMI_CALLBACK_SHELLCODE_DETECTOR_DRIVER_H */
