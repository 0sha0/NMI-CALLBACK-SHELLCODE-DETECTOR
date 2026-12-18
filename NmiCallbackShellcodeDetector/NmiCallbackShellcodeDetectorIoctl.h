#ifndef NMI_CALLBACK_SHELLCODE_DETECTOR_IOCTL_H
#define NMI_CALLBACK_SHELLCODE_DETECTOR_IOCTL_H

/*
 * NmiCallbackShellcodeDetector - 内核驱动与用户态控制程序共享的 ABI。
 *
 * 这个文件只能放跨特权级稳定的常量/结构；不要把 EPROCESS、KIRQL、池标签等
 * 内核私有类型带进来，否则用户态客户端会无法编译。
 */

#if !defined(_KERNEL_MODE)
#include <windows.h>
#include <winioctl.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NMI_SHELLCODE_ABI_VERSION            3u
#define NMI_SHELLCODE_DRIVER_BUILD           0x00010007u
#define NMI_SHELLCODE_MAX_CPUS               64u

/* NMI_SHELLCODE_DETECTION.LbrOriginFlags 位图（LBR 归因的辅助判断） */
#define NMI_SHELLCODE_LBR_ORIGIN_KNOWN        0x00000001u  /* LbrFrom 已解析到有效可执行来源 */
#define NMI_SHELLCODE_LBR_ORIGIN_IMAGE        0x00000002u  /* 来源 MBI.Type == MEM_IMAGE */
#define NMI_SHELLCODE_LBR_ORIGIN_PRIVATE      0x00000004u  /* 来源 MBI.Type == MEM_PRIVATE */
#define NMI_SHELLCODE_LBR_ORIGIN_MAPPED       0x00000008u  /* 来源 MBI.Type == MEM_MAPPED */
#define NMI_SHELLCODE_LBR_ORIGIN_SYSTEM_IMAGE 0x00000010u  /* 来源路径包含 \Windows\，如 ntdll/clr */

#define NMI_SHELLCODE_DEVICE_NAME            L"\\Device\\NmiCallbackShellcodeDetector"
#define NMI_SHELLCODE_SYMLINK_NAME           L"\\DosDevices\\NmiCallbackShellcodeDetector"
#define NMI_SHELLCODE_WIN32_PATH             L"\\\\.\\NmiCallbackShellcodeDetector"

#define NMI_SHELLCODE_DEFAULT_PERIOD_MS      1u
#define NMI_SHELLCODE_MIN_PERIOD_MS          1u
#define NMI_SHELLCODE_MAX_PERIOD_MS          60000u
#define NMI_SHELLCODE_EVIDENCE_MAX           32u

/*
 * IOCTL 约定：
 *   - 使用 METHOD_BUFFERED，输入/输出都先经过 I/O 管理器探测并复制。
 *   - 设备对象使用 SYSTEM + Administrators 的受限 DACL（见 driver.c），
 *     不让普通用户关闭监控或清空证据。
 */
#define IOCTL_NMI_SHELLCODE_GET_STATUS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_NMI_SHELLCODE_GET_DETECTIONS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_NMI_SHELLCODE_CLEAR_DETECTIONS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_NMI_SHELLCODE_SET_CONFIG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)

typedef struct _NMI_SHELLCODE_CONFIG {
    ULONG Version;             /* 必须为 NMI_SHELLCODE_ABI_VERSION */
    ULONG Enabled;             /* 0 = 暂停主动采样，1 = 采样 */
    ULONG SamplingPeriodMs;    /* 每轮向各逻辑 CPU 发送 NMI 的间隔 */
    ULONG Reserved;            /* 必须为 0 */
} NMI_SHELLCODE_CONFIG, *PNMI_SHELLCODE_CONFIG;

/*
 * 诊断信息：每 CPU 的回调次数、用户态采样发布数和作为 NMI 发送者的轮次。
 * 这些计数用于区分：NMI 根本没到该 CPU、到了但没抓到用户态上下文，还是
 * 抓到了但 payload 线程始终与发送者抢同一个 CPU。全部为只读统计。
 */
typedef struct _NMI_SHELLCODE_CPU_DIAGNOSTICS {
    UINT64 CallbackCount;          /* 该 CPU 进入驱动 NMI 回调的总次数 */
    UINT64 UserSamplesPublished;   /* 该 CPU 发布的用户态 RIP 样本数 */
    UINT64 SenderRounds;           /* 工作线程在该 CPU 上发送 NMI 的轮次 */
    UINT64 Reserved;
} NMI_SHELLCODE_CPU_DIAGNOSTICS, *PNMI_SHELLCODE_CPU_DIAGNOSTICS;

/*
 * 状态计数器都是按“生命周期累计”统计，CLEAR_DETECTIONS 不会清零它们。
 * 其中 SamplesAnalyzed 是已经进入 PASSIVE_LEVEL 内存判定的采样数；
 * CandidateSamples 是其中落在“非映像可执行内存”的采样数（包含重复命中）。
 */
typedef struct _NMI_SHELLCODE_STATUS {
    ULONG Version;
    ULONG Enabled;
    ULONG SamplingPeriodMs;
    ULONG ProcessorCount;              /* 当前驱动采样的逻辑 CPU 数（Group 0） */
    ULONG ReportsStored;               /* 当前保留的候选报告数 */
    ULONG ReportCapacity;              /* 报告环容量 */
    ULONG DriverBuild;                 /* NMI_SHELLCODE_DRIVER_BUILD */

    UINT64 CallbackInvocations;        /* NMI 回调总进入次数 */
    UINT64 UserSamplesCaptured;        /* 已写入环形缓冲的用户态 RIP 采样 */
    UINT64 CallbackSkippedNonUser;     /* 被中断上下文是内核态（CS.RPL != 3） */
    UINT64 CallbackSkippedOtherGroup;  /* 不采样的处理器组 */
    UINT64 SamplesAnalyzed;            /* 已尝试判定进程内存的采样 */
    UINT64 ImageSamples;               /* RIP 落在 MEM_IMAGE 可执行页 */
    UINT64 NonExecutableSamples;       /* 采样时 RIP 所在页判为非可执行/未提交 */
    UINT64 CandidateSamples;           /* 非映像可执行内存命中（含重复） */
    UINT64 AnalysisFailures;           /* 进程退出、查询失败等无法判定的采样 */
    UINT64 RingOverruns;               /* 环形缓冲覆盖导致来不及分析而丢失的采样 */
    UINT64 ReportsAdded;               /* 新增的唯一候选报告数 */
    UINT64 ReportsDropped;             /* 报告环满后覆盖掉的旧报告数 */

    UINT64 TotalSamplingRounds;        /* 工作线程实际发送 NMI 的总轮次 */
    NMI_SHELLCODE_CPU_DIAGNOSTICS Cpus[NMI_SHELLCODE_MAX_CPUS];

    ULONG LbrSupported;                /* CPUID 声明支持架构 LBR */
    ULONG LbrEnabledCpus;              /* 成功启用 LBR 的 CPU 数 */
    ULONG LbrDepth;                    /* 实际启用的 LBR 深度，0 = 未启用 */
    ULONG Reserved2;
    UINT64 LbrSamples;                 /* 用户态 RIP 样本中带有效 LBR 条目的数量 */
    UINT64 LbrAttributedSamples;       /* 候选样本中成功归因到跨边界分支的次数 */
    UINT64 LbrOriginImage;             /* 归因来源为可执行 MEM_IMAGE 的次数 */
    UINT64 LbrOriginPrivate;           /* 归因来源为可执行 MEM_PRIVATE 的次数 */
    UINT64 LbrOriginOther;             /* 归因来源为其他/其他内存类型的次数 */
    UINT64 Reserved3;
} NMI_SHELLCODE_STATUS, *PNMI_SHELLCODE_STATUS;

/*
 * 一条候选报告按 (ProcessId, AllocationBase, MemoryType) 去重，重复采样只增加
 * HitCount 并刷新 Rip/Rsp/LastSeenInterruptTime。命中不等于“确定是恶意代码”：
 * JIT、解释器生成代码、共享内存中的可执行段也会命中，见 README 的误报说明。
 */
typedef struct _NMI_SHELLCODE_DETECTION {
    ULONG Version;
    ULONG RecordSize;                  /* sizeof(NMI_SHELLCODE_DETECTION) */
    ULONG ProcessId;
    ULONG ThreadId;
    ULONG ProcessorNumber;
    ULONG Protection;                  /* MEMORY_BASIC_INFORMATION.Protect */
    ULONG AllocationProtect;           /* MEMORY_BASIC_INFORMATION.AllocationProtect */
    ULONG MemoryType;                  /* MEM_PRIVATE / MEM_MAPPED / MEM_IMAGE */
    ULONG RegionState;                 /* MEM_COMMIT 等 */
    ULONG HitCount;
    ULONG EvidenceLength;              /* Evidence 中有效字节数 */
    USHORT SegmentCs;                  /* 被中断上下文的代码段选择子：0x33 / 0x23 */
    UCHAR Code32;                      /* 1 = WOW64 32 位用户态代码 */
    UCHAR Reserved0;

    UINT64 Rip;                        /* 最近一次命中的用户态指令指针 */
    UINT64 Rsp;                        /* 被中断时的用户态栈指针 */
    UINT64 AllocationBase;             /* 所属 VirtualAlloc / 映像分配基址 */
    UINT64 RegionBase;                 /* 命中时 MBI.BaseAddress */
    UINT64 RegionSize;                 /* 命中时 MBI.RegionSize */
    UINT64 FirstSeenInterruptTime;     /* KeQueryInterruptTime()，100ns */
    UINT64 LastSeenInterruptTime;      /* 最近一次命中的中断时间 */

    UCHAR Evidence[NMI_SHELLCODE_EVIDENCE_MAX]; /* 最近一次在 RIP 处读到的字节 */

    /*
     * LBR 辅助归因（不是检测的硬依赖）。
     * 当当前 RIP 命中非映像可执行页时，从 LBR 条目里寻找“目标落在这个
     * 区域、源在区域外”的最近一次跨边界分支。LbrFrom/LbrTo 就是那条
     * 分支；LbrOriginFlags 是来源分类，LbrOriginModule 是 MEM_IMAGE 来源
     * 的模块基名（如 ntdll.dll、clr.dll），否则为空。没有任何匹配时
     * Flags=0，Rip 报告仍照常产生。
     */
    ULONG LbrOriginFlags;              /* NMI_SHELLCODE_LBR_ORIGIN_* 位图 */
    ULONG LbrOriginState;              /* 来源 MBI.Type；0 表示未知 */
    UINT64 LbrOriginAllocationBase;    /* 来源模块/分配的 AllocationBase */
    UINT64 LbrFrom;                    /* 进入候选区域的最近跨边界分支源地址 */
    UINT64 LbrTo;                      /* 该分支目标地址（落在候选区域内） */
    WCHAR LbrOriginModule[64];         /* 来源模块基名（仅 MEM_IMAGE 可能非空） */

} NMI_SHELLCODE_DETECTION, *PNMI_SHELLCODE_DETECTION;

/*
 * GET_DETECTIONS 的可变长输出。调用方分配：
 *   sizeof(NMI_SHELLCODE_DETECTION_BATCH) + (N - 1) * sizeof(NMI_SHELLCODE_DETECTION)
 * 驱动最多填 N 条；ReturnedCount 为实际填写的数量，TotalReports 为当前总数。
 * 若输出缓冲放不下全部报告，可以再次执行 GET_DETECTIONS，或先 CLEAR 后重试。
 */
typedef struct _NMI_SHELLCODE_DETECTION_BATCH {
    ULONG Version;
    ULONG RecordSize;
    ULONG TotalReports;
    ULONG ReturnedCount;
    NMI_SHELLCODE_DETECTION Entries[1];
} NMI_SHELLCODE_DETECTION_BATCH, *PNMI_SHELLCODE_DETECTION_BATCH;

#define NMI_SHELLCODE_BATCH_HEADER_SIZE \
    ((ULONG)FIELD_OFFSET(NMI_SHELLCODE_DETECTION_BATCH, Entries))

#ifdef __cplusplus
}
#endif

#endif /* NMI_CALLBACK_SHELLCODE_DETECTOR_IOCTL_H */
