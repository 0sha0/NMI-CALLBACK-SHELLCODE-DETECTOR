#include "driver.h"
#include <intrin.h>

/*
 * ============================================================================
 * NMI 捕获路径（IRQL = HIGH_LEVEL，内核态，运行在 CPU 的 NMI IST3 栈上）
 * ============================================================================
 *
 * 这里要特别区分两种“态”：
 *
 *   1) 当前 CPU 的执行特权级：进入 NMI 后一定是内核态（CPL = 0），
 *      所以绝不能因为我们“现在在驱动里”就认为被中断的线程也是内核线程。
 *
 *   2) 被中断的上下文：可能是用户态线程，也可能是内核线程；只有硬件压栈的
 *      CS.RPL == 3 才说明 RIP/RSP 属于用户态。被中断的用户态 RIP 才是本驱动
 *      需要交给 PASSIVE_LEVEL 去做 VAD/保护属性判定的目标。
 *
 * 整个回调不获取锁、不分配内存、不访问分页内存、不记录日志，也不做任何
 * 虚拟内存查询。虚拟内存查询放到分析线程，因为 ZwQueryVirtualMemory /
 * MmCopyVirtualMemory / 附加进程都要求 IRQL < DISPATCH_LEVEL 且可能触发缺页。
 */

static
LONG64
NmiReadPublished(
    _In_ PNMI_CAPTURE_SLOT Slot
    )
{
    return InterlockedCompareExchange64(&Slot->PublishedCount, 0, 0);
}

static
LONG64
NmiReadCallbackCount(
    _In_ PNMI_CAPTURE_SLOT Slot
    )
{
    return InterlockedCompareExchange64(&Slot->CallbackCount, 0, 0);
}

/*
 * 在 NMI 回调中调用 PsGetCurrentProcessId / PsGetCurrentThreadId：
 * 它们读取“当前 CPU 正在执行的线程”的 CID，NMI 没有切换 CurrentThread，
 * 因此拿到的是被中断线程的 PID/TID。这两个例程是简单的无锁读取；WDK 的
 * 通用 IRQL 标注上限是 DISPATCH_LEVEL，但本回调处于 HIGH_LEVEL，不能调用
 * 它们内部可能出现的等待路径。这里只使用其叶读取语义（内核导出的实现不
 * 获取锁、不分配、不访问分页内存），并把结果直接存进非分页环形缓冲。
 */
BOOLEAN
NTAPI
NmiCaptureCallback(
    _Inout_opt_ PVOID Context,
    _In_ BOOLEAN Handled
    )
{
    PNMI_STATE state = (PNMI_STATE)Context;
    PNMI_CAPTURE_SLOT slot;
    PNMI_SAMPLE_ENTRY entry;
    PNMI_TSS64 tss;
    PNMI_HARDWARE_FRAME frame;
    PROCESSOR_NUMBER processor;
    ULONG_PTR stackTop;
    ULONG64 rip;
    ULONG64 rsp;
    ULONG64 cs;
    ULONG processId;
    ULONG threadId;
    LONG64 sequence;
    ULONG lbrValid;
    ULONG lbrIndex;

    UNREFERENCED_PARAMETER(Handled);

    /*
     * KeRegisterNmiCallback 的文档要求回调返回非 FALSE 才算“已处理”。
     * 无论本驱动当前是否在主动采样，都对 NMI 返回 TRUE，避免 HAL 默认
     * NMI 处理路径因为无人认领而 BugCheck。错误/空上下文也不能返回 FALSE。
     */
    if (state == NULL) {
        return TRUE;
    }

    InterlockedIncrement64(&state->CallbackInvocations);

    /*
     * CaptureEnabled 和 StopRequested 都可能被 PASSIVE_LEVEL 控制路径修改。
     * 这里只用 InterlockedCompareExchange 做原子读，不会等待；即使刚好在
     * 关闭监控的边界上多写入一个采样，也只会成为下一轮可丢弃的数据。
     */
    if (InterlockedCompareExchange(&state->CaptureEnabled, 0, 0) == 0) {
        return TRUE;
    }

    KeGetCurrentProcessorNumberEx(&processor);
    if (processor.Group != 0 || processor.Number >= state->ProcessorCount) {
        InterlockedIncrement64(&state->CallbackSkippedOtherGroup);
        return TRUE;
    }

    slot = &state->CpuSlots[processor.Number];

    /*
     * 定位被中断上下文的硬件帧。
     *
     * x64 上 NMI 使用 TSS.IST3。CPU 进入中断门时把 RSP 切换到 TSS.IST3
     * 指向的栈顶，然后依次压入 SS、RSP、RFLAGS、CS、RIP（栈从高到低增长）。
     * KeGetPcr() 在本 CPU 上返回 KPCR，KPCR.TssBase 是当前 CPU 的 TSS。
     * 因为 TSS.IST3 是“栈顶”，硬件帧的起始地址始终是 Ist3 - sizeof(frame)，
     * 不会因为 C 函数普通调用压栈而改变。
     *
     * 这里只是读取 CPU 自己刚压入的中断栈；NMI 栈是非分页的。仍然对
     * Ist3 做极小的健全性检查，避免异常平台配置导致空/非法指针解引用。
     */
    tss = (PNMI_TSS64)KeGetPcr()->TssBase;
    if (tss == NULL) {
        goto Done;
    }

    stackTop = (ULONG_PTR)tss->Ist3;
    if (stackTop < (ULONG_PTR)(sizeof(NMI_HARDWARE_FRAME) + PAGE_SIZE)) {
        goto Done;
    }

    frame = (PNMI_HARDWARE_FRAME)(stackTop - sizeof(NMI_HARDWARE_FRAME));
    rip = frame->Rip;
    rsp = frame->Rsp;
    cs = frame->Cs;

    /*
     * 先看 CS.RPL。内核态被中断（包括中断了空闲线程、驱动、NMI 处理程序
     * 自身）一律跳过，绝不能把内核 RIP 当成用户态 shellcode。
     *
     * x64 本机用户态 CS = 0x33；WOW64 进程的 32 位用户态线程 CS = 0x23。
     * 两者 RPL 都是 3。再用 canonical user range 做一次范围保护。
     */
    if ((cs & 3) != 3) {
        InterlockedIncrement64(&state->CallbackSkippedNonUser);
        goto Done;
    }
    if (rip < 0x10000ULL || rip > 0x00007FFFFFFFFFFFULL) {
        goto Done;
    }

    processId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    threadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
    if (processId == 0) {
        /* 理论上中断 Idle 线程时 CS.RPL=0；这里是额外的防御。 */
        goto Done;
    }

    /*
     * 单生产者发布。seq 从 1 开始；槽位下标 (seq - 1) % N。
     * 在覆盖旧槽之前先把 Sequence 清 0，并用屏障保证读者不会把正在写的
     * Payload 误认为完整的旧数据。InterlockedExchange64 自带完整屏障，
     * 这里显式 KeMemoryBarrier 让发布顺序对读者更直观。
     */
    sequence = NmiReadPublished(slot) + 1;
    entry = &slot->Entries[(ULONG)((sequence - 1) % NMI_SAMPLE_RING_SIZE)];

    InterlockedExchange64(&entry->Sequence, 0);
    KeMemoryBarrier();

    entry->Payload.Rip = rip;
    entry->Payload.Rsp = rsp;
    entry->Payload.InterruptTime = KeQueryInterruptTime();
    entry->Payload.ProcessId = processId;
    entry->Payload.ThreadId = threadId;
    entry->Payload.SegmentCs = (USHORT)cs;
    entry->Payload.ProcessorNumber = processor.Number;
    entry->Payload.Code32 = ((USHORT)cs == 0x23) ? 1 : 0;
    entry->Payload.LbrValidEntries = 0;
    entry->Payload.Reserved[0] = 0;
    entry->Payload.Reserved[1] = 0;

    /*
     * 可选 LBR 归因：只对真正的用户态样本读 LBR。LBR 配置为只记录用户态
     * 分支，所以 NMI 入口、内核回调自身产生的分支不会写 LBR，读到的仍是
     * 被中断用户线程最近的分支记录。LBR 未启用/读不了的 CPU 上
     * LbrValidEntries=0，后续只走当前 RIP 判定。
     */
    if (InterlockedCompareExchange(
            &state->LbrCpuEnabled[processor.Number], 0, 0) != 0) {
        lbrValid = 0;
        for (lbrIndex = 0;
             lbrIndex < state->LbrDepth && lbrIndex < NMI_LBR_MAX_ENTRIES;
             lbrIndex++) {
            ULONG64 from = __readmsr(NMI_ARCH_LBR_FROM_MSR + lbrIndex);
            ULONG64 to = __readmsr(NMI_ARCH_LBR_TO_MSR + lbrIndex);
            if (from == 0 && to == 0) {
                break;
            }
            entry->Payload.Lbr[lbrValid].From = from;
            entry->Payload.Lbr[lbrValid].To = to;
            lbrValid++;
        }
        entry->Payload.LbrValidEntries = (UCHAR)lbrValid;
    }

    KeMemoryBarrier();
    InterlockedExchange64(&entry->Sequence, sequence);
    InterlockedExchange64(&slot->PublishedCount, sequence);
    InterlockedIncrement64(&state->UserSamplesCaptured);

Done:
    /*
     * 回调完成计数放在最后：分析线程等到 CallbackCount 前进时，本 CPU 的
     * 用户态采样（若有）已经发布到环形缓冲，或者已明确判定为不采样。
     * 即便被中断的是内核/空闲线程、不会产生用户态采样，该计数也会前进，
     * 避免分析线程把“没有用户态样本”误当成“NMI 尚未送达”而空等整个超时窗口。
     */
    InterlockedIncrement64(&slot->CallbackCount);
    return TRUE;
}

/*
 * ============================================================================
 * 主动采样路径（由 PASSIVE_LEVEL 的系统工作线程执行）
 * ============================================================================
 */

static
VOID
NmiSendToAllProcessors(
    _In_ PNMI_STATE State
    )
{
    ULONG cpu;

    for (cpu = 0; cpu < State->ProcessorCount; cpu++) {
        struct _KAFFINITY_EX affinity;

        KeInitializeAffinityEx(&affinity);
        KeAddProcessorAffinityEx(&affinity, (INT)cpu);
        State->HalSendNMI(&affinity);
    }
}

/*
 * 发送 NMI 后，等各 CPU 的 CallbackCount 前进，确认硬件 NMI 已进入并完成
 * 驱动回调（用户态采样此时已发布到环形缓冲）。这不是正确性所需的同步：
 * 迟到的采样会留在环里，下一轮仍会被消费。
 * 等待的原因只是让“一次主动采样”的样本尽量在本次分析里可见，避免
 * 短命进程的样本被延迟到它退出之后。任何 CPU 迟迟不响应也不会无限等。
 */
static
VOID
NmiWaitForRoundDelivery(
    _In_ PNMI_STATE State,
    _In_reads_(State->ProcessorCount) const LONG64 *Before,
    _In_ ULONG PeriodMs
    )
{
    LARGE_INTEGER frequency;
    LARGE_INTEGER start;
    LONGLONG waitTicks;
    ULONG waitMs;
    ULONG cpu;

    /*
     * 高频率采样时不能在这里调用 KeDelayExecutionThread(1ms)：系统定时器
     * 粒度可能把 1ms 睡眠放大成十几毫秒，采样周期就废了。改用 QPC 忙等，
     * 上限取 min(原固定上限, 本轮周期)；等不到的回调会留在环里下一轮消费。
     */
    waitMs = PeriodMs < NMI_DELIVERY_WAIT_MS ? PeriodMs : NMI_DELIVERY_WAIT_MS;
    start = KeQueryPerformanceCounter(&frequency);
    waitTicks = frequency.QuadPart * (LONGLONG)waitMs / 1000;

    for (;;) {
        BOOLEAN allAdvanced = TRUE;

        for (cpu = 0; cpu < State->ProcessorCount; cpu++) {
            if (NmiReadCallbackCount(&State->CpuSlots[cpu]) <= Before[cpu]) {
                allAdvanced = FALSE;
                break;
            }
        }

        if (allAdvanced) {
            return;
        }

        if (KeQueryPerformanceCounter(NULL).QuadPart - start.QuadPart >= waitTicks) {
            return;
        }
        YieldProcessor();
    }
}

/*
 * 用高分辨率性能计数器忙等指定毫秒数。仅用于每轮迁移发送者后的 1ms 稳定
 * 时间和短周期定时等待；Sleep/KeDelayExecutionThread 在默认定时器粒度下
 * 无法稳定提供 1..50ms 的实际周期。
 */
static
VOID
NmiBusyWaitMilliseconds(
    _In_ ULONG Milliseconds
    )
{
    LARGE_INTEGER frequency;
    LARGE_INTEGER start;
    LONGLONG waitTicks;

    if (Milliseconds == 0) {
        return;
    }
    start = KeQueryPerformanceCounter(&frequency);
    waitTicks = frequency.QuadPart * (LONGLONG)Milliseconds / 1000;
    while (KeQueryPerformanceCounter(NULL).QuadPart - start.QuadPart < waitTicks) {
        YieldProcessor();
    }
}

static
VOID
NmiWaitForNextRound(
    _In_ PNMI_STATE State,
    _In_ ULONG PeriodMs,
    _In_ LARGE_INTEGER RoundStart,
    _In_reads_(2) PVOID *WaitObjects
    )
{
    LARGE_INTEGER frequency;
    LARGE_INTEGER now;
    LONGLONG targetTicks;
    LONGLONG elapsedTicks;

    if (PeriodMs == 0) {
        return;
    }

    now = KeQueryPerformanceCounter(&frequency);
    targetTicks = frequency.QuadPart * (LONGLONG)PeriodMs / 1000;
    elapsedTicks = now.QuadPart - RoundStart.QuadPart;
    if (elapsedTicks >= targetTicks) {
        return;
    }

    if (PeriodMs <= NMI_FAST_SPIN_THRESHOLD_MS) {
        for (;;) {
            if (InterlockedCompareExchange(&State->StopRequested, 0, 0) != 0) {
                return;
            }
            if (KeReadStateEvent(&State->WakeEvent) != 0) {
                return;
            }
            now = KeQueryPerformanceCounter(NULL);
            if (now.QuadPart - RoundStart.QuadPart >= targetTicks) {
                return;
            }
            YieldProcessor();
        }
    } else {
        LARGE_INTEGER timeout;
        LONGLONG remainingTicks;
        LONGLONG remaining100ns;

        remainingTicks = targetTicks - elapsedTicks;
        remaining100ns = (remainingTicks * 10000000LL) / frequency.QuadPart;
        if (remaining100ns <= 0) {
            return;
        }
        timeout.QuadPart = -remaining100ns;
        (VOID)KeWaitForMultipleObjects(
            2,
            WaitObjects,
            WaitAny,
            Executive,
            KernelMode,
            FALSE,
            &timeout,
            NULL);
    }
}

VOID
NmiCaptureWorker(
    _In_ PVOID Context
    )
{
    PNMI_STATE state = (PNMI_STATE)Context;
    ULONG round = 0;

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [WORKER] entered state=%p cpuCount=%lu\n",
        state,
        state->ProcessorCount);

    for (;;) {
        LARGE_INTEGER roundStart;
        LONG64 before[NMI_MAX_PROCESSORS];
        PVOID waitObjects[2];
        NTSTATUS waitStatus;
        ULONG periodMs;
        LONG enabled;
        ULONG cpu;
        ULONG senderCpu;
        KIRQL oldIrql;

        if (InterlockedCompareExchange(&state->StopRequested, 0, 0) != 0) {
            break;
        }

        /*
         * 先清 WakeEvent，再读配置。这样如果配置更新发生在读取之后，
         * 它在 KeSetEvent 时设置的事件不会被我们吃掉，下面的等待会立即
         * 返回并重新读取配置。
         */
        KeClearEvent(&state->WakeEvent);

        KeAcquireSpinLock(&state->Lock, &oldIrql);
        periodMs = state->SamplingPeriodMs;
        enabled = state->Enabled;
        KeReleaseSpinLock(&state->Lock, oldIrql);

        waitObjects[0] = &state->StopEvent;
        waitObjects[1] = &state->WakeEvent;
        roundStart = KeQueryPerformanceCounter(NULL);

        if (enabled != 0) {
            /*
             * 关键：工作线程自己所在的那个 CPU 不可能同时执行用户态 payload。
             * 若每轮都在同一个 CPU 上发送 NMI，而待测线程也恰好被调度在这个
             * CPU 上，那么每次唤醒都会先抢占它，接着发给本 CPU 的 NMI 只会
             * 中断内核态的工作线程；另一侧的 payload 永远没有“正在运行”的
             * 采样机会。这在核心数不多、自旋线程与工作线程 ideal CPU 相同的
             * 环境中会稳定发生。
             *
             * 把发送者按 round-robin 方式切到不同 CPU：对于任意一个固定运行
             * 的用户线程，只要它在 N，那么除它自身所在 CPU 上发送的轮次外，
             * 其余轮次都会由别的 CPU 发出 NMI 打断它。配合 ≥2 vCPU 即可在
             * 多个采样周期内稳定覆盖，而不是永远采到同一颗 CPU 的内核态。
             */
            senderCpu = round % state->ProcessorCount;
            (VOID)KeSetSystemAffinityThreadEx((KAFFINITY)((KAFFINITY)1 << senderCpu));
            InterlockedIncrement64(&state->SenderRounds[senderCpu]);
            InterlockedIncrement64(&state->TotalSamplingRounds);
            round++;

            /*
             * 迁移是立即的，但刚刚被抢占的目标 CPU 还需要一个调度时间片来
             * 恢复它上面的用户线程。若立刻发 NMI，可能正好打断该 CPU 的
             * 空闲/内核态过渡；给它 1 ms 稳定时间，再做本轮采样。这里必须
             * 用 QPC 忙等，不能用 KeDelayExecutionThread(1ms)，否则在 1ms
             * 采样周期下会被系统定时器粒度放大成十几毫秒。
             */
            NmiBusyWaitMilliseconds(1);

            for (cpu = 0; cpu < state->ProcessorCount; cpu++) {
                before[cpu] = NmiReadCallbackCount(&state->CpuSlots[cpu]);
            }

            NmiSendToAllProcessors(state);
            NmiWaitForRoundDelivery(state, before, periodMs);

            /*
             * 从这里开始才进入 PASSIVE_LEVEL 的进程虚拟内存分析。
             * NmiCaptureCallback 在这个调用期间仍可能被其他 CPU 上的
             * 硬件 NMI 进入，所以两边的数据通路必须完全分离。
             */
            NmiDrainAndAnalyze(state);
            NmiWaitForNextRound(state, periodMs, roundStart, waitObjects);
        } else {
            /*
             * 暂停采样时不要按 sampling period 轮询；无限等待配置变化或停止。
             * NmiHandleSetConfig / NmiTearDown 会分别置位 WakeEvent / StopEvent。
             */
            waitStatus = KeWaitForMultipleObjects(
                2,
                waitObjects,
                WaitAny,
                Executive,
                KernelMode,
                FALSE,
                NULL,
                NULL);
            if (waitStatus == STATUS_WAIT_0) {
                /* StopEvent 一旦置位就不再清除，线程只退出一次。 */
                break;
            }
        }
    }

    DbgPrintEx(
        DPFLTR_IHVDRIVER_ID,
        DPFLTR_INFO_LEVEL,
        "NmiCallbackShellcodeDetector: [WORKER] exiting\n");
    PsTerminateSystemThread(STATUS_SUCCESS);
}
