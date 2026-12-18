# NmiCallbackShellcodeDetector

Windows x64 内核驱动 + 用户态控制工具：通过 **NMI 回调**采样各逻辑 CPU 上正在执行的用户态 RIP，找出执行在**非映像可执行内存**中的线程；可选使用 Intel 架构 **LBR 最近分支记录**对已命中的 RIP 候选做来源归因。

> 研究/取证 PoC，不是生产级 EDR。报告表示“非映像可执行内存执行候选”，不等于恶意代码：JIT、解释器、脚本引擎和合法的可执行映射也会命中。执行任意机器码有风险，**只在隔离测试机/VM 中使用**，并确保你有权测试目标系统。

## 特性

- 通过 `KeRegisterNmiCallback` 接 NMI，在 `HIGH_LEVEL` 读取 `KPCR->TssBase->Ist3` 硬件帧中的真实用户态 RIP/CS/RSP。
- 只接受 `CS.RPL == 3` 的上下文（x64 `0x33`，WOW64 `0x23`），内核态和空闲线程不进入判定。
- PASSIVE 工作线程重新查询目标进程的 MBI：`MEM_COMMIT` + 可执行 + `Type != MEM_IMAGE` 才生成候选；不做全空间 VAD 扫描，不做栈回溯。
- 每 CPU 非分页单生产者/单消费者环形缓冲，NMI 回调中不加锁、不分配、不查询分页内存。
- 低延迟采样：默认/最小采样周期 1 ms；周期不超过 50 ms 时用 QPC 忙等代替系统定时器。采样线程会占用一个逻辑 CPU。
- 可选 Intel Architectural LBR（`CPUID.7.0:EDX[19]`）辅助归因：找到“从区域外跳入当前候选区域”的最近跨边界分支，判断来源是映像模块还是私有/unbacked 页。LBR 不可用或不匹配时，RIP 候选照常保留。
- 候选按 `(ProcessId, AllocationBase, MemoryType)` 去重，保留最多 32 字节执行现场证据。
- 控制工具支持 `status` / `list` / `watch` / `enable` / `disable` / `clear`。
- 测试加载器从当前目录读取 `payload.bin`，在自身的 `PAGE_EXECUTE_READWRITE` 私有页里创建线程执行，并可选地监视该线程 RIP。

## 工作原理

```text
DriverEntry
  ├─ 分配并清零非分页 NMI_STATE（默认周期 1 ms，默认启用采样）
  ├─ 运行期解析 HalSendNMI
  ├─ NmiLbrInitialize（可选，失败不影响 RIP 检测）
  ├─ 创建受限 DACL 控制设备 + 符号链接
  ├─ KeRegisterNmiCallback(NmiCaptureCallback)
  └─ PsCreateSystemThread(NmiCaptureWorker)

NmiCaptureWorker（PASSIVE）
  ├─ 轮转发送 NMI 的 CPU
  ├─ 约 1 ms 稳定等待（QPC 忙等）
  ├─ HalSendNMI → 所有 Group 0 逻辑 CPU
  ├─ NmiCaptureCallback（HIGH_LEVEL）发布用户态样本
  ├─ 等回调计数（预算 min(20 ms, period)）
  ├─ NmiDrainAndAnalyze（PASSIVE）
  └─ 按周期等待下一轮（≤50 ms 用 QPC 忙等）
```

NMI 回调只做三件事：读硬件帧、验证用户态 RIP、发布样本（附 PID/TID 和可选 LBR 条目）。完整流程见 [DRIVER_FLOW.md](DRIVER_FLOW.md)。

### 当前 RIP 判定

| 条件 | 计数 | 结果 |
|---|---|---|
| 进程查找/内存查询失败 | `AnalysisFailures` | 丢弃 |
| `State != MEM_COMMIT`、不可执行、`PAGE_GUARD`/`PAGE_NOACCESS` | `NonExecutableSamples` | 丢弃 |
| `Type == MEM_IMAGE` | `ImageSamples` | 不报告 |
| 已提交、可执行、`Type != MEM_IMAGE` | `CandidateSamples` | 生成/更新候选报告 |

典型候选是 `MEM_PRIVATE` 的 RWX/RX 页（JIT、手工映射、shellcode），也可能包含 `MEM_MAPPED` 可执行页。报告带 PID/TID/CPU、RIP/RSP、保护属性、分配/区域基址、首次/最近时间和最多 32 字节证据。

### LBR 辅助归因

LBR 不是“上一条指令”：它是每个逻辑 CPU 最近最多 32 条已执行 **taken branch** 的 `From -> To` 记录（普通顺序指令不记录）。驱动只对已经命中的 RIP 候选做归因：

1. 从 LBR 最新条目（index 0）向旧扫描；
2. 找第一条 `To` 落在当前候选 MBI 区域、而 `From` 在该区域外的跨边界分支；区域内部循环/跳转会被跳过；
3. 查询 `From` 的 MBI：`MEM_IMAGE` 会取模块基名；路径含 `\Windows\` 时加 `SYSTEM_IMAGE`；`MEM_PRIVATE`、`MEM_MAPPED` 分别标记；
4. 找不到匹配、LBR 未启用或当前 VM 不暴露 LBR 时，`LbrOriginFlags = 0`，**报告仍然保留**。

`LbrOriginFlags` 取值（定义在 `NmiCallbackShellcodeDetectorIoctl.h`）：

| Flag | 含义 |
|---|---|
| `KNOWN` | 找到并解析了有效的可执行来源 |
| `IMAGE` | 来源为 `MEM_IMAGE` |
| `PRIVATE` | 来源为 `MEM_PRIVATE`（私有/unbacked 可执行页） |
| `MAPPED` | 来源为 `MEM_MAPPED` |
| `SYSTEM_IMAGE` | 来源模块路径含 `\Windows\`（如 `ntdll.dll`、`clr.dll`） |

用法提示：

- `KNOWN + PRIVATE/MAPPED`：来源本身是未映像映射的可执行页，高优先级复核；
- `KNOWN + IMAGE + SYSTEM_IMAGE`：可能是合法 JIT，也可能只是 shellcode 的系统模块入口跳板（例如 `CreateThread` 的第一跳常常来自 `ntdll`）；
- `SYSTEM_IMAGE` **不是自动白名单**，驱动不会因为来源是系统模块就删除报告；分层判定应结合模块名、进程信誉和实际数据。

LBR 是每逻辑 CPU 的历史，不是每线程独立保存；可能混入同一 CPU 上相邻运行线程的分支，也可能没有命中。它只是辅助线索，不替代当前 RIP 证据。

## 仓库结构

```text
.
├─ NmiCallbackShellcodeDetector.sln
├─ README.md
├─ DRIVER_FLOW.md
├─ .gitignore
├─ NmiCallbackShellcodeDetector/
│  ├─ driver.c / driver.h      驱动入口、IOCTL、生命周期、LBR 初始化
│  ├─ nmi.c                     NMI 回调、采样线程、环形缓冲
│  ├─ analysis.c                PASSIVE 判断、证据、LBR 归因
│  ├─ NmiCallbackShellcodeDetectorIoctl.h   共享 IOCTL ABI
│  ├─ NmiCallbackShellcodeDetector.inf
│  └─ NmiCallbackShellcodeDetector.vcxproj
└─ tools/
   ├─ NmiShellcodeCtl/         控制工具（C++17）
   └─ ShellcodeLoaderPoc/     隔离 VM 测试加载器
```

## 构建

环境要求：

- Windows 10 2004+ / Windows 11 x64。
- Visual Studio 2022，安装“使用 C++ 的桌面开发”和 Windows Driver Kit (WDK)。
- 项目当前固定 `<WindowsTargetPlatformVersion>10.0.28000.0</WindowsTargetPlatformVersion>`；驱动项目的 WDK 构建任务目录为 `<WDKBuildFolder>10.0.26100.0</WDKBuildFolder>`（VS 2022 17.x 可加载的 WDK 任务）。如果本机 SDK/WDK 版本不同，请修改各 `.vcxproj` 中的 `WindowsTargetPlatformVersion`，驱动项目同时修改 `WDKBuildFolder`，或在 `msbuild` 命令行用 `/p:` 覆盖。

在 **x64 Native Tools Command Prompt for VS 2022**（或已初始化 x64 编译环境的终端）中，从仓库根目录：

```powershell
msbuild NmiCallbackShellcodeDetector.sln /m /p:Configuration=Release /p:Platform=x64
```

主要输出：

```text
x64\Release\NmiCallbackShellcodeDetector\NmiCallbackShellcodeDetector.sys
x64\Release\NmiShellcodeCtl.exe
x64\Release\ShellcodeLoaderPoc.exe
```

驱动项目也支持 Debug|x64。输出是否自动测试签名取决于本机 WDK/Visual Studio 的签名设置；用于加载的 `.sys` 必须按测试机策略完成测试签名，或生产环境使用正式签名。`build` 产物已被 `.gitignore` 排除。

## 加载与使用（仅测试机/VM）

先在测试机关闭安全启动、开启测试签名并重启（仅用于隔离测试环境），并且只加载自己构建并签名的驱动：

```powershell
bcdedit /set testsigning on
# 重启 Windows 后，以管理员身份打开 PowerShell
$sys = (Resolve-Path .\x64\Release\NmiCallbackShellcodeDetector\NmiCallbackShellcodeDetector.sys).Path
sc.exe create NmiCallbackShellcodeDetector type= kernel start= demand binPath= "$sys"
sc.exe start NmiCallbackShellcodeDetector
.\x64\Release\NmiShellcodeCtl.exe status
```

启用监控并查看候选：

```powershell
.\x64\Release\NmiShellcodeCtl.exe enable
.\x64\Release\NmiShellcodeCtl.exe watch 500
# 另一个管理员终端：
.\x64\Release\NmiShellcodeCtl.exe list
.\x64\Release\NmiShellcodeCtl.exe status
```

`enable [period_ms]` 不传参时沿用驱动当前周期（驱动加载时默认 1 ms），显式范围 `1..60000 ms`。停止/卸载：

```powershell
.\x64\Release\NmiShellcodeCtl.exe disable
sc.exe stop NmiCallbackShellcodeDetector
sc.exe delete NmiCallbackShellcodeDetector
```

注意：周期 ≤50 ms 时工作线程使用忙等以绕开 Windows 默认定时器粒度，会占用一个逻辑 CPU；仅在短时测试时使用低周期，测完执行 `disable`。

### ShellcodeLoaderPoc

`ShellcodeLoaderPoc.exe` 只用于隔离 VM：

1. 把原始 shellcode 字节放到当前工作目录的 `payload.bin`（最大 16 MB）；
2. 运行 `.\x64\Release\ShellcodeLoaderPoc.exe`；
3. 加载器 `VirtualAlloc(PAGE_EXECUTE_READWRITE)` 并复制 payload，随后直接 `CreateThread` 执行（不绑定 CPU）；
4. 前 10 秒每 100 ms 短暂挂起线程，用 `GetThreadContext` 观察其 RIP 和模块，并每 2 秒打印 CPU 时间；
5. 线程返回后保留进程约 5 秒再释放内存，便于 PASSIVE 分析线程落报告。

它会打印 `[MON] elapsed=... ctxSamples=... inPayload=... lastRip=... module=...`。这只是“该线程当前在哪执行”的诊断信息；若线程已经阻塞在 `ntdll`/内核等待，当前 RIP 不在 payload 页，NMI 采样不会把该页当作正在执行。

> 加载器不包含、不解码、不下载 shellcode；`payload.bin` 完全由使用者提供。不要执行来源不明或未经授权的机器码。

## 控制接口

设备路径：`\\.\NmiCallbackShellcodeDetector`；DACL 只允许 SYSTEM/Administrators。

| IOCTL | 输入/输出 | 说明 |
|---|---|---|
| `IOCTL_NMI_SHELLCODE_GET_STATUS` (0x800) | `NMI_SHELLCODE_STATUS` | 配置、累计统计、每 CPU 回调/样本/发送轮次，LBR 统计 |
| `IOCTL_NMI_SHELLCODE_GET_DETECTIONS` (0x801) | `NMI_SHELLCODE_DETECTION_BATCH` 可变长数组 | 候选报告（按 `ReportCapacity` 分配缓冲） |
| `IOCTL_NMI_SHELLCODE_CLEAR_DETECTIONS` (0x802) | 无 | 清空报告，不清累计统计 |
| `IOCTL_NMI_SHELLCODE_SET_CONFIG` (0x803) | `NMI_SHELLCODE_CONFIG` | `Enabled`、采样周期 `1..60000 ms` |

当前 ABI：`NMI_SHELLCODE_ABI_VERSION = 3`；`NMI_SHELLCODE_DETECTION` 为 296 字节，`NMI_SHELLCODE_STATUS` 为 2248 字节；`NMI_SHELLCODE_DRIVER_BUILD = 0x00010007`。`NmiShellcodeCtl.exe` 会校验 `Version`/`RecordSize`；驱动、控制工具和报告结构必须使用同一份头文件构建。

## 限制与误报

- **概率采样**：只检查采样瞬间正在 CPU 上运行的用户线程；长期阻塞/睡眠的线程、短暂执行页、采样间隙中的执行都不会被保证命中。高频率（1 ms）能提高命中率，但不能保证。
- **候选不等于恶意**：JIT、.NET/CLR、V8/Node、Java、脚本引擎、合法手工映射和图形/反作弊运行时都可能分配私有可执行页。
- **映像内代码不报告**：`MEM_IMAGE` 页被跳过；写入已有模块映像页的 shellcode、合法模块内的 ROP/JOP 不在检测范围。
- **只支持 Group 0、最多 64 个逻辑 CPU**：其它处理器组的回调被跳过并计数。
- **LBR 依赖硬件/虚拟化**：需要 Intel Architectural LBR 且 hypervisor 暴露对应 MSR；不可用时只显示 `LbrSupported=1, LbrEnabledCpus=0` 或 `LbrSupported=0`，检测照常工作。
- **时间差**：NMI 采样与 PASSIVE 判断之间进程可能退出，PID 可能被复用；这些线索需要人工复核。
- **不是生产 EDR**：没有模块签名/信誉库、进程白名单、持久化策略或自动化测试；报告环容量 128，满后覆盖最旧记录。
- **平台**：仅 x64 Windows 10/11；依赖 `TssBase`、`IOCTL` 和 x64 内核结构布局，不提供 ARM64 构建。

## 开发说明

- `DRIVER_FLOW.md` 记录当前驱动从 `DriverEntry` 到卸载的完整执行顺序，以及 NMI 回调/PASSIVE 分析的并发边界。
- 使用 MSVC `/W4 /WX` 构建；仓库未包含二进制、构建输出、签名证书或测试 payload。
- 参考了 `ac-master` 的 NMI `TSS.IST3` 硬件帧读取思路；本项目的应用层判定、LBR 归因、环形缓冲和控制接口为独立实现。
