#include "engine.h"

#include "exam.h"
#include "hookmgr.h"
#include <tlhelp32.h>
#include <wctype.h>
#include "hooks_capture.h"
#include "hooks_duptrace.h"
#include "hooks_exec.h"
#include "hooks_input.h"
#include "hooks_window.h"
#include "native_unhook.h"
#include "policy.h"
#include "yz_hook_state.h"

#include <deque>
#include <string.h>
#include <string>
#include <vector>

namespace yzhook { bool ProcessLoadedCaptureComponent(); }   /* 前置声明：定义在文件后半，供抓屏子进程的补充状态通道使用 */

namespace yzhook
{
volatile LONG g_flags           = 0;
volatile LONG g_blockMessageHooks = 1;   /* 默认拦消息层钩子，与 v0.6.11 之前一致 */
/* DXGI 桌面复制取证：默认关，开了也只计数（现场判"监视/广播是否走 DXGI"，见 hooks_duptrace.cpp） */
volatile LONG g_traceDuplication = 0;
volatile LONG g_examMode        = 0;
DWORD         g_windowPercent   = 60;
volatile LONG g_windowizeCount  = 0;
volatile LONG g_hooksInstalled  = 0;
DWORD         g_lastError       = 0;
std::wstring  g_targetDir;
} /* namespace yzhook */

namespace
{
__declspec(thread) int t_depth = 0;

CRITICAL_SECTION g_cs;
bool             g_csInit = false;

HANDLE           g_stopEvent = nullptr;
HANDLE           g_wakeEvent = nullptr;
HANDLE           g_thread    = nullptr;
HANDLE           g_pipe      = INVALID_HANDLE_VALUE;

std::deque<YZ_LOG_EVENT> g_logQueue;
std::deque<DWORD>        g_statusQueue;

DWORD            g_configFlags = 0;
std::wstring     g_examLogSig;
unsigned long long g_examLogSigHash = 0;
DWORD            g_examLogTick = 0;
unsigned         g_examLogCount = 0;
unsigned         g_examWeakLogCount = 0;
bool             g_examGuard = true;
bool             g_examGuardOffLogged = false;


bool             g_running = false;
bool             g_unloadRequested = false;
bool             g_hooksReady = false;

/* 把考试模式诊断文本落一份到日志目录，便于事后查看完整模块列表 */
void DetailDumpWrite(const std::wstring& text)
{
    std::wstring dir = yz::LogDir();
    if (!yz::EnsureDirectory(dir))
        return;

    std::wstring path = yz::JoinPath(dir, L"exam-debug.txt");
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return;

    std::string utf8 = yz::WideToUtf8(text + L"\r\n");
    const char bom[3] = { '\xEF', '\xBB', '\xBF' };
    DWORD written = 0;
    WriteFile(h, bom, 3, &written, nullptr);
    WriteFile(h, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
    CloseHandle(h);
}

void Lock()   { if (g_csInit) EnterCriticalSection(&g_cs); }
void Unlock() { if (g_csInit) LeaveCriticalSection(&g_cs); }

void DisconnectPipe()
{
    if (g_pipe != INVALID_HANDLE_VALUE)
    {
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
        YZLOGW(L"与主程序的管道连接已断开");
    }
}

void FillStatus(YZ_STATUS* status, DWORD opcodeUnused)
{
    (void)opcodeUnused;
    ZeroMemory(status, sizeof(*status));
    status->size           = sizeof(YZ_STATUS);
    status->version        = YZ_PROTOCOL_VERSION;
    status->pid            = GetCurrentProcessId();
    status->flags          = static_cast<DWORD>(yzhook::g_flags);
    status->hooksInstalled = yzhook::HookActiveCount();
    status->windowizeCount = static_cast<DWORD>(yzhook::g_windowizeCount);
    status->examMode       = static_cast<DWORD>(yzhook::g_examMode);
    status->lastError      = yzhook::g_lastError;
    std::wstring host = yz::GetSelfPath();
    wcsncpy_s(status->hostPath, MAX_PATH, host.c_str(), _TRUNCATE);
}

/* v0.6.53：惰性补齐冻结底图所需的意图位。
   现场形态（虚拟机台架三次注入复现）：配置帧可能比 CaptureHooksInstall 更早到达，
   此时 g_realGetDC / g_realBitBlt 还没取到，CaptureFreeze() 会静默返回 false；
   而它是 CaptureFreeze 的唯一调用点，于是"防监视已勾选、DXGI 也已开启"，
   GDI 冻结底图却永远没生成 —— 教师端画面照常。SweepTick 里按这个意图位补一次。 */
static bool g_wantFrozen = false;

/* v0.6.63：只观测模式（现场点名"谁在拽光标 / 谁在吞键盘"用）。
   现场查不出来的根因是：那些调用不在我们注入的进程里（Yistart 内每秒只有 1 次 SetCursorPos(960,540)），
   而宿主闸门只允许远志/模拟目标启用钩子，别的进程（例如第二套远控的 ycdinfo.exe / Remote.exe）
   即使被全局钩子加载了 DLL 也会被拒绝启用，于是一行日志都没有。
   这个模式让**被点名的非目标宿主**也能启用输入钩子，但只记录、不拦截。

   开关刻意不走 ini（避免动主程序配置链路），而是读这个固定小文件：
       C:\ProgramData\YZTrainer\observe-state.txt
       ObserveAll=1
       Names=ycdinfo.exe;Remote.exe
   写它用 tools\observe-input.ps1；删掉它就等于关掉。 */
static bool g_observeOnly = false;

static std::wstring ObserveStatePath()
{
    return L"C:\\ProgramData\\YZTrainer\\observe-state.txt";
}

static std::wstring SelfExeName()
{
    wchar_t path[MAX_PATH * 2] = { 0 };
    DWORD len = (DWORD)(sizeof(path) / sizeof(path[0]));
    if (!QueryFullProcessImageNameW(GetCurrentProcess(), 0, path, &len))
        return std::wstring();
    std::wstring full(path, len);
    const size_t pos = full.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? full : full.substr(pos + 1);
}

/* v0.6.67：抓屏子进程宿主（rundll32 承载 ExdDtDup / ScreenRecoder）只需采集那一组钩子。
   现场证据：整组 31 个钩子装完要 ~1000 ms（MinHook 每装一个都要挂起全部线程），
   而厂商那个 rundll32 只活 2 秒 ⇒ 必须在它建桌面复制之前把钩子装上。
   去掉窗口/键鼠/审计/策略四组后钩子数降到个位数，安装耗时降一个数量级。 */
static bool LooksLikeCaptureChildHost()
{
    const std::wstring self = SelfExeName();
    if (self.empty())
        return false;
    std::wstring lower = self;
    for (size_t i = 0; i < lower.size(); ++i)
    {
        if (lower[i] >= L'A' && lower[i] <= L'Z')
            lower[i] = static_cast<wchar_t>(lower[i] - L'A' + L'a');
    }
    return lower.find(L"rundll32") != std::wstring::npos ||
           lower.find(L"screenrecoder") != std::wstring::npos;
}

static bool ObserveShouldEnableView()
{
    HANDLE f = CreateFileW(ObserveStatePath().c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    char buf[4096] = { 0 };
    DWORD got = 0;
    ReadFile(f, buf, sizeof(buf) - 1, &got, nullptr);
    CloseHandle(f);
    const std::string text(buf, got);
    if (text.find("ObserveAll=1") == std::string::npos)
        return false;
    const size_t pos = text.find("Names=");
    if (pos == std::string::npos)
        return false;
    size_t end = text.find_first_of("\r\n", pos);
    const std::string list = text.substr(pos + 6,
        (end == std::string::npos) ? std::string::npos : end - pos - 6);
    const std::wstring self = SelfExeName();
    if (self.empty())
        return false;
    std::string selfA;
    for (size_t i = 0; i < self.size(); ++i)
    {
        wchar_t c = self[i];
        if (c >= L'A' && c <= L'Z')
            c = static_cast<wchar_t>(c - L'A' + L'a');
        selfA.push_back(static_cast<char>(c));
    }
    std::string listLower = list;
    for (size_t i = 0; i < listLower.size(); ++i)
    {
        if (listLower[i] >= 'A' && listLower[i] <= 'Z')
            listLower[i] = static_cast<char>(listLower[i] - 'A' + 'a');
    }
    return listLower.find(selfA) != std::string::npos;
}

void ApplyEffectiveFlags()
{
    /* 只观测模式绝不接收功能位：否则配置帧会在这里打开拦截/冻结，那就不是"只记录"了 */
    if (g_observeOnly)
    {
        InterlockedExchange(&yzhook::g_flags, 0);
        return;
    }
    /* 只让功能位参与生效计算，控制位（如 EnableExamGuard）不得混进 g_flags */
    DWORD effective = g_configFlags & YZ_FLAG_FUNCTION_MASK;
    if (yzhook::g_examMode != 0)
        effective = 0;
    InterlockedExchange(&yzhook::g_flags, static_cast<LONG>(effective));

    bool wantFrozen = (effective & YZ_FLAG_ANTI_MONITOR) != 0;
    /* v0.6.54：生效位留痕。抓屏子进程若因考试模式把 effective 清零，wantFrozen 会是 false，
       而日志上只有"DXGI 冻结: 已开启"，现场根本看不出来。只在值变化时打一行。 */
    {
        static LONG s_lastLogged = -1;
        const LONG nowBits = static_cast<LONG>(effective) | (wantFrozen ? 0x10000 : 0) | (yzhook::g_examMode != 0 ? 0x20000 : 0);
        if (nowBits != s_lastLogged)
        {
            s_lastLogged = nowBits;
            YZLOGI(L"生效位: flags=0x%X wantFrozen=%d examMode=%d 抓屏进程=%d",
                   (unsigned)effective, wantFrozen ? 1 : 0, yzhook::g_examMode != 0 ? 1 : 0,
                   yzhook::ProcessLoadedCaptureComponent() ? 1 : 0);
        }
    }
    g_wantFrozen = wantFrozen;
    if (wantFrozen && !yzhook::CaptureIsFrozen())
    {
        if (!yzhook::CaptureFreeze())
        {
            static LONG s_freezeFailLogged = 0;
            if (InterlockedExchange(&s_freezeFailLogged, 1) == 0)
                YZLOGI(L"冻结底图暂未生成（钩子未就绪），将在扫描周期内惰性补齐");
        }
    }
    else if (!wantFrozen && yzhook::CaptureIsFrozen())
        yzhook::CaptureUnfreeze();

    /* 解锁功能生效时，主动调用远志自己导出的卸载入口，拔掉"注入之前"就已经装好的
       全局钩子（用户态没有受支持的 API 能摘别人的钩子，但远志自己给了入口）。
       考试模式下 effective 已被清零，这里自然不会触发；函数内部一次性执行。 */
    if ((effective & YZ_FLAG_INPUT_UNLOCK) != 0)
        yzhook::NativeUnhookClientHooks(1500);
}

/* 日志文本过长时做中段截断：保留首尾，便于看清是哪个模块/窗口 */
std::wstring TruncateForLog(const std::wstring& text, size_t max)
{
    if (text.size() <= max)
        return text;
    std::wstring out = text.substr(0, max - 40);
    out += L"...";
    out += text.substr(text.size() - 36);
    return out;
}

/* EnableExamGuard=0：完全跳过考试检测，已进入的考试模式也要解除 */
void ExamTickGuardDisabled()
{
    bool changed = false;
    if (yzhook::g_examMode != 0)
    {
        InterlockedExchange(&yzhook::g_examMode, 0);
        ApplyEffectiveFlags();
        changed = true;
    }
    if (!g_examGuardOffLogged)
    {
        g_examGuardOffLogged = true;
        changed = true;
    }
    if (changed)
    {
        yzhook::SendLogToHost(YZ_LOG_INFO, L"考试模式检测已按配置关闭(EnableExamGuard=0)");
    }
}

void ExamTick()
{
    if (!g_examGuard)
    {
        ExamTickGuardDisabled();
        return;
    }

    yzhook::ExamDetail detail;
    bool exam = yzhook::ExamDetect(&detail);
    LONG before = yzhook::g_examMode;

    const bool firstObservation = (before == 0 && g_examLogCount == 0);
    bool repeat = false;

    if (exam && before == 0)
    {
        InterlockedExchange(&yzhook::g_examMode, 1);
        ApplyEffectiveFlags();
        yzhook::SendLogToHost(YZ_LOG_WARN,
            yz::Format(L"检测到考试/测验模式(%s)，已停用全部功能",
                       detail.reason != nullptr ? detail.reason : L"未知").c_str());
        yzhook::SendStatusToHost(YZ_EVT_EXAM_MODE);
        repeat = true;
    }
    else if (!exam && before != 0)
    {
        InterlockedExchange(&yzhook::g_examMode, 0);
        ApplyEffectiveFlags();
        yzhook::SendLogToHost(YZ_LOG_INFO, L"考试模式结束，功能按当前配置恢复");
        yzhook::SendStatusToHost(YZ_EVT_EXAM_MODE);
    }
    else if (!exam)
    {
        /* 弱信号（Exam.ads / ClassQuiz.ads 常驻）只记日志，不触发熔断 */
        yzhook::ExamDetail weak;
        size_t weakCount = 0;
        yzhook::ExamDetectWeak(&weak, &weakCount);
        if (weakCount > 0 && g_examWeakLogCount < 3)
        {
            ++g_examWeakLogCount;
            std::wstring mods = weak.moduleName.empty() ? yzhook::ExamLoadedModuleList() : weak.moduleName;
            yzhook::SendLogToHost(YZ_LOG_INFO,
                yz::Format(L"弱信号: 考试模块常驻(%s)，属于就绪态，不熔断",
                           mods.empty() ? L"未知" : TruncateForLog(mods, 150).c_str()).c_str());
        }
        return;
    }
    else if (exam && before != 0)
    {
        DWORD now = GetTickCount();
        if ((now - g_examLogTick) >= 30000)
            repeat = true;
    }

    if (exam && (repeat || firstObservation))
    {
        g_examLogTick = GetTickCount();
        std::wstring text = yzhook::ExamDetailText(detail);

        std::wstring sig;
        sig.reserve(text.size());
        for (size_t i = 0; i < text.size(); i++)
        {
            wchar_t ch = text[i];
            if (ch != L'\r' && ch != L'\n')
                sig += ch;
        }
        unsigned long long hash = yz::Fnv1a64(sig.c_str(), sig.size() * sizeof(wchar_t));
        bool changed = (hash != g_examLogSigHash);
        g_examLogSigHash = hash;
        g_examLogSig     = sig;

        YZLOGI(L"考试模式明细 #%u (hash=%016llX, %s)",
               g_examLogCount + 1, hash, changed ? L"内容变化" : L"内容未变");
        yzhook::SendLogToHost(YZ_LOG_INFO, text.c_str());

        if (g_examLogCount == 0 || changed)
        {
            DetailDumpWrite(text);
            ++g_examLogCount;
        }
    }
}

/* 抓屏子进程常常**连不上主程序管道**（管道服务端同时只服务一个客户端，客户端先占着），
   于是它拿不到配置帧——而 v0.6.33 的冻结正是靠配置帧里的防监视位武装的。
   这里加一条**补充通道**：主程序把当前意图写进 C:\ProgramData\YZTrainer\capture-state.txt
   （SYSTEM 与用户身份都能读），本进程每约 2 秒读一次。配置帧若到达，仍以配置帧为准。 */
void RefreshCaptureFreezeFromFile()
{
    static DWORD lastTick = 0;
    const DWORD now = GetTickCount();
    if (lastTick != 0 && (now - lastTick) < 2000)
        return;
    lastTick = now;

    static int reported = 0;
    HANDLE h = CreateFileW(L"C:\\ProgramData\\YZTrainer\\capture-state.txt", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
    {
        if (reported != -1)
        {
            reported = -1;
            YZLOGI(L"补充状态通道: capture-state.txt 暂不可读（err=%u，首次写入前属正常）",
                   GetLastError());
        }
        return;
    }
    char buf[256] = { 0 };
    DWORD got = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &got, nullptr);
    CloseHandle(h);
    buf[got] = '\0';

    int anti = -1;
    if (const char* p = strstr(buf, "AntiMonitor="))
        anti = (p[12] == '1') ? 1 : 0;
    /* v0.6.88：冻结期间"持续交付同一帧"的开关（默认关）。放在同一个补充通道里，
       这样不动机器间协议（YZ_CONFIG 的 16 字节布局与版本号都不用动）。 */
    {
        static int s_lastDeliver = -1;
        int deliver = 0;
        if (const char* q = strstr(buf, "DeliverFrozenFrame="))
            deliver = (q[19] == '1') ? 1 : 0;
        if (deliver != s_lastDeliver)
        {
            s_lastDeliver = deliver;
            yzhook::DupTraceSetDeliver(deliver != 0);
            YZLOGI(L"DXGI 交付: 冻结期持续交付同一帧 = %s（默认关；打开后失败仍会退回拒帧）",
                   deliver ? L"开" : L"关");
        }
    }
    if (reported != 1)
    {
        reported = 1;
        YZLOGI(L"补充状态通道: 读到 AntiMonitor=%d（本进程是抓屏进程=%d，当前已冻结=%d）",
               anti, yzhook::ProcessLoadedCaptureComponent() ? 1 : 0,
               yzhook::DupTraceIsFrozen() ? 1 : 0);
    }
    if (anti < 0)
        return;

    if (anti == 0)
    {
        yzhook::DupTraceSetFreeze(false);
        /* v0.6.54：GDI 这边也要解冻，否则关了防监视底图还留着 */
        if (yzhook::CaptureIsFrozen())
            yzhook::CaptureUnfreeze();
        return;
    }
    if (yzhook::ProcessLoadedCaptureComponent() && !yzhook::DupTraceIsFrozen())
    {
        /* 只置冻结标志不够——vtable 交换也得装上，否则调用方走的还是真函数。装钩是幂等的。 */
        yzhook::DupTraceInstall(true);
        yzhook::DupTraceSetFreeze(true);
    }

    /* v0.6.54：这条文件通道是**唯一确定能到达抓屏子进程**的路径（它读文件，不依赖管道握手，
       也不经过 ApplyEffectiveFlags）。原来它只武装 DXGI，所以抓屏子进程哪怕收不到配置帧，
       DXGI 也显示"已开启"、GDI 底图却永远不存在。这里把 GDI 一起武装上。 */
    if (yzhook::ProcessLoadedCaptureComponent() && !yzhook::CaptureIsFrozen())
    {
        if (yzhook::CaptureFreeze())
            YZLOGI(L"补充状态通道: GDI 冻结底图已武装（不经配置帧）");
    }
}
void SweepTick()
{
    if (yzhook::g_examMode != 0)
        return;
    RefreshCaptureFreezeFromFile();   /* v0.6.36：抓屏子进程的补充状态通道 */

    /* v0.6.53：惰性补齐冻结底图。配置帧早于 CaptureHooksInstall 时，ApplyEffectiveFlags
       那次 CaptureFreeze() 会因为原指针还没取到而失败（静默返回 false），且没有重试。
       这里每轮扫一次，钩子就绪后立刻补上；成功只打一次日志。 */
    if (g_wantFrozen && !yzhook::CaptureIsFrozen())
    {
        if (yzhook::CaptureFreeze())
            YZLOGI(L"冻结底图惰性补齐成功（此前钩子未就绪，本轮补上）");
    }
    /* v0.6.83：冻结开着、进程里确实有采集组件、DXGI 钩子也装上了，却始终没看到 DuplicateOutput——
       说明这个进程的抓屏根本不走 DXGI（多半是镜像驱动），冻结只能靠 GDI。
       现场两次都只看到"建立复制 0 次"却没有任何解释，这条把沉默变成证据。 */
    if (g_wantFrozen && yzhook::ProcessLoadedCaptureComponent() &&
        yzhook::DupTraceInstalled() && yzhook::DupTraceCreated() == 0)
    {
        static LONG64 s_frozenSince = 0;
        static bool   s_logged = false;
        const ULONGLONG nowTick = GetTickCount64();
        if (s_frozenSince == 0)
            s_frozenSince = static_cast<LONG64>(nowTick);
        else if (!s_logged && (nowTick - static_cast<ULONGLONG>(s_frozenSince)) >= 10000)
        {
            s_logged = true;
            YZLOGI(L"DXGI 结论: 冻结已 10 秒，但本进程内从未出现 DuplicateOutput —— 抓屏不走 DXGI（多半是镜像驱动），冻结只能靠 GDI");
        }
    }

    /* v0.6.87：画面交付统计（每 30 秒）。现场用它回答"点开查看的画面到底是谁喂的"：
       · 屏幕源 BitBlt 一直是 0，而教师端画面仍在动 ⇒ 走镜像驱动（应用层钩子够不到）；
       · DXGI 已建立复制但取到帧一直是 0 ⇒ 冻结把对方饿死了（缩略图变黑的候选解释）。
       只在这些数有变化、或冻结开着时打，避免刷屏。 */
    {
        static ULONGLONG s_lastTick  = 0;
        static long s_lastBlt   = 0;
        static long s_lastRedir = 0;
        static long s_lastFrame = 0;
        const ULONGLONG nowTick = GetTickCount64();
        if (s_lastTick == 0)
        {
            s_lastTick  = nowTick;
            s_lastBlt   = yzhook::CaptureScreenBltCalls();
            s_lastRedir = static_cast<long>(yzhook::CaptureRedirectCount());
            s_lastFrame = yzhook::DupTraceAcquiredFrames();
        }
        else if (nowTick - s_lastTick >= 15000)
        {
            const long blt   = yzhook::CaptureScreenBltCalls();
            const long redir = static_cast<long>(yzhook::CaptureRedirectCount());
            const long frame = yzhook::DupTraceAcquiredFrames();
            const long dBlt   = blt   - s_lastBlt;
            const long dRedir = redir - s_lastRedir;
            const long dFrame = frame - s_lastFrame;
            if (dBlt != 0 || dRedir != 0 || dFrame != 0 || g_wantFrozen)
            {
                YZLOGI(L"画面交付统计: 屏幕源 BitBlt +%ld（其中冻结替换 +%ld）/ DXGI 取到帧 +%ld / 冻结=%d",
                       dBlt, dRedir, dFrame, g_wantFrozen ? 1 : 0);
            }
            s_lastTick  = nowTick;
            s_lastBlt   = blt;
            s_lastRedir = redir;
            s_lastFrame = frame;
        }
    }

    /* v0.6.93：进程内关键模块自查。
       现场数据暴露的问题：探针在外部读远志主进程的模块表要 OpenProcess+VM_READ，而 ProcessProtect
       把这几位削成了 0 ⇒ CollectModules 失败，报告的"运行时关键模块汇总"却把空表写成"ExdMirr：未见"。
       "读不到"和"没加载"被混成了一句话。我们自己就注入在这个进程里，枚举自己的模块不受保护驱动影响；
       模块可能是启动之后才按需加载的，所以每 2 秒扫一次，**只在结果变化时**打日志。 */
    {
        static ULONGLONG s_lastSelfCheck = 0;
        static unsigned  s_lastMask = 0xFFFFFFFFu;
        const ULONGLONG nowSelf = GetTickCount64();
        if (s_lastSelfCheck == 0 || nowSelf - s_lastSelfCheck >= 2000)
        {
            s_lastSelfCheck = nowSelf;
            static const wchar_t* const kKeys[6] = { L"ExdMirr", L"ExdDtDup", L"ExdElite", L"ExdPaint", L"ExdHooks", L"videfake" };
            bool hit[6] = { false, false, false, false, false, false };
            bool readOk = false;
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
            if (snap != INVALID_HANDLE_VALUE)
            {
                MODULEENTRY32W me;
                ZeroMemory(&me, sizeof(me));
                me.dwSize = sizeof(me);
                if (Module32FirstW(snap, &me))
                {
                    readOk = true;
                    do
                    {
                        for (int k = 0; k < 6; k++)
                            if (yz::ContainsNoCase(me.szModule, kKeys[k]))
                                hit[k] = true;
                    } while (Module32NextW(snap, &me));
                }
                CloseHandle(snap);
            }
            if (readOk)
            {
                unsigned mask = 0;
                for (int k = 0; k < 6; k++)
                    if (hit[k]) mask |= (1u << k);
                if (mask != s_lastMask)
                {
                    s_lastMask = mask;
                    YZLOGI(L"本进程关键模块(自查): ExdMirr=%d ExdDtDup=%d ExdElite=%d ExdPaint=%d ExdHooks=%d videfake=%d",
                           hit[0] ? 1 : 0, hit[1] ? 1 : 0, hit[2] ? 1 : 0,
                           hit[3] ? 1 : 0, hit[4] ? 1 : 0, hit[5] ? 1 : 0);
                }
            }
        }
    }

    yzhook::WindowSweepTick();
    yzhook::InputEnforceTick();

    /* 主动拔钩的重试（P1.3）：注入通常早于远志加载它自己的钩子 DLL，
       所以要在解锁开启期间按节流反复试，而不是只试一次。考试模式已在上面早退。 */
    if ((yzhook::g_flags & YZ_FLAG_INPUT_UNLOCK) != 0)
        yzhook::NativeUnhookTick();

    InterlockedExchange(&yzhook::g_hooksInstalled, static_cast<LONG>(yzhook::HookActiveCount()));
}

void FlushOutgoing()
{
    if (g_pipe == INVALID_HANDLE_VALUE)
        return;

    std::deque<YZ_LOG_EVENT> logs;
    std::deque<DWORD>        statuses;
    Lock();
    logs.swap(g_logQueue);
    statuses.swap(g_statusQueue);
    Unlock();

    for (size_t i = 0; i < logs.size(); i++)
    {
        if (!yz::SendFrame(g_pipe, YZ_EVT_LOG, &logs[i], sizeof(YZ_LOG_EVENT)))
        {
            DisconnectPipe();
            return;
        }
    }

    for (size_t i = 0; i < statuses.size(); i++)
    {
        YZ_STATUS st;
        FillStatus(&st, statuses[i]);
        if (!yz::SendFrame(g_pipe, statuses[i], &st, sizeof(st)))
        {
            DisconnectPipe();
            return;
        }
    }
}

void HandleCommand(DWORD opcode, const std::vector<BYTE>& payload)
{
    DWORD value = 0;
    bool hasValue = payload.size() >= sizeof(DWORD);
    if (hasValue)
        memcpy(&value, payload.data(), sizeof(DWORD));

    switch (opcode)
    {
    case YZ_CMD_APPLY_CONFIG:
        if (payload.size() < sizeof(YZ_CONFIG))
        {
            YZLOGE(L"收到截断的配置帧（%u < %u 字节），忽略",
                   static_cast<unsigned>(payload.size()),
                   static_cast<unsigned>(sizeof(YZ_CONFIG)));
            break;
        }
        {
            YZ_CONFIG cfg;
            memcpy(&cfg, payload.data(), sizeof(cfg));

            /* 结构体自述尺寸与协议版本必须对得上：主程序与 Hook DLL 版本不一致时
               （例如 ini 里 HookDllPath 指向旧 DLL），宁可拒绝配置，也不要按错位的
               字段去覆盖状态。拒绝时两边日志都要留痕。 */
            if (cfg.size < sizeof(YZ_CONFIG) || cfg.version != YZ_PROTOCOL_VERSION)
            {
                YZLOGE(L"配置帧不兼容：size=%u（本进程 %u）version=%u（本进程 %u），已拒绝",
                       cfg.size, static_cast<unsigned>(sizeof(YZ_CONFIG)),
                       cfg.version, static_cast<unsigned>(YZ_PROTOCOL_VERSION));
                yzhook::SendLogToHost(YZ_LOG_ERROR,
                    L"配置帧与 Hook DLL 不兼容，配置已被拒绝（检查 ini 里的 HookDllPath 是否指向旧 DLL）");
                break;
            }
            yzhook::EngineApplyConfig(cfg);
        }
        break;

    case YZ_CMD_SET_WINDOW_MODE:
        yzhook::EngineSetFlag(YZ_FLAG_WINDOWIZE, hasValue ? (value != 0) : true);
        break;

    case YZ_CMD_SET_INPUT_UNLOCK:
        yzhook::EngineSetFlag(YZ_FLAG_INPUT_UNLOCK, hasValue ? (value != 0) : true);
        break;

    case YZ_CMD_SET_ANTI_MONITOR:
        yzhook::EngineSetFlag(YZ_FLAG_ANTI_MONITOR, hasValue ? (value != 0) : true);
        break;

    case YZ_CMD_SET_BLOCK_REMOTE:
        yzhook::EngineSetFlag(YZ_FLAG_BLOCK_REMOTE, hasValue ? (value != 0) : true);
        break;

    case YZ_CMD_SET_FAKE_FULL:
        yzhook::EngineSetFlag(YZ_FLAG_FAKE_FULLSCREEN, hasValue ? (value != 0) : true);
        break;

    case YZ_CMD_QUERY_STATUS:
        yzhook::SendStatusToHost(YZ_EVT_STATUS);
        break;

    case YZ_CMD_UNLOAD:
        YZLOGI(L"收到卸载指令");
        g_unloadRequested = true;
        break;

    default:
        YZLOGD(L"收到未知指令: %u", opcode);
        break;
    }
}

void IpcTick()
{
    if (g_pipe == INVALID_HANDLE_VALUE)
    {
        HANDLE h = CreateFileW(YZ_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE)
        {
            g_pipe = h;
            YZLOGI(L"已连接到主程序管道");
            YZ_STATUS st;
            FillStatus(&st, 0);
            yz::SendFrame(g_pipe, YZ_EVT_HELLO, &st, sizeof(st));
        }
        return;
    }

    FlushOutgoing();
    if (g_pipe == INVALID_HANDLE_VALUE)
        return;

    DWORD available = 0;
    if (!PeekNamedPipe(g_pipe, nullptr, 0, nullptr, &available, nullptr))
    {
        DisconnectPipe();
        return;
    }

    while (available >= sizeof(YZ_FRAME_HEADER))
    {
        DWORD opcode = 0;
        std::vector<BYTE> payload;
        if (!yz::RecvFrame(g_pipe, &opcode, &payload))
        {
            DisconnectPipe();
            return;
        }
        HandleCommand(opcode, payload);

        available = 0;
        if (!PeekNamedPipe(g_pipe, nullptr, 0, nullptr, &available, nullptr))
        {
            DisconnectPipe();
            return;
        }
    }
}

void EngineThreadProc()
{
    YZLOGI(L"YZHook 引擎线程启动");
    const ULONGLONG tHookStart = GetTickCount64();

    const bool isTargetHost = yzhook::EngineIsTargetHost();
    if (!isTargetHost)
        g_observeOnly = ObserveShouldEnableView();
    if (!isTargetHost && !g_observeOnly)
    {
            {
        /* v0.6.50：补上 pid 与 exe 路径。之前只写一句"不是目标"，现场没法回答"到底是谁被拒"，
           而"抓屏子进程没被注入"正是那几天最大的一块空白。 */
        wchar_t exePath[MAX_PATH * 2] = { 0 };
        DWORD exeLen = (DWORD)(sizeof(exePath) / sizeof(exePath[0]));
        if (!QueryFullProcessImageNameW(GetCurrentProcess(), 0, exePath, &exeLen))
            exePath[0] = 0;
        YZLOGW(yz::Format(L"宿主进程不是远志学生端/模拟目标，Hook 不启用（pid=%u exe=%s）",
                          (unsigned)GetCurrentProcessId(),
                          (exePath[0] != 0) ? exePath : L"<读不到>").c_str());
    }
        return;
    }

    if (!yzhook::HookInit())
    {
        YZLOGE(L"MinHook 初始化失败，Hook 未启用");
        return;
    }

    /* v0.6.67：先把 DXGI 那组（只改 dxgi.dll 的 vtable）装上，再装其余 30 个钩子。
       现场证据：厂商的 rundll32 子进程只活 2 秒，而整组 31 个钩子装完要 ~0.5 秒；
       若它在我们的补丁之前就建好桌面复制，我们就永远接不住——两次现场日志里
       "[DXGI 取证] 建立桌面复制成功" 零次，而回归里 --dup 的断言一直 PASS，
       说明钩子本身没问题，差的是时序。DupTraceInstall 只有几微秒级开销，提前装几乎免费。 */
    if (!g_observeOnly)
        yzhook::DupTraceInstall(true);

    /* v0.6.67：抓屏子进程只装采集这一组（窗口/键鼠/审计/策略对它没意义，而且每多装一组都更慢） */
    const bool captureChildHost = (!g_observeOnly) && LooksLikeCaptureChildHost();
    if (captureChildHost)
    {
        yzhook::CaptureHooksInstall(true);
        YZLOGI(L"抓屏子进程宿主：只装采集钩子（省掉窗口/键鼠/审计/策略四组，安装更快）");
    }

    /* v0.6.79：锁屏工具（KillMain.exe）只装输入钩子。现场证据（2026-11-12）：教师端"锁定鼠标"
       由遥控拉起 KillMain.exe 触发，而它从未进过我们的注入列表 ⇒ 它做什么我们看不见；
       与此同时 Yistart 内的 SetCursorPos 已 150/150 全丢、光标仍被拽 ⇒ 动光标的另有其人。 */
    std::wstring selfLower = SelfExeName();
    for (size_t i = 0; i < selfLower.size(); ++i)
    {
        if (selfLower[i] >= L'A' && selfLower[i] <= L'Z')
            selfLower[i] = static_cast<wchar_t>(selfLower[i] - L'A' + L'a');
    }
    const bool lockToolHost = (!g_observeOnly) && (selfLower.find(L"killmain") != std::wstring::npos);
    if (lockToolHost)
    {
        yzhook::InputHooksInstall(true);
        YZLOGI(L"锁屏工具宿主：只装输入钩子（KillMain 的键鼠调用会进我们的钩子）");
    }

    if (g_observeOnly)
    {
        yzhook::InputHooksInstall(true);
        YZLOGI(L"[输入观测] 只观测模式启用（pid=%u exe=%s）：只记录不拦截，供现场点名调用者",
               (unsigned)GetCurrentProcessId(), SelfExeName().c_str());
    }
    else if (!captureChildHost && !lockToolHost)
    {
        yzhook::WindowHooksInstall(true);
        yzhook::InputHooksInstall(true);
        yzhook::CaptureHooksInstall(true);
        yzhook::ExecHooksInstall(true);
    }
    /* 只读自报：本进程的 HKCU 落在哪个 hive（\REGISTRY\USER\S-1-5-18 之类）。
       有了它，现场就不必再靠外部脚本扫 HKU 去猜"策略被写进谁家"（P0 的日志镜像
       会把这一行带回宿主日志/诊断包）。 */
    yzhook::PolicyLogCurrentUserHive();
    g_hooksReady = true;

    InterlockedExchange(&yzhook::g_hooksInstalled, static_cast<LONG>(yzhook::HookActiveCount()));
    YZLOGI(L"Hook 安装完成，共 %u 个（耗时 %llu ms）",
           static_cast<unsigned>(yzhook::HookActiveCount()),
           static_cast<unsigned long long>(GetTickCount64() - tHookStart));
    if (!g_observeOnly)
        yzhook::SendLogToHost(YZ_LOG_INFO, L"已注入远志学生端，等待主程序配置");
    else
        yzhook::SendLogToHost(YZ_LOG_INFO, L"[输入观测] 只观测模式：本进程的输入调用会被记录，但一律不拦截");

    DWORD lastSweep = 0;
    DWORD lastExam  = 0;

    while (!g_unloadRequested)
    {
        if (WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0)
            break;

        IpcTick();

        DWORD now = GetTickCount();
        if (!g_observeOnly && now - lastSweep >= 500)
        {
            lastSweep = now;
            SweepTick();
        }
        if (!g_observeOnly && now - lastExam >= 2000)
        {
            lastExam = now;
            ExamTick();
        }

        WaitForSingleObject(g_wakeEvent, 100);
    }

    YZLOGI(L"引擎线程退出，开始还原");
    yzhook::CaptureUnfreeze();
    yzhook::ExecHooksShutdown();
    if (g_hooksReady)
    {
        yzhook::HookDetachAll();
        yzhook::HookUninit();
        g_hooksReady = false;
    }

    if (g_pipe != INVALID_HANDLE_VALUE)
    {
        YZ_STATUS st;
        FillStatus(&st, 0);
        yz::SendFrame(g_pipe, YZ_EVT_STATUS, &st, sizeof(st));
        DisconnectPipe();
    }
    g_running = false;
}

DWORD WINAPI EngineThreadEntry(LPVOID)
{
    EngineThreadProc();
    return 0;
}
} /* namespace */

namespace yzhook
{
bool TryEnterHook()
{
    if (t_depth > 0)
        return false;
    t_depth++;
    return true;
}

void LeaveHook()
{
    if (t_depth > 0)
        t_depth--;
}

void SendLogToHost(int level, const wchar_t* text)
{
    if (!g_csInit || text == nullptr)
        return;

    YZ_LOG_EVENT ev;
    ZeroMemory(&ev, sizeof(ev));
    ev.size  = sizeof(ev);
    ev.level = static_cast<DWORD>(level);
    ev.pid   = GetCurrentProcessId();
    wcsncpy_s(ev.text, YZ_MAX_LOG_TEXT, text, _TRUNCATE);

    Lock();
    if (g_logQueue.size() > 256)
        g_logQueue.pop_front();
    g_logQueue.push_back(ev);
    Unlock();

    if (g_wakeEvent != nullptr)
        SetEvent(g_wakeEvent);
}

void SendStatusToHost(DWORD opcode)
{
    if (!g_csInit)
        return;
    Lock();
    g_statusQueue.push_back(opcode);
    if (g_statusQueue.size() > 16)
        g_statusQueue.pop_front();
    Unlock();

    if (g_wakeEvent != nullptr)
        SetEvent(g_wakeEvent);
}

bool IsModulePathUnderTargetDir(HMODULE mod)
{
    std::wstring path = yz::GetModuleFilePath(mod);
    if (path.empty())
        return false;
    if (!g_targetDir.empty() && yz::IsUnderDir(path, g_targetDir))
        return true;
    return yz::IsYuanzhiInstallPath(path);
}

bool IsWindowOfThisProcess(HWND hwnd)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    return pid == GetCurrentProcessId();
}

void LogHooked(const wchar_t* fmt, ...)
{
    (void)fmt;
}

/* 采集组件的名字标记：抓屏子进程（真实形态 C:\Windows\SysWOW64\rundll32.exe "…\ExdDtDup.dll",RunCapture 0）、
   以及可能的其它采集实现。命令行与已加载模块两处都用它。 */
/* v0.6.60：补上 Thumbnail 与 AdCap。缩略图是教师端**持续刷新**的那条路（教师很少点开单台监视），
    静态分析指向 Thumbnail.ads（加载在 Yistart 内、自带 GDI）与 AdCap.dll（CreateCpObject + 一整套 GDI）。
    缺了这两个名字，ProcessLoadedCaptureComponent() 在"只加载了它们的宿主"里恒为假，
    文件通道那条唯一确定能到达抓屏进程的路径就不会武装冻结。 */
static const wchar_t* const kCaptureMarks[] = { L"ExdDtDup", L"ExdElite", L"ExdPaint", L"ScreenRecoder",
                                                L"Thumbnail", L"AdCap" };

/* 本进程的**命令行**里有没有采集组件标记。
   用途见 EngineIsTargetHost：抓屏子进程的自身路径既不在远志目录下、也不叫 YZSimTarget，
   只能靠它命令行上挂着 "…\ExdDtDup.dll",RunCapture 0 这类痕迹认出来。 */
/* 自身进程名像"采集宿主"：抓屏子进程在机房里就是 rundll32.exe；厂商另一种采集实现在 ScreenRecoder.exe。
   这个判据**不单独成立**，必须与"命令行带采集痕迹"合起来用——否则我们自己的工具
   （命令行里可能恰好提到 ExdDtDup.dll 的路径）也会被钩上。 */
static bool LooksLikeCaptureHostName(const std::wstring& exe)
{
    return yz::ContainsNoCase(exe, L"rundll32") ||
           yz::ContainsNoCase(exe, L"ScreenRecoder") ||
           yz::ContainsNoCase(exe, L"Yistart");
}

static bool CommandLineHasCaptureMark()
{
    const wchar_t* cl = GetCommandLineW();
    if (cl == nullptr)
        return false;
    const std::wstring cmd = cl;
    for (const wchar_t* m : kCaptureMarks)
    {
        if (yz::ContainsNoCase(cmd, m))
            return true;
    }
    return false;
}

bool ProcessLoadedCaptureComponent();   /* 定义在本文件后面，这里先用 */

bool EngineIsTargetHost()
{
    std::wstring exe = yz::GetSelfPath();
    if (exe.empty())
        return false;
    if (yz::IsYuanzhiInstallPath(exe))
        return true;
    if (yz::ContainsNoCase(exe, L"YZSimTarget.exe"))
        return true;
    if (GetModuleHandleW(L"Rmdesk.ads") != nullptr)
        return true;
    if (GetModuleHandleW(L"PlayerGUI.dll") != nullptr)
        return true;
    /* v0.6.45：认下**抓屏子进程**。2026-10-16 机房实测：注入到 pid=6868（rundll32.exe 跑
       ExdDtDup.dll,RunCapture 0）后，日志里一行 [Hook pid=6868] 都没有——因为上面四条它全不满足，
       引擎打完"宿主进程不是远志学生端/模拟目标"就退出了，于是 DXGI 冻结与取证钩子都没装上，
       教师端看到的画面始终是实时的。判据保持**窄**：只认采集组件痕迹（命令行或已加载模块），
       **不按进程名放行**——否则任何 rundll32 都会被我们挂钩子。 */
    if (ProcessLoadedCaptureComponent())
        return true;                    /* 已加载采集组件：最硬的判据 */
    if (CommandLineHasCaptureMark() && LooksLikeCaptureHostName(exe))
        return true;                    /* 命令行挂着采集痕迹，且自身是那种宿主（rundll32 / ScreenRecoder 等） */
    return false;
}

/* 本进程是不是"抓屏进程"：看自己加载的模块里有没有采集组件（不缓存否定结果——子进程可能稍后
   才加载 ExdDtDup.dll，而我们收到配置的时机说不定更早）。 */
bool ProcessLoadedCaptureComponent()
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE)
        return false;
    bool found = false;
    MODULEENTRY32W me;
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me))
    {
        do
        {
            for (const wchar_t* m : kCaptureMarks)
            {
                std::wstring name = me.szModule;
                std::wstring mark = m;
                for (size_t k = 0; k < name.size(); ++k) name[k] = static_cast<wchar_t>(towlower(name[k]));
                for (size_t k = 0; k < mark.size(); ++k) mark[k] = static_cast<wchar_t>(towlower(mark[k]));
                if (name.find(mark) != std::wstring::npos)
                {
                    found = true;
                    break;
                }
            }
            if (found)
                break;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

void EngineApplyConfig(const YZ_CONFIG& cfg)
{
    g_configFlags = cfg.flags;
    /* 控制位单独存一份：g_flags 只保留功能位，控制位得另找地方放（见 yz_hook_state.h） */
    InterlockedExchange(&g_blockMessageHooks,
                       ((cfg.flags & YZ_CFG_BLOCK_MESSAGE_HOOKS) != 0) ? 1 : 0);

    /* DXGI 取证（默认关）：只有打开时才装钩子——关闭时本模块一行代码都不跑，
       也不会把 dxgi.dll 拖进目标进程（LoadLibrary 在安装函数里才发生）。 */
    const bool wantTrace = (cfg.flags & YZ_CFG_TRACE_DUPLICATION) != 0;
    const bool captureProc = ProcessLoadedCaptureComponent();   /* 本进程是不是抓屏进程（v0.6.33） */
    const bool wantFreeze  = captureProc && (cfg.flags & YZ_FLAG_ANTI_MONITOR) != 0;
    InterlockedExchange(&g_traceDuplication, wantTrace ? 1 : 0);
    yzhook::DupTraceSetFreeze(wantFreeze);
    /* v0.6.33 诊断：四个判定值镜像回宿主——冻结没生效时一眼看出是哪个条件挂的。
       本机就是靠它定位了"替身改名导致钩子不启用"和"防监视位记成 0x20（实际 0x8）"两个问题。 */
    yzhook::SendLogToHost(YZ_LOG_INFO,
        yz::Format(L"[DXGI 判定] captureProc=%d wantTrace=%d wantFreeze=%d flags=0x%08X",
                   captureProc ? 1 : 0, wantTrace ? 1 : 0, wantFreeze ? 1 : 0,
                   cfg.flags).c_str());
    if (wantTrace || wantFreeze)
        yzhook::DupTraceInstall(true);

    bool guard = (cfg.flags & YZ_CFG_EXAM_GUARD) != 0;
    if (!guard && g_examGuard)
    {
        /* 运行中关掉考试守护：立刻退出熔断状态 */
        InterlockedExchange(&yzhook::g_examMode, 0);
        g_examGuardOffLogged = false;
    }
    g_examGuard = guard;

    if (cfg.windowPercent >= 20 && cfg.windowPercent <= 100)
        g_windowPercent = cfg.windowPercent;
    WindowHooksSetTopmost((cfg.flags & YZ_FLAG_TOPMOST) != 0);
    ApplyEffectiveFlags();
    SendStatusToHost(YZ_EVT_STATUS);
    YZLOGI(L"应用配置: flags=0x%08X percent=%u 考试守护=%s",
           cfg.flags, g_windowPercent, g_examGuard ? L"开" : L"关");
}

void EngineSetFlag(DWORD flag, bool on)
{
    if (on)
        g_configFlags |= flag;
    else
        g_configFlags &= ~flag;
    ApplyEffectiveFlags();
    SendStatusToHost(YZ_EVT_STATUS);
}

void EngineFillStatus(YZ_STATUS* status)
{
    if (status == nullptr)
        return;
    FillStatus(status, 0);
}

bool EngineIsExamMode()
{
    return g_examMode != 0;
}

namespace
{
/* 把引擎（跑在目标进程里）的每一条 YZLOG 镜像进管道。
   动机（2026-09-23 复核 P0）：hook DLL 的日志目录是**目标进程**的 %TEMP%，目标以
   SYSTEM 运行时那是 C:\Windows\Temp\YZTrainer\yzt.log，永远进不了宿主导出的诊断包——
   现场只剩 SendLogToHost 显式发的那几行，HookAttach 失败、NativeUnhook 跳过、
   策略落点自报（PolicyHive）、hook 组安装失败这些关键证据全部丢失。
   安全性：yz::LogWrite 是在离开它自己的临界区之后才回调 sink 的，而 SendLogToHost
   只做"入队 + SetEvent"，不会再写日志，因此不会自激死锁或递归。 */
void LogSinkToHost(int level, const wchar_t* text, void* /*ctx*/)
{
    SendLogToHost(level, text);
}
} /* namespace */

void EngineStart()
{
    if (g_running)
        return;

    if (!g_csInit)
    {
        InitializeCriticalSection(&g_cs);
        g_csInit = true;
    }

    /* 必须在 g_csInit 之后注册：SendLogToHost 在临界区未初始化时会直接丢弃。 */
    yz::LogSetSink(&LogSinkToHost, nullptr);

    g_targetDir = yz::ToLower(yz::DirNameOf(yz::GetSelfPath()));
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_wakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (g_stopEvent == nullptr || g_wakeEvent == nullptr)
    {
        YZLOGE(L"EngineStart: 事件对象创建失败");
        return;
    }

    g_running = true;
    g_thread = CreateThread(nullptr, 0, EngineThreadEntry, nullptr, 0, nullptr);
    if (g_thread == nullptr)
    {
        YZLOGE(L"EngineStart: 工作线程创建失败");
        g_running = false;
    }
}

void EngineStop()
{
    if (g_stopEvent != nullptr)
        SetEvent(g_stopEvent);
    if (g_thread != nullptr)
    {
        WaitForSingleObject(g_thread, 3000);
        CloseHandle(g_thread);
        g_thread = nullptr;
    }
    if (g_stopEvent != nullptr)
    {
        CloseHandle(g_stopEvent);
        g_stopEvent = nullptr;
    }
    if (g_wakeEvent != nullptr)
    {
        CloseHandle(g_wakeEvent);
        g_wakeEvent = nullptr;
    }
    g_running = false;
}
} /* namespace yzhook */
