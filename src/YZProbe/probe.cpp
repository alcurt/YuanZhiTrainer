#include "probe.h"

#include "../common/yz_capture.h"
#include "../common/yz_util.h"

#include <iphlpapi.h>
#include <string.h>
#include <tcpmib.h>
#include <udpmib.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <winver.h>

#include <stdio.h>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "version.lib")

namespace
{
std::wstring ArchText(DWORD pid)
{
    bool x86 = true;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h == nullptr)
        return L"未知";
    BOOL wow64 = FALSE;
    if (IsWow64Process(h, &wow64))
        x86 = wow64 != FALSE;
    CloseHandle(h);
    return x86 ? L"x86" : L"x64";
}

std::wstring SelfArchText()
{
#ifdef _WIN64
    return L"x64";
#else
    return L"x86";
#endif
}

bool CollectModules(DWORD pid, std::vector<ProbeModule>& out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE)
        return false;

    MODULEENTRY32W me;
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me))
    {
        do
        {
            ProbeModule mod;
            mod.name = me.szModule;
            mod.path = me.szExePath;
            mod.base = me.modBaseAddr;
            out.push_back(mod);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return true;
}

/* ---------- 注入能力诊断：回答"为什么注入不进去" ---------- */

/* PROTECTION_LEVEL 枚举（见 WinBase.h）：它不是 PS_PROTECTION 的位域，
   0xFFFFFFFE 表示“无保护”，0..8 才是具体的 PP/PPL 级别。 */
const wchar_t* ProtectionLevelText(DWORD level)
{
    switch (level)
    {
    case 0xFFFFFFFE: return L"无保护";
    case 0xFFFFFFFF: return L"同调用者级别(SAME)";
    case 0x00000000: return L"PPL/WinTcbLight";
    case 0x00000001: return L"PP/Windows";
    case 0x00000002: return L"PPL/WindowsLight";
    case 0x00000003: return L"PPL/AntimalwareLight";
    case 0x00000004: return L"PPL/LsaLight";
    case 0x00000005: return L"PP/WinTcb";
    case 0x00000006: return L"PPL/CodeGenLight";
    case 0x00000007: return L"PP/Authenticode";
    case 0x00000008: return L"PPL_APP";
    default:         return L"未知";
    }
}

/* GetProcessInformation(ProcessProtectionLevelInfo = 7)，Win8.1+，动态解析以兼容旧系统 */
/* 用**已经打开的**句柄查保护级别：CollectProcesses 已经为每个进程开了 QUERY_LIMITED 句柄，
   这里复用可以避免每进程再多开一次句柄（也顺带解决"必须在晋级成远志之前就查到级别"的问题）。 */
bool QueryProtectionLevelHandle(HANDLE hp, DWORD* outLevel)
{
    typedef BOOL (WINAPI *PFN_GetProcessInformation)(HANDLE, int, LPVOID, DWORD);
    static PFN_GetProcessInformation s_fn       = nullptr;
    static bool                      s_resolved = false;
    if (!s_resolved)
    {
        s_resolved = true;
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32 != nullptr)
            s_fn = reinterpret_cast<PFN_GetProcessInformation>(GetProcAddress(k32, "GetProcessInformation"));
    }
    if (s_fn == nullptr || hp == nullptr)
        return false;

    DWORD      level = 0;
    const BOOL ok    = s_fn(hp, 7, &level, sizeof(level));
    if (ok == FALSE)
        return false;
    *outLevel = level;
    return true;
}

bool QueryProtectionLevel(DWORD pid, DWORD* outLevel)
{
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hp == nullptr)
        return false;
    const bool ok = QueryProtectionLevelHandle(hp, outLevel);
    CloseHandle(hp);
    return ok;
}

/* PUBLIC_OBJECT_BASIC_INFORMATION：4 + 4 + 10*4（保留字段）= 56 字节。
   注意内核要求传入长度与它**完全相等**：传 64 字节会返回
   STATUS_INFO_LENGTH_MISMATCH (0xC0000004) 而不是填满缓冲区。
   0.5.0 之前这里传的就是 64，于是"句柄实得权限"这一列永远是空——
   偏偏它才是区分"权限不够"和"句柄权限被驱动削掉"的唯一证据。 */
struct YzObjectBasicInformation
{
    ULONG       attributes;
    ACCESS_MASK grantedAccess;
    ULONG       handleCount;
    ULONG       pointerCount;
    ULONG       reserved[10];
};

static_assert(sizeof(YzObjectBasicInformation) == 56,
              "PUBLIC_OBJECT_BASIC_INFORMATION 必须是 56 字节");

typedef LONG (NTAPI *PFN_NtQueryObject)(HANDLE, int, PVOID, ULONG, PULONG);

PFN_NtQueryObject ResolveNtQueryObject()
{
    static PFN_NtQueryObject s_fn       = nullptr;
    static bool             s_resolved = false;
    if (!s_resolved)
    {
        s_resolved = true;
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt != nullptr)
            s_fn = reinterpret_cast<PFN_NtQueryObject>(GetProcAddress(nt, "NtQueryObject"));
    }
    return s_fn;
}

/* NtQueryObject(ObjectBasicInformation) 读出句柄的“真实”授予权限。
   若内核组件（ObRegisterCallbacks）或 PPL 把 VM_* 剥掉了，这里会明显少于请求值。 */
DWORD QueryGrantedAccess(HANDLE h, DWORD* outStatus)
{
    if (outStatus != nullptr)
        *outStatus = 0;

    PFN_NtQueryObject fn = ResolveNtQueryObject();
    if (fn == nullptr)
    {
        if (outStatus != nullptr)
            *outStatus = 0xFFFFFFFFu;   /* ntdll 里没有这个导出 */
        return 0;
    }

    YzObjectBasicInformation info;
    ZeroMemory(&info, sizeof(info));
    ULONG ret = 0;
    const LONG st = fn(h, 0, &info, sizeof(info), &ret);
    if (outStatus != nullptr)
        *outStatus = static_cast<DWORD>(st);
    if (st != 0)
        return 0;
    return info.grantedAccess;
}

/* 逐权限位实测。放在组合掩码那次 OpenProcess **之前**跑完：
   组合掩码打不开时会早退，而那时候逐位数据才最有用。 */
void ProbeRightsOneByOne(DWORD pid, ProbeAccess& ap)
{
    struct RightName
    {
        DWORD        mask;
        const wchar_t* name;
    };
    static const RightName kRights[] =
    {
        { PROCESS_QUERY_LIMITED_INFORMATION, L"PROCESS_QUERY_LIMITED_INFORMATION" },
        { PROCESS_QUERY_INFORMATION,         L"PROCESS_QUERY_INFORMATION" },
        { PROCESS_VM_READ,                   L"PROCESS_VM_READ" },
        { PROCESS_VM_WRITE,                  L"PROCESS_VM_WRITE" },
        { PROCESS_VM_OPERATION,              L"PROCESS_VM_OPERATION" },
        { PROCESS_CREATE_THREAD,             L"PROCESS_CREATE_THREAD" },
        { PROCESS_DUP_HANDLE,                L"PROCESS_DUP_HANDLE" },
        { PROCESS_SUSPEND_RESUME,            L"PROCESS_SUSPEND_RESUME" },
    };

    for (size_t i = 0; i < ARRAYSIZE(kRights); i++)
    {
        ProbeAccessRight r;
        r.name        = kRights[i].name;
        r.requested   = kRights[i].mask;
        r.opened      = false;
        r.err         = 0;
        r.granted     = 0;
        r.queryStatus = 0;
        r.stripped    = false;

        HANDLE h = OpenProcess(kRights[i].mask, FALSE, pid);
        if (h == nullptr)
        {
            r.err = GetLastError();
        }
        else
        {
            r.opened  = true;
            r.granted = QueryGrantedAccess(h, &r.queryStatus);
            r.stripped = (r.granted & kRights[i].mask) != kRights[i].mask;
            CloseHandle(h);
        }
        ap.rights.push_back(r);
    }
}

/* 线程句柄是否同样被削：这条决定"线程劫持"类注入路线还有没有可能。 */
void ProbeThreadRight(DWORD pid, std::wstring& out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE)
    {
        out = L"未测（线程快照失败）";
        return;
    }

    THREADENTRY32 te;
    ZeroMemory(&te, sizeof(te));
    te.dwSize = sizeof(te);

    DWORD tid = 0;
    if (Thread32First(snap, &te))
    {
        do
        {
            if (te.th32OwnerProcessID == pid)
            {
                tid = te.th32ThreadID;
                break;
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);

    if (tid == 0)
    {
        out = L"未测（找不到目标线程）";
        return;
    }

    const DWORD want = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                       THREAD_QUERY_INFORMATION;
    HANDLE ht = OpenThread(want, FALSE, tid);
    if (ht == nullptr)
    {
        out = yz::Format(L"tid=%u 失败 err=0x%08X", tid, GetLastError());
        return;
    }

    DWORD st = 0;
    const DWORD granted = QueryGrantedAccess(ht, &st);
    CloseHandle(ht);
    out = yz::Format(L"tid=%u 成功 请求=0x%08X 实得=0x%08X%s（NtQueryObject=0x%08X）",
                     tid, static_cast<unsigned>(want), static_cast<unsigned>(granted),
                     (granted & want) == want ? L"" : L" 被削", st);
}

std::wstring StepText(bool ok, DWORD err)
{
    return ok ? std::wstring(L"成功") : yz::Format(L"失败 err=0x%08X", err);
}

ULONG_PTR FirstModuleBase(DWORD pid, DWORD* outCount)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE)
    {
        if (outCount != nullptr)
            *outCount = 0;
        return 0;
    }

    MODULEENTRY32W me;
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);

    ULONG_PTR base  = 0;
    DWORD     count = 0;
    if (Module32FirstW(snap, &me))
    {
        base  = reinterpret_cast<ULONG_PTR>(me.modBaseAddr);
        count = 1;
        while (Module32NextW(snap, &me))
            count++;
    }
    CloseHandle(snap);

    if (outCount != nullptr)
        *outCount = count;
    return base;
}

/* 实测注入前置能力。只写自己刚分配的那一页并立刻释放，不碰目标已有内存。 */
void ProbeAccessCapability(DWORD pid, ProbeData& data)
{
    if (pid == GetCurrentProcessId())
        return;

    ProbeAccess ap;
    ap.pid             = pid;
    ap.protectionLevel = 0;
    ap.grantedAccess   = 0;
    ap.grantedStatus   = 0;

    /* 与注入器同口径：先开 SeDebug，否则诊断结果会比真实注入更悲观 */
    const bool seDebug = yz::EnablePrivilege(SE_DEBUG_NAME);
    ap.privNote = seDebug ? L"已启用 SeDebugPrivilege"
                          : L"未能启用 SeDebugPrivilege（探针未提权？）";

    DWORD level = 0;
    if (QueryProtectionLevel(pid, &level))
    {
        ap.protectionLevel = level;
        ap.protectionText  = yz::Format(L"%s (level=0x%08X)", ProtectionLevelText(level), level);
    }
    else
    {
        ap.protectionLevel = 0;
        ap.protectionText = L"查询失败（系统过旧或权限不足）";
    }

    DWORD         modCount  = 0;
    const ULONG_PTR firstBase = FirstModuleBase(pid, &modCount);
    if (modCount == 0)
        ap.moduleRead = L"失败（模块枚举为空：连目标内存都读不到，通常已被保护）";
    else
        ap.moduleRead = yz::Format(L"可枚举（%u 个模块）", modCount);

    ProbeRightsOneByOne(pid, ap);
    ProbeThreadRight(pid, ap.threadProbe);

    const DWORD want = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                       PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION;
    HANDLE hp = OpenProcess(want, FALSE, pid);
    if (hp == nullptr)
    {
        const std::wstring why =
            yz::Format(L"未测（OpenProcess 失败 err=0x%08X）", GetLastError());
        ap.vmRead = ap.vmWrite = ap.vmOperation = ap.createThread = why;
        if (!seDebug)
            ap.privNote += L"；OpenProcess 失败通常就是没提权——请以管理员身份重跑探针";
        data.access.push_back(ap);
        return;
    }

    ap.grantedAccess = QueryGrantedAccess(hp, &ap.grantedStatus);

    if (firstBase == 0)
    {
        ap.vmRead = L"未测（没有模块基址）";
    }
    else
    {
        BYTE   b   = 0;
        SIZE_T got = 0;
        const BOOL ok = ReadProcessMemory(hp, reinterpret_cast<LPCVOID>(firstBase), &b, 1, &got);
        ap.vmRead = StepText(ok != FALSE, GetLastError());
    }

    void* remote = VirtualAllocEx(hp, nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == nullptr)
    {
        ap.vmOperation = StepText(false, GetLastError());
        ap.vmWrite     = L"未测（分配失败）";
    }
    else
    {
        ap.vmOperation = L"成功";
        DWORD  dummy   = 0x595A;
        SIZE_T written = 0;
        const BOOL ok  = WriteProcessMemory(hp, remote, &dummy, sizeof(dummy), &written);
        ap.vmWrite     = StepText(ok != FALSE && written == sizeof(dummy), GetLastError());
        VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    }

    ap.createThread = L"未测（不在目标进程创建线程，避免副作用）";
    CloseHandle(hp);
    data.access.push_back(ap);
}

/* ---------- 非微软内核驱动（保护件/杀软/还原卡都会出现在这张表里） ---------- */

/* 枚举服务/驱动。ERROR_MORE_DATA 表示缓冲区在两次调用之间不够用了，必须按新的
   needed 重来；直接放弃会让整张表静默变空——服务与驱动两张表都栽在这上面过。 */
bool EnumServicesEx(SC_HANDLE scm, DWORD type, std::vector<BYTE>& buffer, DWORD* count, DWORD* err)
{
    *count = 0;
    *err   = 0;

    for (int attempt = 0; attempt < 4; attempt++)
    {
        DWORD needed = 0, returned = 0, resume = 0;
        const BOOL first = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, type, SERVICE_STATE_ALL,
                                                nullptr, 0, &needed, &returned, &resume, nullptr);
        if (needed == 0)
        {
            *err = GetLastError();
            return first != FALSE;          /* 成功但 0 字节 = 本机确实没有匹配项 */
        }

        /* 多留一点余量，减少"两次调用之间服务数变化"导致的重复失败 */
        buffer.assign(static_cast<size_t>(needed) + 4096, 0);
        resume = 0;
        if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, type, SERVICE_STATE_ALL,
                                  buffer.data(), static_cast<DWORD>(buffer.size()),
                                  &needed, &returned, &resume, nullptr))
        {
            *count = returned;
            return true;
        }

        *err = GetLastError();
        if (*err != ERROR_MORE_DATA)
            return false;
    }
    return false;
}

/* 取版本资源里的某个字符串（CompanyName / FileVersion …） */
std::wstring FileVersionValue(const std::wstring& path, const wchar_t* key)
{
    DWORD       handle = 0;
    const DWORD len    = GetFileVersionInfoSizeW(path.c_str(), &handle);
    if (len == 0)
        return std::wstring();

    std::vector<BYTE> buf(len);
    if (!GetFileVersionInfoW(path.c_str(), 0, len, buf.data()))
        return std::wstring();

    struct LangCp { WORD lang; WORD cp; };
    LangCp* tr = nullptr;
    UINT    cb = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation",
                        reinterpret_cast<LPVOID*>(&tr), &cb) ||
        tr == nullptr || cb < sizeof(LangCp))
        return std::wstring();

    const std::wstring sub =
        yz::Format(L"\\StringFileInfo\\%04X%04X\\%s", tr[0].lang, tr[0].cp, key);
    wchar_t* val = nullptr;
    if (!VerQueryValueW(buf.data(), sub.c_str(), reinterpret_cast<LPVOID*>(&val), &cb) || val == nullptr)
        return std::wstring();
    return std::wstring(val);
}

/* 服务 ImagePath → 真实文件路径：去引号、砍掉 .sys 之后的参数、展开 \SystemRoot */
std::wstring ResolveServicePath(const std::wstring& imagePath)
{
    std::wstring p = yz::Trim(imagePath);
    if (!p.empty() && p[0] == L'"')
    {
        const size_t e = p.find(L'"', 1);
        if (e != std::wstring::npos)
            p = p.substr(1, e - 1);
    }

    const std::wstring lower  = yz::ToLower(p);
    const size_t       sysPos = lower.find(L".sys");
    if (sysPos != std::wstring::npos)
        p = p.substr(0, sysPos + 4);

    if (p.size() >= 11 && _wcsnicmp(p.c_str(), L"\\SystemRoot", 11) == 0)
        p = L"%SystemRoot%" + p.substr(11);
    else if (p.size() >= 9 && _wcsnicmp(p.c_str(), L"System32\\", 9) == 0)
        p = L"%SystemRoot%\\" + p;

    wchar_t expanded[MAX_PATH * 2] = {0};
    if (ExpandEnvironmentStringsW(p.c_str(), expanded, ARRAYSIZE(expanded)) != 0)
        p = expanded;
    return p;
}

void CollectThirdPartyDrivers(ProbeData& data)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (scm == nullptr)
    {
        data.notes.push_back(yz::Format(L"驱动清单未采集：OpenSCManager 失败 err=%u",
                                        GetLastError()));
        return;
    }

    std::vector<BYTE> buffer;
    DWORD             returned = 0;
    DWORD             enumErr  = 0;
    if (!EnumServicesEx(scm, SERVICE_DRIVER, buffer, &returned, &enumErr))
    {
        data.notes.push_back(yz::Format(L"驱动清单未采集：服务枚举失败 %s"
                                        L"（这张表为空时不要再下\"没有保护件\"的结论）",
                                        yz::Win32ErrorMessage(enumErr).c_str()));
        CloseServiceHandle(scm);
        return;
    }

    ENUM_SERVICE_STATUS_PROCESSW* items =
        reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
    for (DWORD i = 0; i < returned; i++)
    {
        ProbeDriver d;
        d.name  = items[i].lpServiceName != nullptr ? items[i].lpServiceName : L"";
        d.state = items[i].ServiceStatusProcess.dwCurrentState;

        std::wstring path;
        SC_HANDLE svc = OpenServiceW(scm, d.name.c_str(), SERVICE_QUERY_CONFIG);
        if (svc != nullptr)
        {
            DWORD cfgSize = 0;
            QueryServiceConfigW(svc, nullptr, 0, &cfgSize);
            if (cfgSize != 0)
            {
                std::vector<BYTE> cfgBuf(cfgSize);
                QUERY_SERVICE_CONFIGW* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
                if (QueryServiceConfigW(svc, cfg, cfgSize, &cfgSize) && cfg->lpBinaryPathName != nullptr)
                    path = cfg->lpBinaryPathName;
            }
            CloseServiceHandle(svc);
        }

        d.imagePath   = ResolveServicePath(path);
        d.company     = FileVersionValue(d.imagePath, L"CompanyName");
        d.fileVersion = FileVersionValue(d.imagePath, L"FileVersion");
        if (_wcsicmp(d.company.c_str(), L"Microsoft Corporation") == 0)
            continue;                        /* 微软自带驱动不列 */
        data.drivers.push_back(d);
    }

    CloseServiceHandle(scm);
}

/* 进程模块读不到时的兜底：扫安装目录 Organs\*.ads 与 KsFiles\*.dll 的导出表，
   用来判断“调用远志自身解锁入口”这条路是否还成立。 */
void CollectDiskExports(const std::wstring& exePath, ProbeProcess& p)
{
    const std::wstring dir = yz::DirNameOf(exePath);
    if (dir.empty())
        return;

    static const wchar_t* const kDirs[] = { L"Organs", L"KsFiles" };
    for (size_t d = 0; d < sizeof(kDirs) / sizeof(kDirs[0]); d++)
    {
        const std::wstring pattern = yz::JoinPath(yz::JoinPath(dir, kDirs[d]), L"*.*");
        WIN32_FIND_DATAW fd;
        HANDLE find = FindFirstFileW(pattern.c_str(), &fd);
        if (find == INVALID_HANDLE_VALUE)
            continue;

        do
        {
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                continue;
            const std::wstring name = fd.cFileName;
            if (!yz::ContainsNoCase(name, L".dll") && !yz::ContainsNoCase(name, L".ads"))
                continue;
            if (fd.nFileSizeHigh != 0 || fd.nFileSizeLow > 8u * 1024u * 1024u)
                continue;

            ProbeModule m;
            m.name = name;
            m.path = yz::JoinPath(yz::JoinPath(dir, kDirs[d]), name);
            m.base = nullptr;

            /* 第三方运行库/图形库的导出表与“远志自己的解锁入口”无关，
               全列出来会把报告撑到几百 KB，这里跳过。 */
            static const wchar_t* const kNoise[] =
            {
                L"gdiplus", L"mfc", L"msvc", L"msxml", L"cabinet", L"comctl",
                L"shlwapi", L"oleaut", L"vcruntime", L"zlib", L"libeay", L"ssleay"
            };
            bool skip = false;
            for (size_t n = 0; n < sizeof(kNoise) / sizeof(kNoise[0]); n++)
            {
                if (yz::ContainsNoCase(name, kNoise[n]))
                {
                    skip = true;
                    break;
                }
            }
            if (skip)
                continue;

            ProbeReadExports(m.path, m.exports);

            /* 单个模块最多保留 40 个导出，避免个别大库把报告撑爆 */
            const size_t kMaxExports = 40;
            if (m.exports.size() > kMaxExports)
            {
                const size_t total = m.exports.size();
                m.exports.resize(kMaxExports);
                m.exports.push_back(yz::Format(L"…（另有 %u 个导出）", static_cast<unsigned>(total - kMaxExports)));
            }
            if (!m.exports.empty())
                p.diskModules.push_back(m);
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
}

/* 远志的采集层走 DXGI 桌面复制还是 GDI 抓屏？——它决定"冻结画面"要钩哪条路径。
   2026-10-09 静态取证（远志课堂学生端副本，dumpbin 实测）：
     KsFiles\ExdDtDup.dll 依赖 d3d11.dll、导入 D3D11CreateDevice，
     导出 InitDD / DestroyDD / DtEnableSnatch / DtDisableSnatch / DtDoCopy /
     DtGetBuffer / DtReleaseBuffer / RunCapture（DD = Desktop Duplication）；
     它**不导入**任何 GDI 抓屏 API（BitBlt / StretchBlt / PrintWindow / GetDC 全无）。
     → 采集层是 DXGI 桌面复制，冻结画面只钩 GDI 不够，必须准备 DXGI 路径。
   这里把"本次运行到底有没有把它加载起来"记进报告：上机一次即可确认。 */
/* 采集栈一行判词：判定逻辑与判词都交给 common/yz_capture.cpp（与主程序共用，
   避免两份报告对同一件事说法不同）。 */
std::wstring GraphicsStackDesc(const ProbeProcess& p)
{
    std::vector<std::wstring> names;
    names.reserve(p.modules.size());
    for (size_t i = 0; i < p.modules.size(); i++)
        names.push_back(p.modules[i].name);
    return ProbeCaptureStackLine(p.pid, p.name, p.path, names);
}

void CollectProcesses(ProbeData& data, bool includeAllModules)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return;

    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe))
    {
        do
        {
            if (pe.th32ProcessID == 0)
                continue;

            ProbeProcess p;
            p.pid        = pe.th32ProcessID;
            p.name       = pe.szExeFile;
            p.path       = yz::GetProcessImagePath(p.pid);
            p.isYuanzhi  = ProbeIsYuanzhiPath(p.path, p.name);
            p.integrity  = 0;
            p.elevated   = false;
            p.protectionLevel = 0;
            p.protectionKnown = false;
            p.modulesReadable = false;
            p.hasCaptureModule = false;

            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid);
            if (hp != nullptr)
            {
                p.user     = yz::GetHandleUser(hp);
                p.integrity = yz::GetHandleIntegrityRid(hp);
                yz::IsProcessHandleElevated(hp, &p.elevated);
                /* 保护级别对**每个**进程都查，而且必须在下面"因采集组件晋级成远志"之前查完：
                   v0.6.23 之前只在 isYuanzhi 时查，晋级发生在之后，于是那类（正是真正持
                   DuplicateOutput 的）进程级别留在初值 0，被报告成"PPL/WinTcbLight"。 */
                DWORD level = 0;
                if (QueryProtectionLevelHandle(hp, &level))
                {
                    p.protectionLevel = level;
                    p.protectionKnown = true;
                }
                CloseHandle(hp);
            }

            /* 决定要不要为这个进程枚举完整模块表：
               - --modules：全部进程
               - 远志进程 / 自己：需要（远志进程还要读导出表、做注入能力实测）
               - 其余进程：先跳过，由下面的"采集组件轻量扫描"兜住。
                 2026-10-11 理由：厂商采集组件可能挂在一个"看起来不像远志"的进程里
                 （ExdDtDup.dll 自己就导入 CreateProcessW/DuplicateTokenEx/切桌面），
                 只扫远志命名的进程会漏掉真正持 DuplicateOutput 的那个。 */
            const bool self = (p.pid == GetCurrentProcessId());
            if (!includeAllModules && !p.isYuanzhi && !self)
            {
                std::wstring hitName;
                std::wstring hitPath;
                if (ProbeScanCaptureModule(p.pid, &hitName, &hitPath))
                {
                    p.hasCaptureModule  = true;
                    p.captureModuleName = hitName;
                    p.captureModulePath = hitPath;
                    p.isYuanzhi         = true;
                }
                data.processes.push_back(p);
                continue;
            }

            p.modulesAttempted = true;   /* v0.6.93：这一支才是"真的尝试了全量枚举" */
            p.modulesReadable = CollectModules(p.pid, p.modules) && !p.modules.empty();
            for (size_t i = 0; i < p.modules.size(); i++)
            {
                const std::wstring& modName = p.modules[i].name;
                if (yz::ContainsNoCase(modName, L".ads") ||
                    yz::ContainsNoCase(modName, L"ExdHooks") ||
                    yz::ContainsNoCase(modName, L"KeyboardHook") ||
                    yz::ContainsNoCase(modName, L"PlayerGUI"))
                {
                    p.isYuanzhi = true;
                }
                if (yz::IsCaptureStackModule(modName))
                {
                    p.isYuanzhi = true;
                    if (!p.hasCaptureModule)
                    {
                        p.hasCaptureModule  = true;
                        p.captureModuleName = modName;
                        p.captureModulePath = p.modules[i].path;
                    }
                }
            }

            /* 远志模块的导出表：后续“调用对方自己的解锁入口”时要用 */
            for (size_t i = 0; i < p.modules.size(); i++)
            {
                const std::wstring& modPath = p.modules[i].path;
                if (modPath.empty())
                    continue;
                if (!yz::ContainsNoCase(modPath, L"YZinfo") && !yz::ContainsNoCase(modPath, L"GZYZ"))
                    continue;
                ProbeReadExports(modPath, p.modules[i].exports);
            }

            if (p.isYuanzhi)
            {
                /* 采集层是 DXGI 还是 GDI，直接写进报告（冻结画面要按它选钩子路径）。
                   轻量扫描命中的进程没有完整模块表，只报"命中了哪个组件"——
                   不要在这里套用完整判词，否则那一串"内存 X=否"全是未枚举导致的假否定。 */
                if (p.hasCaptureModule && p.modules.empty())
                {
                    data.notes.push_back(yz::Format(
                        L"采集组件扫描命中（只扫了采集相关模块、未逐一枚举）: PID=%u %s 加载了 %s；模块路径=%s",
                        p.pid, p.name.c_str(), p.captureModuleName.c_str(),
                        p.captureModulePath.c_str()));
                }
                else
                {
                    data.notes.push_back(GraphicsStackDesc(p));
                }
                if (!p.modulesReadable && !p.hasCaptureModule)
                {
                    data.notes.push_back(yz::Format(
                        L"模块枚举失败（读不到目标内存，通常意味着进程受保护）: PID=%u %s；"
                        L"此时上面那行的“内存未见…”是“读不到”，不能当“没加载”用",
                        p.pid, p.name.c_str()));
                    CollectDiskExports(p.path, p);
                }
                if (_wcsicmp(p.name.c_str(), L"Nmdeputy.exe") == 0)
                {
                    data.notes.push_back(yz::Format(
                        L"检测到网管版守卫进程 Nmdeputy.exe (PID=%u)：注入目标应优先客户端 Yistart.exe",
                        p.pid));
                }
                /* 现场第一手数据：能不能读 / 分配 / 写这个进程 */
                ProbeAccessCapability(p.pid, data);
            }

            data.processes.push_back(p);
        } while (Process32NextW(snap, &pe));

    }
    CloseHandle(snap);

    /* 汇总：这一趟到底有没有人在抓本机屏。教师监视/缩略图那一下是瞬时的，
       散在逐进程的 notes 里不好判读，所以再补一行。 */
    std::wstring hits;
    std::wstring gdiHelpers;
    for (size_t i = 0; i < data.processes.size(); i++)
    {
        const ProbeProcess& p = data.processes[i];
        if (p.hasCaptureModule)
        {
            hits += yz::Format(L"PID=%u %s → %s；", p.pid, p.name.c_str(), p.captureModuleName.c_str());
        }
        if (yz::IsCaptureStackProcessName(p.name))
        {
            gdiHelpers += yz::Format(L"PID=%u %s；", p.pid, p.name.c_str());
        }
    }
    if (hits.empty())
    {
        data.notes.push_back(L"采集组件扫描：全进程均未加载 ExdDtDup/ExdElite/ExdPaint"
                             L"（说明采样这一刻没人抓本机屏，或抓屏不经过这几个模块）");
    }
    else
    {
        data.notes.push_back(L"采集组件扫描命中：" + hits);
    }
    if (!gdiHelpers.empty())
    {
        data.notes.push_back(L"GDI 抓屏 helper 正在运行（独立进程，不在我们的注入目标里）：" + gdiHelpers);
    }
}

struct WindowCtx
{
    ProbeData* data;
};

BOOL CALLBACK WindowProc(HWND hwnd, LPARAM lParam)
{
    WindowCtx* ctx = reinterpret_cast<WindowCtx*>(lParam);
    ProbeData* data = ctx->data;

    ProbeWindow w;
    w.hwnd = hwnd;
    w.pid  = 0;
    GetWindowThreadProcessId(hwnd, &w.pid);
    w.processName = yz::GetProcessImagePath(w.pid);
    w.processName = yz::FileNameOf(w.processName);

    wchar_t cls[256] = {0};
    wchar_t title[512] = {0};
    GetClassNameW(hwnd, cls, 256);
    GetWindowTextW(hwnd, title, 512);
    w.className = cls;
    w.title     = title;

    GetWindowRect(hwnd, &w.rect);
    w.style   = GetWindowLongW(hwnd, GWL_STYLE);
    w.exStyle = GetWindowLongW(hwnd, GWL_EXSTYLE);
    w.topmost = (w.exStyle & WS_EX_TOPMOST) != 0;
    w.visible = IsWindowVisible(hwnd) != FALSE;
    w.borderless = (w.style & WS_CAPTION) != WS_CAPTION;

    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi;
    mi.cbSize = sizeof(mi);
    ZeroMemory(&w.monitorRect, sizeof(w.monitorRect));
    w.monitorIndex = 0;
    if (GetMonitorInfoW(mon, &mi))
    {
        w.monitorRect = mi.rcMonitor;
        const int tol = 3;
        w.coversMonitor = (w.rect.left <= mi.rcMonitor.left + tol &&
                           w.rect.top <= mi.rcMonitor.top + tol &&
                           w.rect.right >= mi.rcMonitor.right - tol &&
                           w.rect.bottom >= mi.rcMonitor.bottom - tol);
    }
    else
    {
        w.coversMonitor = false;
    }

    std::wstring procPath = yz::GetProcessImagePath(w.pid);
    w.isYuanzhi = ProbeIsYuanzhiPath(procPath, w.processName);

    data->windows.push_back(w);
    return TRUE;
}

void CollectWindows(ProbeData& data)
{
    WindowCtx ctx;
    ctx.data = &data;
    EnumWindows(WindowProc, reinterpret_cast<LPARAM>(&ctx));
}

bool LooksYuanzhiService(const std::wstring& name, const std::wstring& path)
{
    static const wchar_t* kCandidates[] =
    {
        L"exdmirr", L"videfake", L"NdisNetFilter", L"nfndis", L"ExFilter",
        L"DiskFlt", L"UsbFilter", L"GZYZ", L"YZinfo", L"ExdDrvGuard"
    };
    std::wstring lowerName = yz::ToLower(name);
    std::wstring lowerPath = yz::ToLower(path);
    for (size_t i = 0; i < sizeof(kCandidates) / sizeof(kCandidates[0]); i++)
    {
        std::wstring needle = yz::ToLower(kCandidates[i]);
        if (lowerName.find(needle) != std::wstring::npos)
            return true;
        if (!lowerPath.empty() && lowerPath.find(needle) != std::wstring::npos)
            return true;
    }
    return false;
}

void CollectServices(ProbeData& data)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (scm == nullptr)
    {
        data.notes.push_back(L"服务枚举失败（需要管理员权限）: " + yz::Win32ErrorMessage(GetLastError()));
        return;
    }

    std::vector<BYTE> buffer;
    DWORD             returned = 0;
    DWORD             enumErr  = 0;
    if (!EnumServicesEx(scm, SERVICE_DRIVER | SERVICE_WIN32, buffer, &returned, &enumErr))
    {
        data.notes.push_back(yz::Format(L"服务枚举失败: %s",
                                        yz::Win32ErrorMessage(enumErr).c_str()));
        CloseServiceHandle(scm);
        return;
    }

    ENUM_SERVICE_STATUS_PROCESSW* items = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
    for (DWORD i = 0; i < returned; i++)
    {
        ProbeService s;
        s.name    = items[i].lpServiceName != nullptr ? items[i].lpServiceName : L"";
        s.display = items[i].lpDisplayName != nullptr ? items[i].lpDisplayName : L"";
        s.state   = items[i].ServiceStatusProcess.dwCurrentState;
        s.isDriver = (items[i].ServiceStatusProcess.dwServiceType & SERVICE_DRIVER) != 0;

        DWORD cfgSize = 0, startType = 0, launchProtected = 0;
        SC_HANDLE svc = OpenServiceW(scm, s.name.c_str(), SERVICE_QUERY_CONFIG);
        if (svc != nullptr)
        {
            QueryServiceConfigW(svc, nullptr, 0, &cfgSize);
            if (cfgSize != 0)
            {
                std::vector<BYTE> cfgBuf(cfgSize);
                QUERY_SERVICE_CONFIGW* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
                if (QueryServiceConfigW(svc, cfg, cfgSize, &cfgSize))
                {
                    if (cfg->lpBinaryPathName != nullptr)
                        s.imagePath = cfg->lpBinaryPathName;
                    startType = cfg->dwStartType;
                }
            }

            DWORD lpSize = sizeof(launchProtected);
            QueryServiceConfig2W(svc, SERVICE_CONFIG_LAUNCH_PROTECTED,
                                 reinterpret_cast<LPBYTE>(&launchProtected), lpSize, &lpSize);
            CloseServiceHandle(svc);
        }
        s.startType = startType;
        s.launchProtected = launchProtected;
        s.isYuanzhi = LooksYuanzhiService(s.name, s.imagePath);

        if (s.isYuanzhi)
            data.services.push_back(s);
    }

    CloseServiceHandle(scm);
}

std::wstring IpToString(DWORD addr)
{
    return yz::Format(L"%u.%u.%u.%u",
                      addr & 0xFF, (addr >> 8) & 0xFF, (addr >> 16) & 0xFF, (addr >> 24) & 0xFF);
}

std::wstring PortToString(DWORD port)
{
    return yz::Format(L"%u", ((port & 0xFF) << 8) | ((port >> 8) & 0xFF));
}

/* IP Helper 的两张表都是"先问大小、再取内容"，两次调用之间连接数会变，
   第二次返回 ERROR_MORE_DATA 是家常便饭。旧代码只试一次，撞上就**静默丢掉整张表**
   （和服务表当年那个坑同源）。这里带重试 + 余量。
   GetExtendedUdpTable / GetExtendedTcpTable 的 C 级签名只差一个枚举（都是 int），
   所以用同一个函数指针类型接。 */
typedef DWORD (WINAPI *PFN_GetExtendedTable)(PVOID, PDWORD, BOOL, ULONG, int, ULONG);

bool FetchExtendedTable(PFN_GetExtendedTable fn, int tableClass, std::vector<BYTE>& buf)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        DWORD size = 0;
        if (fn(nullptr, &size, FALSE, AF_INET, tableClass, 0) != ERROR_INSUFFICIENT_BUFFER || size == 0)
            return false;

        buf.assign(static_cast<size_t>(size) + 4096, 0);   /* 留余量，减少重复失败 */
        DWORD used = static_cast<DWORD>(buf.size());
        if (fn(buf.data(), &used, FALSE, AF_INET, tableClass, 0) == NO_ERROR)
            return true;
        if (GetLastError() != ERROR_MORE_DATA)
            return false;
    }
    return false;
}

void CollectNet(ProbeData& data)
{
    std::vector<BYTE> buf;
    if (FetchExtendedTable(reinterpret_cast<PFN_GetExtendedTable>(&GetExtendedUdpTable),
                           UDP_TABLE_OWNER_PID, buf))
    {
        MIB_UDPTABLE_OWNER_PID* table = reinterpret_cast<MIB_UDPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; i++)
        {
            ProbeNet n;
            n.pid      = table->table[i].dwOwningPid;
            n.protocol = L"UDP";
            n.local    = IpToString(table->table[i].dwLocalAddr) + L":" + PortToString(table->table[i].dwLocalPort);
            n.remote   = L"*";
            data.net.push_back(n);
        }
    }

    buf.clear();
    if (FetchExtendedTable(reinterpret_cast<PFN_GetExtendedTable>(&GetExtendedTcpTable),
                           TCP_TABLE_OWNER_PID_ALL, buf))
    {
        MIB_TCPTABLE_OWNER_PID* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < table->dwNumEntries; i++)
        {
            ProbeNet n;
            n.pid      = table->table[i].dwOwningPid;
            n.protocol = (table->table[i].dwState == MIB_TCP_STATE_LISTEN) ? L"TCP-LISTEN" : L"TCP";
            n.local    = IpToString(table->table[i].dwLocalAddr) + L":" + PortToString(table->table[i].dwLocalPort);
            n.remote   = IpToString(table->table[i].dwRemoteAddr) + L":" + PortToString(table->table[i].dwRemotePort);
            data.net.push_back(n);
        }
    }
}

bool HasPrivilege(HANDLE token, const wchar_t* name)
{
    LUID luid;
    if (!LookupPrivilegeValueW(nullptr, name, &luid))
        return false;

    DWORD size = 0;
    GetTokenInformation(token, TokenPrivileges, nullptr, 0, &size);
    if (size == 0)
        return false;
    std::vector<BYTE> buf(size);
    if (!GetTokenInformation(token, TokenPrivileges, buf.data(), size, &size))
        return false;

    TOKEN_PRIVILEGES* tp = reinterpret_cast<TOKEN_PRIVILEGES*>(buf.data());
    for (DWORD i = 0; i < tp->PrivilegeCount; i++)
    {
        if (tp->Privileges[i].Luid.LowPart == luid.LowPart &&
            tp->Privileges[i].Luid.HighPart == luid.HighPart)
            return true;
    }
    return false;
}

void CollectSelf(ProbeData& data)
{
    data.self.pid  = GetCurrentProcessId();
    data.self.path = yz::GetSelfPath();
    data.self.arch = SelfArchText();
    data.self.user = yz::GetHandleUser(GetCurrentProcess());
    data.self.integrity = yz::GetHandleIntegrityRid(GetCurrentProcess());
    yz::IsProcessElevated(&data.self.elevated);
    CollectModules(data.self.pid, data.self.modules);

    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        data.self.hasSeDebug = HasPrivilege(token, SE_DEBUG_NAME);
        CloseHandle(token);
    }
}

void CollectOsInfo(ProbeData& data)
{
    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameW(name, &size))
        data.computerName = name;

    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0,
                      KEY_QUERY_VALUE, &key) == ERROR_SUCCESS)
    {
        wchar_t product[256] = {0};
        wchar_t build[256] = {0};
        wchar_t display[256] = {0};
        DWORD cb = sizeof(product);
        RegQueryValueExW(key, L"ProductName", nullptr, nullptr, reinterpret_cast<LPBYTE>(product), &cb);
        cb = sizeof(build);
        RegQueryValueExW(key, L"CurrentBuildNumber", nullptr, nullptr, reinterpret_cast<LPBYTE>(build), &cb);
        cb = sizeof(display);
        RegQueryValueExW(key, L"DisplayVersion", nullptr, nullptr, reinterpret_cast<LPBYTE>(display), &cb);
        data.osVersion = yz::Format(L"%s (Build %s, %s)", product, build, display);
        /* Win11 的 ProductName 仍写着 "Windows 10"（微软一直没改），用 build 号纠正 */
        const int buildNum = _wtoi(build);
        if (buildNum >= 22000 && yz::StartsWithNoCase(data.osVersion, L"Windows 10"))
        {
            const size_t pos = data.osVersion.find(L"10");
            if (pos != std::wstring::npos)
                data.osVersion.replace(pos, 2, L"11");
        }
        RegCloseKey(key);
    }
}
} /* namespace */

std::wstring ProbeCaptureStackLine(DWORD pid, const std::wstring& exeName,
                                   const std::wstring& exePath,
                                   const std::vector<std::wstring>& moduleNames)
{
    const yz::CaptureStackInfo info = yz::CaptureStackProbe(moduleNames, exeName, exePath);
    return yz::CaptureStackLine(pid, exeName, info);
}

bool ProbeReadModuleNames(DWORD pid, std::vector<std::wstring>& out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE)
        return false;

    MODULEENTRY32W me;
    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me))
    {
        do
        {
            out.push_back(me.szModule);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return !out.empty();
}

bool ProbeScanCaptureModule(DWORD pid, std::wstring* outName, std::wstring* outPath)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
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
            if (!yz::IsCaptureStackModule(me.szModule))
                continue;
            if (outName != nullptr)
                *outName = me.szModule;
            if (outPath != nullptr)
                *outPath = me.szExePath;
            found = true;
            break;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

bool ProbeSnapshotProcesses(std::vector<ProbeProcBrief>& out)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return false;

    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe))
    {
        do
        {
            if (pe.th32ProcessID == 0)
                continue;
            ProbeProcBrief b;
            b.pid  = pe.th32ProcessID;
            b.name = pe.szExeFile;
            b.path = yz::GetProcessImagePath(b.pid);
            out.push_back(b);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return true;
}

bool ProbeIsYuanzhiPath(const std::wstring& path, const std::wstring& exeName)
{
    if (!path.empty() &&
        (yz::ContainsNoCase(path, L"YZinfo Multimedia teaching software") ||
         yz::ContainsNoCase(path, L"GZYZ")))
        return true;

    static const wchar_t* kNames[] =
    {
        L"Yistart.exe", L"TEACHCMD.exe", L"PlayerGUI.exe", L"ExdPaintHelper.exe",
        L"Nmdeputy.exe", L"PMonitorNO.exe", L"ExdDrvGuard.exe", L"KillMain.exe",
        L"ScreenRecoder.exe", L"TEACHCMD.exe", L"Pointer.exe", L"ProxyC.exe", L"ProxyM.exe"
    };
    for (size_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); i++)
    {
        if (_wcsicmp(exeName.c_str(), kNames[i]) == 0)
            return true;
    }
    return false;
}

/* v0.6.72：远志自带的设备驱动探测（只读）。见 probe.h 里 ProbeVendorDevice 的说明。
   注意：一律用 FILE_READ_ATTRIBUTES 打开——只要能开就说明设备对象存在，不需要读数据；
   驱动若拒绝这种打开方式，也会给出明确的错误码（5=拒绝访问，2=不存在）。 */
static void CollectVendorDevices(ProbeData& data)
{
    static const wchar_t* kDevices[] = {
        L"\\\\.\\ProcessProtect",
        L"\\\\.\\AkDeamon",
        L"\\\\.\\WINIO",
        L"\\\\.\\LCD",
        L"\\\\.\\VA",
        L"\\\\.\\resys",
        L"\\\\.\\revxd",
        L"\\\\.\\rescvxd",
        L"\\\\.\\Devfer",
        L"\\\\.\\NetFilter",
        L"\\\\.\\Nfndis",
        L"\\\\.\\Netlord",
        L"\\\\.\\NDISNETFILTER",
    };
    for (size_t i = 0; i < sizeof(kDevices) / sizeof(kDevices[0]); ++i)
    {
        ProbeVendorDevice d;
        d.name = kDevices[i];
        d.error = 0;
        const HANDLE h = CreateFileW(d.name.c_str(), FILE_READ_ATTRIBUTES,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                     OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        d.opened = (h != INVALID_HANDLE_VALUE);
        if (d.opened)
        {
            CloseHandle(h);
        }
        else
        {
            d.error = GetLastError();
        }
        data.vendorDevices.push_back(d);
    }
}

/* v0.6.74：按名字点名的远志服务/驱动。见 probe.h 里 ProbeVendorService 的说明。
   为什么不用现成的"非微软驱动"表：那张表按"非微软签名/路径"筛，而 ProcessProtect 的
   ImagePath 是纯 system32\drivers，跟远志目录没关系，很容易漏；这里直接按名字点。
   只读操作（OpenService/QueryServiceStatusEx/QueryServiceConfigW + 读文件版本），不动任何服务。 */
static void CollectVendorServices(ProbeData& data)
{
    static const wchar_t* kNames[] = {
        L"ProcessProtect",
        L"pkprot",          /* v0.6.76：Ycdclient 那套的保护驱动（pkprotx64.sys，9-18 真机报告里 RUNNING） */
        L"pkdsk",           /* v0.6.76：同上的磁盘过滤（pkdskx64.sys） */
        L"AkDeamon",
        L"WINIO",
        L"VA",
        L"resys",
        L"revxd",
        L"rescvxd",
        L"Devfer",
        L"Ekernel",
        L"NdisNetFilter",
        L"nfndis",
        L"ExdMirr",
        L"videfake",
    };
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (scm == nullptr)
    {
        data.notes.push_back(yz::Format(L"点名服务未采集：OpenSCManager 失败 err=%u", GetLastError()));
        return;
    }
    for (size_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); ++i)
    {
        ProbeVendorService v;
        v.name = kNames[i];
        v.state = 0;
        v.exists = false;
        v.fileExists = false;

        SC_HANDLE svc = OpenServiceW(scm, v.name.c_str(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if (svc == nullptr)
        {
            data.vendorServices.push_back(v);
            continue;
        }
        v.exists = true;

        SERVICE_STATUS_PROCESS sp;
        ZeroMemory(&sp, sizeof(sp));
        DWORD needed = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&sp),
                                 sizeof(sp), &needed))
            v.state = sp.dwCurrentState;

        DWORD cfgSize = 0;
        QueryServiceConfigW(svc, nullptr, 0, &cfgSize);
        if (cfgSize > 0)
        {
            std::vector<BYTE> buf(cfgSize);
            if (QueryServiceConfigW(svc, reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(buf.data()),
                                    cfgSize, &cfgSize))
            {
                const QUERY_SERVICE_CONFIGW* cfg =
                    reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(buf.data());
                if (cfg->lpBinaryPathName != nullptr)
                    v.imagePath = ResolveServicePath(cfg->lpBinaryPathName);
            }
        }
        CloseServiceHandle(svc);

        if (!v.imagePath.empty())
        {
            const DWORD attr = GetFileAttributesW(v.imagePath.c_str());
            v.fileExists = (attr != INVALID_FILE_ATTRIBUTES);
            if (v.fileExists)
            {
                v.company     = FileVersionValue(v.imagePath, L"CompanyName");
                v.fileVersion = FileVersionValue(v.imagePath, L"FileVersion");
            }
        }
        data.vendorServices.push_back(v);
    }
    CloseServiceHandle(scm);
}

/* v0.6.75：全量扫驱动服务，按"可疑"判据收表。见 probe.h 里 ProbeSuspiciousService 的说明。
   只读：枚举 + 读服务配置 + 读文件版本。 */
static void CollectSuspiciousServices(ProbeData& data)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (scm == nullptr)
    {
        data.notes.push_back(yz::Format(L"可疑驱动未采集：OpenSCManager 失败 err=%u", GetLastError()));
        return;
    }
    /* 关键词只留"管控/保护"语义的；control/disk/usb/keyboard/filter/monitor 这类整机到处都有，
       留着会把 1394ohci 这种系统驱动也筛进来（第一次跑就踩到了）。 */
    static const wchar_t* kKeywords[] = {
        L"protect", L"guard", L"kafe", L"anti", L"hide", L"shadow",
        L"restore", L"reboot", L"defend", L"shield", L"supervise",
    };
    std::vector<BYTE> buffer;
    DWORD returned = 0;
    DWORD enumErr = 0;
    if (!EnumServicesEx(scm, SERVICE_DRIVER, buffer, &returned, &enumErr))
    {
        data.notes.push_back(yz::Format(L"可疑驱动未采集：服务枚举失败 err=%u", enumErr));
        CloseServiceHandle(scm);
        return;
    }
    const ENUM_SERVICE_STATUS_PROCESSW* items =
        reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
    const DWORD count = returned / sizeof(ENUM_SERVICE_STATUS_PROCESSW);
    for (DWORD i = 0; i < count && data.suspiciousServices.size() < 120; ++i)
    {
        const wchar_t* name = items[i].lpServiceName;
        ProbeSuspiciousService v;
        v.name = (name != nullptr) ? name : L"";
        v.display = (items[i].lpDisplayName != nullptr) ? items[i].lpDisplayName : L"";
        v.state = items[i].ServiceStatusProcess.dwCurrentState;

        SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
        if (svc == nullptr)
            continue;
        DWORD cfgSize = 0;
        QueryServiceConfigW(svc, nullptr, 0, &cfgSize);
        if (cfgSize > 0)
        {
            std::vector<BYTE> cfg(cfgSize);
            if (QueryServiceConfigW(svc, reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(cfg.data()), cfgSize, &cfgSize))
            {
                const QUERY_SERVICE_CONFIGW* c = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(cfg.data());
                if (c->lpBinaryPathName != nullptr)
                    v.imagePath = ResolveServicePath(c->lpBinaryPathName);
            }
        }
        CloseServiceHandle(svc);

        if (!v.imagePath.empty())
        {
            v.fileExists = (GetFileAttributesW(v.imagePath.c_str()) != INVALID_FILE_ATTRIBUTES);
            if (v.fileExists)
            {
                v.company = FileVersionValue(v.imagePath, L"CompanyName");
                v.fileVersion = FileVersionValue(v.imagePath, L"FileVersion");
            }
        }

        std::wstring reason;
        const std::wstring lowerName = yz::ToLower(v.name);
        const std::wstring lowerDisp = yz::ToLower(v.display);
        for (size_t k = 0; k < sizeof(kKeywords) / sizeof(kKeywords[0]); ++k)
        {
            if (lowerName.find(kKeywords[k]) != std::wstring::npos ||
                lowerDisp.find(kKeywords[k]) != std::wstring::npos)
            {
                reason += yz::Format(L"名字含\"%s\" ", kKeywords[k]);
                break;
            }
        }
        const std::wstring lowerPath = yz::ToLower(v.imagePath);
        if (!lowerPath.empty() &&
            lowerPath.find(L"\\system32\\drivers\\") == std::wstring::npos &&
            lowerPath.find(L"\\system32\\driver\\") == std::wstring::npos)
            reason += L"不在 system32\\drivers ";
        if (!v.company.empty() && yz::ToLower(v.company).find(L"microsoft") == std::wstring::npos)
            reason += L"厂商非微软 ";
        if (v.fileExists && v.fileVersion.empty())
            reason += L"无版本信息 ";
        if (reason.empty())
            continue;
        v.reason = yz::Trim(reason);
        data.suspiciousServices.push_back(v);
    }
    CloseServiceHandle(scm);
}

/* v0.6.75：已加载的内核模块。见 probe.h 里 ProbeKernelModule 的说明。
   SystemModuleInformation 是未文档化 API，但只读、稳定；缓冲区按 returning length 重试两次。 */
typedef LONG (WINAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
struct RTL_PROCESS_MODULE_INFORMATION_LOCAL
{
    PVOID  Section;        /* v0.6.75：这两个前导字段漏掉会整体错位，路径读出来是空、大小是 0 */
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[256];
};
struct RTL_PROCESS_MODULES_LOCAL
{
    ULONG ModulesCount;
    RTL_PROCESS_MODULE_INFORMATION_LOCAL Modules[1];
};

static void CollectKernelModules(ProbeData& data)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr)
        return;
    PFN_NtQuerySystemInformation q = reinterpret_cast<PFN_NtQuerySystemInformation>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (q == nullptr)
        return;
    const ULONG kClassModuleInfo = 11;
    ULONG need = 0;
    LONG st = q(kClassModuleInfo, nullptr, 0, &need);
    if (need == 0)
        return;
    std::vector<BYTE> buf(need + 0x10000);
    st = q(kClassModuleInfo, buf.data(), static_cast<ULONG>(buf.size()), &need);
    if (st < 0)
        return;
    const RTL_PROCESS_MODULES_LOCAL* mods = reinterpret_cast<const RTL_PROCESS_MODULES_LOCAL*>(buf.data());
    for (ULONG i = 0; i < mods->ModulesCount && data.kernelModules.size() < 200; ++i)
    {
        const RTL_PROCESS_MODULE_INFORMATION_LOCAL& m = mods->Modules[i];
        std::string ascii(reinterpret_cast<const char*>(m.FullPathName));
        ProbeKernelModule km;
        km.path = yz::Utf8ToWide(ascii);
        km.base = reinterpret_cast<unsigned long long>(m.ImageBase);
        km.size = m.ImageSize;
        /* v0.6.75：按**厂商**筛，不按路径筛。厂商驱动本来就装在 system32\drivers 里
           （ProcessProtect.sys 就是），按"不在 system32"过滤等于把它们全漏掉。
           路径形如 \SystemRoot\system32\drivers\xxx.sys，先换回真实盘符再读版本资源。 */
        std::wstring real;
        {
            const std::wstring lower = yz::ToLower(km.path);
            const std::wstring key = L"\\systemroot\\";
            const size_t pos = lower.find(key);
            if (pos != std::wstring::npos)
            {
                wchar_t win[MAX_PATH] = { 0 };
                if (GetWindowsDirectoryW(win, MAX_PATH) > 0)
                {
                    real = std::wstring(win) + L"\\";
                    real += km.path.substr(pos + key.size());
                }
            }
            else
            {
                real = km.path;
            }
        }
        if (!real.empty() && GetFileAttributesW(real.c_str()) != INVALID_FILE_ATTRIBUTES)
            km.company = FileVersionValue(real, L"CompanyName");

        const std::wstring lowerCompany = yz::ToLower(km.company);
        if (lowerCompany.find(L"microsoft") != std::wstring::npos)
            continue;   /* 微软自带的不列 */
        if (km.company.empty())
        {
            /* 32 位进程（WOW64）读 64 位内核镜像的版本资源会失败，厂商列因此是空的——
               这时不能按"厂商非微软"过滤，否则整张表会被筛空。照列，但标注一下。 */
            BOOL wow = FALSE;
            if (IsWow64Process(GetCurrentProcess(), &wow) && wow)
                km.company = L"(32 位进程读不到厂商，请用 x64 探针)";
        }
        data.kernelModules.push_back(km);
    }
}

bool ProbeCollect(ProbeData& data, bool includeAllModules)
{
    data.generatedAt = yz::NowStampEx();
    CollectOsInfo(data);
    CollectSelf(data);
    CollectProcesses(data, includeAllModules);
    CollectWindows(data);
    CollectServices(data);
    CollectThirdPartyDrivers(data);
    CollectVendorDevices(data);   /* v0.6.72：远志设备驱动句柄探测（只读） */
    CollectVendorServices(data);  /* v0.6.74：按名字点名的服务/驱动（ProcessProtect 等） */
    CollectSuspiciousServices(data);  /* v0.6.75：全量扫可疑驱动（不依赖名字） */
    CollectKernelModules(data);       /* v0.6.75：已加载的内核模块（不在 system32 的） */
    CollectNet(data);
    return true;
}

void ProbeAccessProbePid(DWORD pid, ProbeData& data)
{
    if (pid == 0)
        return;
    ProbeAccessCapability(pid, data);
}


/* ---- PE 导出表解析（只读文件，不加载模块） ---- */
namespace
{
bool ReadWholeFile(const std::wstring& path, std::vector<BYTE>& out)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER size;
    size.QuadPart = 0;
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0 || size.QuadPart > 128ll * 1024 * 1024)
    {
        CloseHandle(h);
        return false;
    }

    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    bool ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr) != FALSE;
    CloseHandle(h);
    return ok && read == out.size();
}

DWORD RvaToOffset(const std::vector<BYTE>& data, DWORD rva)
{
    if (data.size() < sizeof(IMAGE_DOS_HEADER))
        return 0;
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return 0;
    size_t ntOff = static_cast<size_t>(dos->e_lfanew);
    if (ntOff + sizeof(IMAGE_NT_HEADERS32) > data.size())
        return 0;
    const IMAGE_NT_HEADERS32* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(data.data() + ntOff);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++)
    {
        DWORD va = sec[i].VirtualAddress;
        DWORD vsize = sec[i].Misc.VirtualSize;
        if (vsize == 0)
            vsize = sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vsize)
            return sec[i].PointerToRawData + (rva - va);
    }
    return 0;
}
} /* namespace */

bool ProbeReadExports(const std::wstring& filePath, std::vector<std::wstring>& out)
{
    std::vector<BYTE> data;
    if (!ReadWholeFile(filePath, data))
        return false;
    if (data.size() < sizeof(IMAGE_DOS_HEADER))
        return false;

    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return false;

    size_t ntOff = static_cast<size_t>(dos->e_lfanew);
    /* 旧代码直接拿 e_lfanew 去解引用 NT 头：畸形/被截断的文件会让探针当场崩掉，
       而探针崩掉的代价是"这一趟机房白跑"。先把边界补齐。 */
    if (ntOff + sizeof(IMAGE_NT_HEADERS32) > data.size())
        return false;

    const IMAGE_NT_HEADERS32* nt32 = reinterpret_cast<const IMAGE_NT_HEADERS32*>(data.data() + ntOff);
    if (nt32->Signature != IMAGE_NT_SIGNATURE)
        return false;

    bool is64 = nt32->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 ||
                nt32->FileHeader.Machine == IMAGE_FILE_MACHINE_ARM64;
    if (is64 && ntOff + sizeof(IMAGE_NT_HEADERS64) > data.size())
        return false;

    DWORD exportRva = 0;
    if (is64)
    {
        const IMAGE_NT_HEADERS64* nt64 = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data.data() + ntOff);
        exportRva = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    }
    else
    {
        exportRva = nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    }
    if (exportRva == 0)
        return false;

    DWORD expOff = RvaToOffset(data, exportRva);
    if (expOff == 0 || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > data.size())
        return false;

    const IMAGE_EXPORT_DIRECTORY* exp =
        reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(data.data() + expOff);
    if (exp->NumberOfNames == 0 || exp->AddressOfNames == 0)
        return false;

    DWORD namesOff = RvaToOffset(data, exp->AddressOfNames);
    if (namesOff == 0)
        return false;
    /* 名字指针"数组"也必须整段落在文件内：RvaToOffset 只保证起点有效，
       下面 names[i] 会按 NumberOfNames 读到数组末尾。 */
    if (namesOff + static_cast<size_t>(exp->NumberOfNames) * sizeof(DWORD) > data.size())
        return false;

    const DWORD* names = reinterpret_cast<const DWORD*>(data.data() + namesOff);
    for (DWORD i = 0; i < exp->NumberOfNames && out.size() < 512; i++)
    {
        DWORD nameOff = RvaToOffset(data, names[i]);
        if (nameOff == 0 || nameOff >= data.size())
            continue;
        const char* name = reinterpret_cast<const char*>(data.data() + nameOff);
        size_t maxLen = data.size() - nameOff;
        size_t len = strnlen_s(name, maxLen);
        if (len == 0 || len == maxLen)
            continue;
        out.push_back(yz::Utf8ToWide(std::string(name, len)));
    }
    return !out.empty();
}
