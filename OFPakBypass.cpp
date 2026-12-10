
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <conio.h>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <string>
#include <thread>
#include <vector>

#include "Memory/Memory.h"

static int patched = 0;

static void Log(const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

static void LogW(const wchar_t* fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vwprintf(fmt, args);
    va_end(args);
}

static void PrintBanner()
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(hOut, FOREGROUND_RED | FOREGROUND_INTENSITY);
    printf(R"(
_________ .__                                __________         __   __________
\_   ___ \|  |__   __________________ ___.__.\______   \_____  |  | _\______   \___.__.___________    ______ ______
/    \  \/|  |  \_/ __ \_  __ \_  __ <   |  | |     ___/\__  \ |  |/ /|    |  _<   |  |\____ \__  \  /  ___//  ___/
\     \___|   Y  \  ___/|  | \/|  | \/\___  | |    |     / __ \|    < |    |   \\___  ||  |_> > __ \_\___ \ \___ \
 \______  /___|  /\___  >__|   |__|   / ____| |____|    (____  /__|_ \|______  // ____||   __(____  /____  >____  >
        \/     \/     \/              \/                     \/     \/       \/ \/     |__|       \/     \/     \/
)");
    SetConsoleTextAttribute(hOut, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
    printf("\n");
}

static INT32 FindGameProcess(std::wstring& outProcessName)
{
    static const wchar_t* kProcessNames[] = {
        L"DeadByDaylight-Win64-Shipping.exe",
        L"DeadByDaylight-EGS-Shipping.exe",
        L"DeadByDaylight-GRDK-Shipping.exe",
        L"DeadByDaylight-WinGDK-Shipping.exe"
    };

    for (const wchar_t* name : kProcessNames)
    {
        const INT32 pid = mem.find_process_id(name);
        if (pid)
        {
            outProcessName = name;
            return pid;
        }
    }

    return 0;
}

static void findcall(DWORD moduleSize)
{
    auto [text_start, text_size] = mem.get_text_section_range();
    if (text_start == 0 || text_size == 0)
    {
        Log("[-] failed to locate .text section, falling back to full module scan\n");
        text_start = mem.m_base_address;
        text_size = moduleSize;
    }

    auto patch = [&](const char* pattern, int offset,
                     const std::vector<uint8_t>& bytes)
    {
        uintptr_t address = mem.find_signature(pattern, text_start, text_size);
        if (!address)
        {
            Log("[*] signature not found: %s\n", pattern);
            return;
        }

        address += offset;
        bool ok = true;

        for (size_t i = 0; i < bytes.size(); ++i)
        {
            if (!mem.PatchV<uint8_t>(address + i, bytes[i]))
            {
                ok = false;
                break;
            }

            if (mem.ReadV<uint8_t>(address + i) != bytes[i])
            {
                if (!mem.PatchV<uint8_t>(address + i, bytes[i]) ||
                    mem.ReadV<uint8_t>(address + i) != bytes[i])
                {
                    ok = false;
                    break;
                }
            }
        }

        if (ok)
        {
            ++patched;
            Log("[+] patched 0x%llX (%zu byte%s)\n",
                static_cast<unsigned long long>(address),
                bytes.size(),
                bytes.size() == 1 ? "" : "s");
        }
        else
        {
            Log("[-] patch failed at 0x%llX\n",
                static_cast<unsigned long long>(address));
        }
    };

    patch("41 FF D2 83 F8 14 74 ??", 6, { 0xEB });
    patch("48 8B 40 ?? 44 3B 3C 88 75 03", 8, { 0x90, 0x90 });
    patch("80 BF 19 03 00 00 00 0F 84", 7, { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 });
    patch("83 F8 ? 0F 8E ? ? ? ? 48 63 56", 3, { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 });
    patch("84 DB 75 ? 4C 8B 84 24 ? ? ? ? 48 8D 15", 2, { 0xEB });
    patch("74 ? 48 8D 05 ? ? ? ? C7 45 ? ? ? ? ? 4C 8D 45", 0, { 0xEB });
    patch("74 ? 48 8D 05 ? ? ? ? C7 45 ? ? ? ? ? EB ? 33 C0", 0, { 0xEB });
    patch("74 ? 48 8D 05 ? ? ? ? C7 45 ? ? ? ? ? E9 ? ? ? ? 48 8B 7D", 0, { 0xEB });
    patch("74 ? 48 8D 05 ? ? ? ? C7 45 ? ? ? ? ? E9 ? ? ? ? 48 8B 05", 0, { 0xEB });
    patch("F6 C3 04 0F 84 ? ? ? ? F6 C3 04 75 ?", 3, { 0xE9, 0x47, 0x00, 0x00, 0x00, 0x90 });
    patch("48 8D 05 ? ? ? ? C7 44 24 50 11 00 00 00 4C 8D 44 24 48 48 89 44 24 48 BA 0C 00 00 00 49 8B CC E8 ? ? ? ?", 0x21, { 0x90, 0x90, 0x90, 0x90, 0x90 });
    patch("0F 94 45 ? 49 8D 0C 41", 0, { 0xC6, 0x45, 0x77, 0x01 });
    patch("0F 85 ? ? ? ? 80 3D ? ? ? ? ? 72 ? 45 33 C0 4C 89 74 24", 0, { 0xE9, 0x84, 0x01, 0x00, 0x00, 0x90 });
    patch("0F 84 ? ? ? ? 48 8D 9F ? ? ? ? 8B 43 ? 0B 43", 0, { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 });

}

static std::wstring GetTargetPakSuffix(const std::wstring& processName)
{
    std::wstring suffix = L"-Windows";
    if (processName == L"DeadByDaylight-Win64-Shipping.exe") suffix = L"-Windows";
    else if (processName == L"DeadByDaylight-EGS-Shipping.exe") suffix = L"-EGS";
    else if (processName == L"DeadByDaylight-GRDK-Shipping.exe") suffix = L"-GRDK";
    else if (processName == L"DeadByDaylight-WinGDK-Shipping.exe") suffix = L"-WinGDK";
    return suffix;
}

static std::wstring GetProcessPath(DWORD pid)
{
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProcess)
        return L"";

    wchar_t buffer[MAX_PATH];
    DWORD size = MAX_PATH;
    std::wstring path;

    if (QueryFullProcessImageNameW(hProcess, 0, buffer, &size))
        path = buffer;

    CloseHandle(hProcess);
    return path;
}

static void AutoRenameMods(DWORD pid, const std::wstring& processName)
{
    std::wstring exePath = GetProcessPath(pid);
    if (exePath.empty())
    {
        Log("[-] could not get process path, skipping rename\n");
        return;
    }
    LogW(L"[*] process path: %s\n", exePath.c_str());

    std::wstring paksDir = exePath;
    for (int i = 0; i < 3; ++i)
    {
        const size_t pos = paksDir.find_last_of(L"\\/");
        if (pos == std::wstring::npos)
        {
            Log("[-] could not compute paks dir\n");
            return;
        }
        paksDir.resize(pos);
    }
    paksDir += L"\\Content\\Paks";
    LogW(L"[*] paks dir: %s\n", paksDir.c_str());

    const DWORD attr = GetFileAttributesW(paksDir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY))
    {
        Log("[-] paks dir not found, skipping rename\n");
        return;
    }

    const std::wstring targetSuffix = GetTargetPakSuffix(processName);
    const std::vector<std::wstring> knownSuffixes = {
        L"-Windows", L"-EGS", L"-WinGDK", L"-GRDK"
    };

    LogW(L"[*] target suffix: %s\n", targetSuffix.c_str());

    const std::wstring searchPath = paksDir + L"\\*";
    WIN32_FIND_DATAW fd;
    const HANDLE hFind = FindFirstFileW(searchPath.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE)
    {
        Log("[-] failed to iterate paks dir\n");
        return;
    }

    int checked = 0;
    int renamed = 0;

    do
    {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        ++checked;

        const std::wstring filename = fd.cFileName;
        const size_t dotPos = filename.find_last_of(L'.');
        if (dotPos == std::wstring::npos)
            continue;

        const std::wstring ext = filename.substr(dotPos);
        std::wstring extLower = ext;
        std::transform(extLower.begin(), extLower.end(), extLower.begin(), ::towlower);

        if (extLower != L".pak" && extLower != L".ucas" && extLower != L".utoc")
            continue;

        const std::wstring stem = filename.substr(0, dotPos);

        for (const auto& suffix : knownSuffixes)
        {
            if (stem.length() > suffix.length() &&
                stem.compare(stem.length() - suffix.length(),
                             suffix.length(), suffix) == 0)
            {
                if (suffix != targetSuffix)
                {
                    const std::wstring newFilename =
                        stem.substr(0, stem.length() - suffix.length()) +
                        targetSuffix + ext;

                    const std::wstring oldPath = paksDir + L"\\" + filename;
                    const std::wstring newPath = paksDir + L"\\" + newFilename;

                    if (MoveFileW(oldPath.c_str(), newPath.c_str()))
                    {
                        ++renamed;
                        LogW(L"[+] renamed: %s -> %s\n",
                             filename.c_str(), newFilename.c_str());
                    }
                    else
                    {
                        LogW(L"[-] rename failed: %s -> %s (%lu)\n",
                             filename.c_str(), newFilename.c_str(), GetLastError());
                    }
                }
                break;
            }
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
    Log("[+] checked %d files, renamed %d\n", checked, renamed);
}

int main()
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    PrintBanner();
    Log("[+] CherryPak started\n");

    Log("[*] waiting for game process...\n");
    INT32 pid = 0;
    std::wstring processNameStr;
    while (!pid)
    {
        pid = FindGameProcess(processNameStr);
        if (!pid)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    Log("[+] found game process: %S (pid=%d)\n", processNameStr.c_str(), pid);

    AutoRenameMods(static_cast<DWORD>(pid), processNameStr);

    if (!mem.open(static_cast<std::uint32_t>(pid)))
    {
        Log("[-] OpenProcess failed (error %lu). Try running as administrator.\n",
            mem.last_error());
        Log("[+] press any key to exit...\n");
        _getch();
        return 1;
    }

    Log("[*] resolving module base / size...\n");
    mem.m_base_address = mem.get_base_address();
    const DWORD size = mem.get_module_size();
    if (!mem.m_base_address || !size)
    {
        Log("[-] failed to resolve game base/size\n");
        Log("[+] press any key to exit...\n");
        _getch();
        return 1;
    }

    Log("[+] base=0x%llX size=0x%lX\n",
        static_cast<unsigned long long>(mem.m_base_address), size);

    Log("[*] patching...\n");
    findcall(size);

    if (patched == 0)
        Log("[-] no signatures matched; the game build may have changed\n");
    else
        Log("[+] mods loaded\n");

    Log("[+] press any key to exit...\n");
    _getch();
    return 0;
}
