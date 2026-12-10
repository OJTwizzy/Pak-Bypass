#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include "Memory.h"

#include <algorithm>
#include <cstring>
#include <cwchar>
#include <vector>

namespace
{
    struct PatternByte
    {
        std::uint8_t value;
        bool         wildcard;
    };

    int hex_value(char c)
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    bool parse_pattern(const char* signature, std::vector<PatternByte>& out)
    {
        if (!signature)
            return false;

        const char* p = signature;
        while (*p)
        {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
                ++p;
            if (!*p)
                break;

            const char* begin = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
                ++p;
            const std::string token(begin, p);

            if (token == "?" || token == "??")
            {
                out.push_back({ 0, true });
                continue;
            }

            int value = 0;
            int digits = 0;
            bool wildcard = false;

            for (char c : token)
            {
                if (c == '?')
                {
                    wildcard = true;
                    continue;
                }

                const int v = hex_value(c);
                if (v < 0)
                {
                    wildcard = true;
                    continue;
                }

                value = (value << 4) | v;
                ++digits;
            }

            if (digits == 0)
                wildcard = true;

            out.push_back({ static_cast<std::uint8_t>(value), wildcard });
        }

        return !out.empty();
    }
}

bool bananas::c_process_memory::open(std::uint32_t process_id)
{
    close();

    if (process_id == 0)
    {
        m_last_error = ERROR_INVALID_PARAMETER;
        return false;
    }

    constexpr DWORD access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                             PROCESS_VM_WRITE | PROCESS_VM_OPERATION;

    m_process_handle = OpenProcess(access, FALSE, process_id);
    if (!m_process_handle)
    {
        m_last_error = GetLastError();
        return false;
    }

    m_process_id = process_id;
    m_last_error = 0;
    return true;
}

void bananas::c_process_memory::close()
{
    if (m_process_handle && m_process_handle != INVALID_HANDLE_VALUE)
        CloseHandle(m_process_handle);

    m_process_handle = nullptr;
    m_process_id = 0;
    m_base_address = 0;
    m_process_name.clear();
    m_last_error = 0;
}

INT32 bananas::c_process_memory::find_process_id(const wchar_t* process_name)
{
    if (!process_name || !*process_name)
    {
        m_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }

    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        m_last_error = GetLastError();
        return 0;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    INT32 result = 0;
    if (Process32FirstW(snapshot, &entry))
    {
        do
        {
            if (_wcsicmp(entry.szExeFile, process_name) == 0)
            {
                m_process_id = static_cast<std::uint32_t>(entry.th32ProcessID);
                m_process_name = entry.szExeFile;
                result = static_cast<INT32>(m_process_id);
                m_last_error = 0;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    else
    {
        m_last_error = GetLastError();
    }

    CloseHandle(snapshot);

    if (result == 0 && m_last_error == 0)
        m_last_error = ERROR_NOT_FOUND;

    return result;
}

std::uintptr_t bananas::c_process_memory::get_base_address()
{
    m_base_address = 0;

    if (!m_process_id)
    {
        m_last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }

    const HANDLE snapshot = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, m_process_id);
    if (snapshot == INVALID_HANDLE_VALUE)
    {
        m_last_error = GetLastError();
        return 0;
    }

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    if (Module32FirstW(snapshot, &entry))
    {
        m_base_address = reinterpret_cast<std::uintptr_t>(entry.modBaseAddr);
        m_last_error = 0;
    }
    else
    {
        m_last_error = GetLastError();
    }

    CloseHandle(snapshot);
    return m_base_address;
}

std::uint32_t bananas::c_process_memory::get_module_size()
{
    if (!m_base_address)
    {
        m_last_error = ERROR_INVALID_ADDRESS;
        return 0;
    }

    alignas(8) std::uint8_t header[0x400]{};
    if (!ReadRaw(m_base_address, header, sizeof(header)))
        return 0;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(header);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    const std::size_t pe_offset = static_cast<std::size_t>(dos->e_lfanew);
    if (pe_offset + sizeof(IMAGE_NT_HEADERS64) > sizeof(header))
        return 0;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(header + pe_offset);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;

    return nt->OptionalHeader.SizeOfImage;
}

std::pair<std::uint64_t, std::uint64_t>
bananas::c_process_memory::get_text_section_range()
{
    if (!m_base_address)
    {
        m_last_error = ERROR_INVALID_ADDRESS;
        return { 0, 0 };
    }

    alignas(8) std::uint8_t header[0x400]{};
    if (!ReadRaw(m_base_address, header, sizeof(header)))
        return { 0, 0 };

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(header);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return { 0, 0 };

    const std::size_t pe_offset = static_cast<std::size_t>(dos->e_lfanew);
    if (pe_offset + sizeof(IMAGE_NT_HEADERS64) > sizeof(header))
        return { 0, 0 };

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(header + pe_offset);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return { 0, 0 };

    const WORD num_sections = nt->FileHeader.NumberOfSections;
    if (num_sections == 0 || num_sections > 96)
        return { 0, 0 };

    const std::size_t section_table_offset =
        pe_offset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
        nt->FileHeader.SizeOfOptionalHeader;

    std::vector<IMAGE_SECTION_HEADER> sections(num_sections);
    const std::size_t section_table_size =
        static_cast<std::size_t>(num_sections) * sizeof(IMAGE_SECTION_HEADER);

    if (!ReadRaw(m_base_address + section_table_offset,
                 sections.data(), section_table_size))
        return { 0, 0 };

    for (const auto& section : sections)
    {
        char name[9]{};
        std::memcpy(name, section.Name, 8);

        if (std::strcmp(name, ".text") == 0)
        {
            return {
                static_cast<std::uint64_t>(m_base_address + section.VirtualAddress),
                static_cast<std::uint64_t>(section.Misc.VirtualSize)
            };
        }
    }

    return { 0, 0 };
}

bool bananas::c_process_memory::ReadRaw(std::uintptr_t address,
                                         void* buffer,
                                         std::size_t size)
{
    if (!is_connected() || address == 0 || !buffer || size == 0)
    {
        m_last_error = ERROR_INVALID_PARAMETER;
        return false;
    }

    SIZE_T bytes_read = 0;
    const BOOL ok = ReadProcessMemory(
        m_process_handle,
        reinterpret_cast<LPCVOID>(address),
        buffer,
        size,
        &bytes_read);

    if (!ok || bytes_read != size)
    {
        m_last_error = ok ? ERROR_PARTIAL_COPY : GetLastError();
        return false;
    }

    m_last_error = 0;
    return true;
}

bool bananas::c_process_memory::WriteRaw(std::uintptr_t address,
                                          void* buffer,
                                          std::size_t size)
{
    if (!is_connected() || address == 0 || !buffer || size == 0)
    {
        m_last_error = ERROR_INVALID_PARAMETER;
        return false;
    }

    SIZE_T bytes_written = 0;
    const BOOL ok = WriteProcessMemory(
        m_process_handle,
        reinterpret_cast<LPVOID>(address),
        buffer,
        size,
        &bytes_written);

    if (!ok || bytes_written != size)
    {
        m_last_error = ok ? ERROR_PARTIAL_COPY : GetLastError();
        return false;
    }

    m_last_error = 0;
    return true;
}

bool bananas::c_process_memory::PatchRaw(std::uintptr_t address,
                                          void* buffer,
                                          std::size_t size)
{
    if (!is_connected() || address == 0 || !buffer || size == 0)
    {
        m_last_error = ERROR_INVALID_PARAMETER;
        return false;
    }

    DWORD old_protect = 0;
    const BOOL changed = VirtualProtectEx(
        m_process_handle,
        reinterpret_cast<LPVOID>(address),
        size,
        PAGE_EXECUTE_READWRITE,
        &old_protect);

    SIZE_T bytes_written = 0;
    const BOOL wrote = WriteProcessMemory(
        m_process_handle,
        reinterpret_cast<LPVOID>(address),
        buffer,
        size,
        &bytes_written);

    const DWORD write_error = wrote ? ERROR_SUCCESS : GetLastError();

    if (changed)
    {
        DWORD restored = 0;
        VirtualProtectEx(
            m_process_handle,
            reinterpret_cast<LPVOID>(address),
            size,
            old_protect,
            &restored);
    }

    FlushInstructionCache(
        m_process_handle,
        reinterpret_cast<LPCVOID>(address),
        size);

    if (!wrote || bytes_written != size)
    {
        m_last_error = wrote ? ERROR_PARTIAL_COPY : write_error;
        return false;
    }

    m_last_error = 0;
    return true;
}

std::uint64_t bananas::c_process_memory::find_signature(
    const char* signature,
    std::uint64_t start,
    std::uint64_t size)
{
    if (!is_connected() || !signature)
        return 0;

    std::vector<PatternByte> pattern;
    if (!parse_pattern(signature, pattern))
        return 0;

    if (start == 0)
    {
        start = m_base_address;
        if (start == 0)
            start = get_base_address();
    }

    if (size == 0)
        size = get_module_size();

    if (start == 0 || size == 0)
        return 0;

    constexpr std::size_t CHUNK = 0x10000;
    const std::size_t pattern_size = pattern.size();
    const std::size_t overlap = pattern_size > 1 ? pattern_size - 1 : 0;

    std::vector<std::uint8_t> buffer(CHUNK);

    for (std::uint64_t offset = 0; offset < size;)
    {
        const std::uint64_t current_va = start + offset;
        const std::size_t chunk_size = static_cast<std::size_t>(
            std::min<std::uint64_t>(CHUNK, size - offset));

        if (chunk_size < pattern_size)
            break;

        if (ReadRaw(static_cast<std::uintptr_t>(current_va),
                    buffer.data(), chunk_size))
        {
            const std::size_t last = chunk_size - pattern_size;

            for (std::size_t i = 0; i <= last; ++i)
            {
                bool found = true;
                for (std::size_t j = 0; j < pattern_size; ++j)
                {
                    if (!pattern[j].wildcard &&
                        buffer[i + j] != pattern[j].value)
                    {
                        found = false;
                        break;
                    }
                }

                if (found)
                    return current_va + i;
            }
        }

        offset += (chunk_size > overlap) ? (chunk_size - overlap) : chunk_size;
    }

    return 0;
}
