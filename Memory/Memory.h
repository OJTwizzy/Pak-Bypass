#pragma once

#include <windows.h>
#include <tlhelp32.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace bananas
{
    class c_process_memory final
    {
    public:
        HANDLE         m_process_handle{ nullptr };
        std::uint32_t  m_process_id{ 0 };
        std::uintptr_t m_base_address{ 0 };
        std::wstring   m_process_name{};

        c_process_memory() = default;
        ~c_process_memory() { close(); }

        c_process_memory(const c_process_memory&) = delete;
        c_process_memory& operator=(const c_process_memory&) = delete;
        c_process_memory(c_process_memory&&) = delete;
        c_process_memory& operator=(c_process_memory&&) = delete;

        bool open(std::uint32_t process_id);

        void close();

        bool is_connected() const
        {
            return m_process_handle != nullptr &&
                   m_process_handle != INVALID_HANDLE_VALUE;
        }

        DWORD last_error() const { return m_last_error; }

        INT32 find_process_id(const wchar_t* process_name);

        std::uintptr_t get_base_address();

        std::uint32_t get_module_size();
        std::pair<std::uint64_t, std::uint64_t> get_text_section_range();

        bool ReadRaw(std::uintptr_t address, void* buffer, std::size_t size);
        bool WriteRaw(std::uintptr_t address, void* buffer, std::size_t size);

        bool PatchRaw(std::uintptr_t address, void* buffer, std::size_t size);

        bool ReadVirtual(std::uintptr_t address, void* buffer, std::size_t size)
        {
            return ReadRaw(address, buffer, size);
        }

        bool WriteVirtual(std::uintptr_t address, void* buffer, std::size_t size)
        {
            return WriteRaw(address, buffer, size);
        }

        std::size_t PatchVirtual(std::uintptr_t address, void* buffer, std::size_t size)
        {
            return PatchRaw(address, buffer, size) ? size : 0;
        }

        std::uint64_t find_signature(const char* signature,
                                     std::uint64_t start = 0,
                                     std::uint64_t size = 0);

        template <typename T>
        T Read(std::uintptr_t address)
        {
            T value{};
            ReadRaw(address, &value, sizeof(T));
            return value;
        }

        template <typename T>
        bool ReadChecked(std::uintptr_t address, T& out_value)
        {
            out_value = T{};
            return ReadRaw(address, &out_value, sizeof(T));
        }

        template <typename T>
        bool Write(std::uintptr_t address, T value)
        {
            return WriteRaw(address, &value, sizeof(T));
        }

        template <typename T>
        bool Patch(std::uintptr_t address, T value)
        {
            return PatchRaw(address, &value, sizeof(T));
        }

        template <typename T>
        T ReadV(std::uintptr_t address)
        {
            return Read<T>(address);
        }

        template <typename T>
        bool ReadVChecked(std::uintptr_t address, T& out_value)
        {
            return ReadChecked(address, out_value);
        }

        template <typename T>
        bool WriteV(std::uintptr_t address, T value)
        {
            return Write(address, value);
        }

        template <typename T>
        bool PatchV(std::uintptr_t address, T value)
        {
            return Patch(address, value);
        }

    private:
        DWORD m_last_error{ 0 };
    };
}

inline bananas::c_process_memory mem;
