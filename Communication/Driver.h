#pragma once

#include <windows.h>
#include <string>
#include <optional>
#include <system_error>
#include <mutex>
#include <cstdint>

namespace comm {

    extern const DWORD IOCTL_GET_MODULE_BASE;
    extern const DWORD IOCTL_ALLOCATE_VIRTUAL_MEMORY;
    extern const DWORD IOCTL_WRITE_MEMORY;
    extern const DWORD IOCTL_READ_MEMORY;
    extern const DWORD IOCTL_PROTECT_VIRTUAL_MEMORY;

    struct k_get_base_module_request;
    struct k_alloc_mem_request;
    struct k_rw_request;
    struct k_protect_mem_request;

    class Driver
    {
    public:
        Driver(std::wstring_view device_path, DWORD target_pid, DWORD open_flags = GENERIC_READ | GENERIC_WRITE);
        ~Driver();

        Driver(const Driver&) = delete;
        Driver& operator=(const Driver&) = delete;
        Driver(Driver&&) noexcept;
        Driver& operator=(Driver&&) noexcept;

        std::optional<uintptr_t> get_module_base(std::wstring_view module_name, DWORD timeout_ms = 2000);

        std::optional<uintptr_t> allocate_memory(std::size_t size, DWORD allocation_type, DWORD protect, DWORD timeout_ms = 2000);

        bool write_memory(uintptr_t destination, uintptr_t source, std::size_t size, DWORD timeout_ms = 2000);
        bool read_memory(uintptr_t source, uintptr_t destination, std::size_t size, DWORD timeout_ms = 2000);

        bool protect_memory(uintptr_t address, std::size_t size, DWORD protect, DWORD timeout_ms = 2000);

        bool is_open() const noexcept;

        DWORD target_pid() const noexcept { return m_target_pid; }

    private:
        HANDLE m_handle{ INVALID_HANDLE_VALUE };
        DWORD  m_target_pid{ 0 };
        mutable std::mutex m_io_mutex;

        bool device_io_control(DWORD ioctl, void* in_buf, DWORD in_size, void* out_buf, DWORD out_size, DWORD timeout_ms);

        void close_handle_noexcept() noexcept;
    };

} 
