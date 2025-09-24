#include "Driver.h"

#include <stdexcept>
#include <chrono>
#include <thread>
#include <algorithm>
#include <cstring>
#include <iostream>

namespace comm {
    const DWORD IOCTL_GET_MODULE_BASE           = 0x80002010;
    const DWORD IOCTL_ALLOCATE_VIRTUAL_MEMORY   = 0x80002014;
    const DWORD IOCTL_WRITE_MEMORY              = 0x80002018;
    const DWORD IOCTL_READ_MEMORY               = 0x8000201C;
    const DWORD IOCTL_PROTECT_VIRTUAL_MEMORY    = 0x80002020;
}

#pragma pack(push, 1)
struct comm::k_get_base_module_request { DWORD pid; wchar_t name[260]; uintptr_t handle; };
struct comm::k_alloc_mem_request { DWORD pid; PVOID addr; SIZE_T size; DWORD allocation_type; DWORD protect; };
struct comm::k_rw_request { DWORD pid; uintptr_t dst; uintptr_t src; SIZE_T size; };
struct comm::k_protect_mem_request { DWORD pid; uintptr_t addr; SIZE_T size; DWORD protect; };
#pragma pack(pop)

static_assert(sizeof(comm::k_get_base_module_request) <= 4096, "Unexpected size for k_get_base_module_request");
static_assert(sizeof(comm::k_alloc_mem_request) <= 4096, "Unexpected size for k_alloc_mem_request");

namespace comm {

    Driver::Driver(std::wstring_view device_path, DWORD target_pid, DWORD open_flags)
        : m_target_pid(target_pid)
    {
        std::wstring device_path_w(device_path);
        m_handle = ::CreateFileW(device_path_w.c_str(),
            open_flags,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);

        if (m_handle == INVALID_HANDLE_VALUE)
        {
            throw std::system_error(static_cast<int>(GetLastError()), std::system_category(), "CreateFileW(driver)");
        }
    }

    Driver::~Driver()
    {
        close_handle_noexcept();
    }

    Driver::Driver(Driver&& other) noexcept
    {
        std::lock_guard<std::mutex> lock(other.m_io_mutex);
        m_handle = other.m_handle;
        m_target_pid = other.m_target_pid;
        other.m_handle = INVALID_HANDLE_VALUE;
        other.m_target_pid = 0;
    }

    Driver& Driver::operator=(Driver&& other) noexcept
    {
        if (this == &other) return *this;

        std::scoped_lock lock(m_io_mutex, other.m_io_mutex);
        close_handle_noexcept();
        m_handle = other.m_handle;
        m_target_pid = other.m_target_pid;
        other.m_handle = INVALID_HANDLE_VALUE;
        other.m_target_pid = 0;
        return *this;
    }

    void Driver::close_handle_noexcept() noexcept
    {
        std::lock_guard<std::mutex> lock(m_io_mutex);
        if (m_handle != INVALID_HANDLE_VALUE) {
            ::CloseHandle(m_handle);
            m_handle = INVALID_HANDLE_VALUE;
        }
    }

    bool Driver::is_open() const noexcept
    {
        return m_handle != INVALID_HANDLE_VALUE;
    }

    bool Driver::device_io_control(DWORD ioctl, void* in_buf, DWORD in_size, void* out_buf, DWORD out_size, DWORD timeout_ms)
    {
        if (!is_open()) return false;

        DWORD bytes_returned = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

        do {
            BOOL ok = ::DeviceIoControl(m_handle, ioctl, in_buf, in_size, out_buf, out_size, &bytes_returned, nullptr);
            if (ok == TRUE) return true;

            DWORD err = ::GetLastError();

            if (err == ERROR_BUSY || err == ERROR_NOT_READY || err == ERROR_IO_INCOMPLETE) {
                std::this_thread::sleep_for(std::chrono::milliseconds(8));
                continue;
            }

            return false;
        } while (std::chrono::steady_clock::now() < deadline);

        return false;
    }

    std::optional<uintptr_t> Driver::get_module_base(std::wstring_view module_name, DWORD timeout_ms)
    {
        if (!is_open()) return std::nullopt;

        k_get_base_module_request req{};
        req.pid = m_target_pid;

        {
            const size_t max_chars = (sizeof(req.name) / sizeof(req.name[0])) - 1;
            const size_t copy_len = std::min<size_t>(module_name.size(), max_chars);
            wmemcpy(req.name, module_name.data(), copy_len);
            req.name[copy_len] = L'\0';
        }

        req.handle = 0;

        std::lock_guard<std::mutex> lock(m_io_mutex);
        bool ok = device_io_control(IOCTL_GET_MODULE_BASE, &req, static_cast<DWORD>(sizeof(req)), &req, static_cast<DWORD>(sizeof(req)), timeout_ms);
        if (!ok) return std::nullopt;
        if (req.handle == 0) return std::nullopt;
        return static_cast<uintptr_t>(req.handle);
    }

    std::optional<uintptr_t> Driver::allocate_memory(std::size_t size, DWORD allocation_type, DWORD protect, DWORD timeout_ms)
    {
        if (!is_open() || size == 0) return std::nullopt;

        k_alloc_mem_request req{};
        req.pid = m_target_pid;
        req.addr = nullptr;
        req.size = static_cast<SIZE_T>(size);
        req.allocation_type = allocation_type;
        req.protect = protect;

        std::lock_guard<std::mutex> lock(m_io_mutex);
        bool ok = device_io_control(IOCTL_ALLOCATE_VIRTUAL_MEMORY, &req, static_cast<DWORD>(sizeof(req)), &req, static_cast<DWORD>(sizeof(req)), timeout_ms);
        if (!ok || req.addr == nullptr) return std::nullopt;
        return reinterpret_cast<uintptr_t>(req.addr);
    }

    bool Driver::write_memory(uintptr_t destination, uintptr_t source, std::size_t size, DWORD timeout_ms)
    {
        if (!is_open() || size == 0) return false;
        k_rw_request req{};
        req.pid = m_target_pid;
        req.dst = destination;
        req.src = source;
        req.size = static_cast<SIZE_T>(size);

        std::lock_guard<std::mutex> lock(m_io_mutex);
        return device_io_control(IOCTL_WRITE_MEMORY, &req, static_cast<DWORD>(sizeof(req)), nullptr, 0, timeout_ms);
    }

    bool Driver::read_memory(uintptr_t source, uintptr_t destination, std::size_t size, DWORD timeout_ms)
    {
        if (!is_open() || size == 0) return false;
        k_rw_request req{};
        req.pid = m_target_pid;
        req.dst = destination;
        req.src = source;
        req.size = static_cast<SIZE_T>(size);

        std::lock_guard<std::mutex> lock(m_io_mutex);
        return device_io_control(IOCTL_READ_MEMORY, &req, static_cast<DWORD>(sizeof(req)), nullptr, 0, timeout_ms);
    }

    bool Driver::protect_memory(uintptr_t address, std::size_t size, DWORD protect, DWORD timeout_ms)
    {
        if (!is_open() || size == 0) return false;
        k_protect_mem_request req{};
        req.pid = m_target_pid;
        req.addr = address;
        req.size = static_cast<SIZE_T>(size);
        req.protect = protect;

        std::lock_guard<std::mutex> lock(m_io_mutex);
        return device_io_control(IOCTL_PROTECT_VIRTUAL_MEMORY, &req, static_cast<DWORD>(sizeof(req)), &req, static_cast<DWORD>(sizeof(req)), timeout_ms);
    }

} 