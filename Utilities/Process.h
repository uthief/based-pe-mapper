
#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <stdexcept>
#include <iostream>
#include <memory>

namespace ProcessTools
{
    struct ModuleInfo
    {
        std::wstring name;
        uintptr_t baseAddress;
        size_t size;
    };

    class ProcessThreadManager
    {
    public:
        explicit ProcessThreadManager(DWORD processId)
            : m_processId(processId)
        {
            m_processHandle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId);
            if (!m_processHandle)
            {
                throw std::runtime_error("Failed to open process.");
            }
        }

        ~ProcessThreadManager()
        {
            if (m_processHandle)
            {
                CloseHandle(m_processHandle);
            }
        }

        [[nodiscard]] std::vector<ModuleInfo> EnumerateModules() const
        {
            std::vector<ModuleInfo> modules;

            HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, m_processId);
            if (snapshot == INVALID_HANDLE_VALUE)
            {
                throw std::runtime_error("Failed to create module snapshot.");
            }

            MODULEENTRY32W entry{};
            entry.dwSize = sizeof(entry);

            if (Module32FirstW(snapshot, &entry))
            {
                do
                {
                    ModuleInfo info;
                    info.name = entry.szModule;
                    info.baseAddress = reinterpret_cast<uintptr_t>(entry.modBaseAddr);
                    info.size = entry.modBaseSize;
                    modules.push_back(std::move(info));
                } while (Module32NextW(snapshot, &entry));
            }

            CloseHandle(snapshot);
            return modules;
        }

        void SuspendThreadsInModule(const std::wstring& moduleName) const
        {
            auto modules = EnumerateModules();

            auto it = std::find_if(modules.begin(), modules.end(),
                [&](const ModuleInfo& mod) { return _wcsicmp(mod.name.c_str(), moduleName.c_str()) == 0; });

            if (it == modules.end())
            {
                throw std::runtime_error("Target module not found in process.");
            }

            uintptr_t start = it->baseAddress;
            uintptr_t end = start + it->size;

            HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snapshot == INVALID_HANDLE_VALUE)
            {
                throw std::runtime_error("Failed to create thread snapshot.");
            }

            THREADENTRY32 te{};
            te.dwSize = sizeof(te);

            if (Thread32First(snapshot, &te))
            {
                do
                {
                    if (te.th32OwnerProcessID == m_processId)
                    {
                        HANDLE threadHandle = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                        if (threadHandle)
                        {
                            CONTEXT ctx{};
                            ctx.ContextFlags = CONTEXT_CONTROL;

                            if (SuspendThread(threadHandle) != (DWORD)-1 &&
                                GetThreadContext(threadHandle, &ctx))
                            {
#ifdef _WIN64
                                uintptr_t ip = ctx.Rip;
#else
                                uintptr_t ip = ctx.Eip;
#endif
                                if (ip < start || ip >= end)
                                {

                                    ResumeThread(threadHandle);
                                }
                            }

                            CloseHandle(threadHandle);
                        }
                    }
                } while (Thread32Next(snapshot, &te));
            }

            CloseHandle(snapshot);
        }

    private:
        DWORD m_processId{};
        HANDLE m_processHandle{};
    };
}
