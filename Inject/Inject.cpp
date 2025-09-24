#include "Inject.h"

void __stdcall shellcode()
{
    uintptr_t base = 0x15846254168;
    uintptr_t pointer_address = 0x24856841253;

    memset((void*)pointer_address, 0x69, 1);

    BYTE* pBase = (BYTE*)base;
    auto* pOpt = &reinterpret_cast<IMAGE_NT_HEADERS*>(
        pBase + reinterpret_cast<IMAGE_DOS_HEADER*>((uintptr_t)pBase)->e_lfanew)->OptionalHeader;

    auto _LoadLibraryA = LI_FN(LoadLibraryA).get();
    auto _GetProcAddress = LI_FN(GetProcAddress).get();
    auto _RtlAddFunctionTable = LI_FN(RtlAddFunctionTable).get();

    auto _DllMain = reinterpret_cast<BOOL(WINAPI*)(void*, DWORD, void*)>(
        pBase + pOpt->AddressOfEntryPoint);

    BYTE* LocationDelta = pBase - pOpt->ImageBase;
    if (LocationDelta) {
        if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
            auto* pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
            const auto* pRelocEnd = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                reinterpret_cast<uintptr_t>(pRelocData) +
                pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);

            while (pRelocData < pRelocEnd && pRelocData->SizeOfBlock) {
                UINT AmountOfEntries = (pRelocData->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                WORD* pRelativeInfo = reinterpret_cast<WORD*>(pRelocData + 1);

                for (UINT i = 0; i != AmountOfEntries; ++i, ++pRelativeInfo) {
                    if (RELOC_FLAG64(*pRelativeInfo)) {
                        UINT_PTR* pPatch = reinterpret_cast<UINT_PTR*>(
                            pBase + pRelocData->VirtualAddress + ((*pRelativeInfo) & 0xFFF));
                        *pPatch += reinterpret_cast<UINT_PTR>(LocationDelta);
                    }
                }
                pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(
                    reinterpret_cast<BYTE*>(pRelocData) + pRelocData->SizeOfBlock);
            }
        }
    }

    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
        auto* pImportDescr = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
            pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        while (pImportDescr->Name) {
            char* szMod = reinterpret_cast<char*>(pBase + pImportDescr->Name);
            HINSTANCE hDll = _LoadLibraryA(szMod);

            ULONG_PTR* pThunkRef = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->OriginalFirstThunk);
            ULONG_PTR* pFuncRef = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->FirstThunk);

            if (!pThunkRef)
                pThunkRef = pFuncRef;

            for (; *pThunkRef; ++pThunkRef, ++pFuncRef) {
                if (IMAGE_SNAP_BY_ORDINAL(*pThunkRef)) {
                    *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll,
                        reinterpret_cast<char*>(*pThunkRef & 0xFFFF));
                }
                else {
                    auto* pImport = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(pBase + (*pThunkRef));
                    *pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, pImport->Name);
                }
            }
            ++pImportDescr;
        }
    }

    if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
        auto* pTLS = reinterpret_cast<IMAGE_TLS_DIRECTORY*>(
            pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
        auto* pCallback = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(pTLS->AddressOfCallBacks);
        for (; pCallback && *pCallback; ++pCallback)
            (*pCallback)(pBase, DLL_PROCESS_ATTACH, nullptr);
    }

    auto excep = pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (excep.Size) {
        _RtlAddFunctionTable(
            reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(pBase + excep.VirtualAddress),
            excep.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY),
            (DWORD64)pBase);
    }

    _DllMain(pBase, DLL_PROCESS_ATTACH, 0);
}

bool VxL::MapDll(const wchar_t* module_path, const wchar_t* process_name)
{
    int target_pid = Utilities::get_pid_from_name(process_name);
    if (!target_pid)
        return false;

    auto hwnd = Utilities::get_hwnd_of_process_id(target_pid);
    if (!hwnd)
        return false;

    auto nt_dll = LoadLibraryW(L"ntdll.dll");
    DWORD thread_id = GetWindowThreadProcessId(hwnd, nullptr);

    uintptr_t target_file = Utilities::read_file_by_name(module_path);
    if (!target_file)
        return false;

    PIMAGE_NT_HEADERS nt_header = Utilities::get_nt_header(target_file);
    if (!nt_header)
        return false;

    comm::Driver driver(LR"(\\.\{zxchigfysordfds-dsyfgsydfzxhcgzxjhgvsdf})", target_pid);
    if (!driver.is_open())
        return false;

    auto allocated_base_opt = driver.allocate_memory(
        nt_header->OptionalHeader.SizeOfImage,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE);

    if (!allocated_base_opt)
        return false;

    uintptr_t allocated_base = *allocated_base_opt;

    if (!driver.write_memory(allocated_base, target_file, nt_header->OptionalHeader.SizeOfHeaders))
        return false;

    IMAGE_SECTION_HEADER* section_header = IMAGE_FIRST_SECTION(nt_header);
    for (int i = 0; i < nt_header->FileHeader.NumberOfSections; ++i, ++section_header) {
        if (section_header->SizeOfRawData) {
            if (!driver.write_memory(
                allocated_base + section_header->VirtualAddress,
                target_file + section_header->PointerToRawData,
                section_header->SizeOfRawData)) {
                return false;
            }
        }
    }

    auto allocated_shellcode_opt = driver.allocate_memory(0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    auto shellcode_value_opt = driver.allocate_memory(sizeof(int), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!allocated_shellcode_opt || !shellcode_value_opt)
        return false;

    uintptr_t allocated_shellcode = *allocated_shellcode_opt;
    uintptr_t shellcode_value = *shellcode_value_opt;

    auto shellcode_len = Utilities::get_function_length(&shellcode);
    void* local_shellcode = VirtualAlloc(nullptr, shellcode_len, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(local_shellcode, &shellcode, shellcode_len);

    uintptr_t allocatedbase_offset = uintptr_t((uintptr_t)Utilities::find_pattern(_("\x68\x41\x25\x46\x58\x01\x00\x00"), _("xxxxxx??")) - (uintptr_t)&shellcode);
    uintptr_t allocatedvalue_offset = uintptr_t((uintptr_t)Utilities::find_pattern(_("\x53\x12\x84\x56\x48\x02\x00\x00"), _("xxxxxx??")) - (uintptr_t)&shellcode);

    *(uintptr_t*)((uintptr_t)local_shellcode + allocatedbase_offset) = allocated_base;
    *(uintptr_t*)((uintptr_t)local_shellcode + allocatedvalue_offset) = shellcode_value;

    driver.write_memory(allocated_shellcode, (uintptr_t)local_shellcode, shellcode_len);

    auto hook = SetWinEventHook(EVENT_MIN, EVENT_MAX, nt_dll,
        (WINEVENTPROC)allocated_shellcode,
        target_pid, thread_id,
        WINEVENT_INCONTEXT);

    int buffer = 0;
    while (true) {
        driver.read_memory(shellcode_value, (uintptr_t)&buffer, sizeof(int));
        if (buffer == 0x69) {
            UnhookWinEvent(hook);
            return true;
        }
        Sleep(10);
    }

    return false;
}