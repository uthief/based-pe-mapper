
#pragma once

#include <Helper/Safety/LazyImport.h>

void* TrampolineHook(BYTE* src, BYTE* dst, size_t size)
{
    if (size < 5) return nullptr; 

    BYTE* gateway = (BYTE*)LI_FN(VirtualAlloc).safe()(nullptr, size + 14, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);

    LI_FN(memcpy)(gateway, src, size);

    uintptr_t returnaddr = (uintptr_t)(src + size);
    *(gateway + size + 0) = 0x48;
    *(gateway + size + 1) = 0xB8; // mov rax, imm64
    LI_FN(memcpy)(gateway + size + 2, &returnaddr, 8);
    *(gateway + size + 10) = 0xFF;
    *(gateway + size + 11) = 0xE0; // jmp rax

    DWORD old;
    LI_FN(VirtualProtect)(src, size, PAGE_EXECUTE_READWRITE, &old);

    uintptr_t rel = (uintptr_t)(dst - src - 5);
    *src = 0xE9; // JMP rel32
    *(DWORD*)(src + 1) = (DWORD)rel;

    // just nop the rest
    for (size_t i = 5; i < size; i++)
        *(src + i) = 0x90;

    LI_FN(VirtualProtect)(src, size, old, &old);

    return gateway;
}