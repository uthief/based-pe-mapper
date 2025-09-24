#include "Console.h"
#include <Helper/Safety/SKCrypter.h>
#include <Helper/Safety/LazyImport.h>

bool Console::Initialize()
{
    auto EncryptedModule_Kernel32 = Encrypt("kernel32.dll");
    auto Encrypted_AllocConsole = Encrypt("AllocConsole");
    auto Encrypted_ConOut = Encrypt("CONOUT$");
    auto Encrypted_W = Encrypt("w");

    HMODULE hKernel32 = GetModuleHandleA(EncryptedModule_Kernel32.decrypt()); EncryptedModule_Kernel32.clear();
    uintptr_t allocConsole = (uintptr_t)GetProcAddress(hKernel32, Encrypted_AllocConsole); Encrypted_AllocConsole.clear();
    uintptr_t ptrAddress = (uintptr_t)hKernel32 + 0x83FA8; 
    uintptr_t realFunctionPtr = *(uintptr_t*)ptrAddress;
    int32_t disp = (int32_t)(ptrAddress - (allocConsole + 6));

    uint8_t patch[14];
    patch[0] = 0xFF; 
    patch[1] = 0x25;
    *(int32_t*)(patch + 2) = disp;
    memcpy(patch + 6, &realFunctionPtr, sizeof(uintptr_t));

    DWORD oldProtect;
    (void)VirtualProtect((void*)allocConsole, sizeof(patch), PAGE_EXECUTE_READWRITE, &oldProtect);
    memcpy((void*)allocConsole, patch, sizeof(patch));
    (void)VirtualProtect((void*)allocConsole, sizeof(patch), oldProtect, &oldProtect);

    FILE* F;
    AllocConsole();
    freopen_s(&F, Encrypted_ConOut.decrypt(), Encrypted_W.decrypt(), stdout); Encrypted_ConOut.clear(); Encrypted_W.clear();
    return true;
}

void Console::Detach()
{
	if (!Console::Initialize()) 
		return;

	FreeConsole();
}