#pragma once
#include <includes.h>

#define RELOC_FLAG64(RelInfo) ((RelInfo >> 0x0C) == IMAGE_REL_BASED_DIR64)
#pragma runtime_checks("", off)
#pragma optimize("", off)

class VxL
{
public:
	VxL() {};
	~VxL() {};
	bool MapDll(const wchar_t* module_path, const wchar_t* process_name);

private:

};
