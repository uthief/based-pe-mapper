#pragma once

#include <cstdint>
#include <Windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <psapi.h>
#include <fstream>
#include <filesystem>
#include <string>
#include <random>
#include <tchar.h>

#include <Utilities/Process.h>
#include <Utilities/Utilities.h>

#include <Helper/Safety/LazyImport.h>
#include <Helper/Safety/Xors.h>

#include <Communication/Driver.h>
#include <inject/Inject.h>