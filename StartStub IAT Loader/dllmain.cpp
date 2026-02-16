#pragma once
#define _CRT_SECURE_NO_WARNINGS
//#define DEBUGMODE
#include <Windows.h>
#include <DbgHelp.h>
#include <sstream>
#include <stdio.h>
#include <intrin.h>
#include <unordered_map>
#include <Psapi.h>
#include <Shlwapi.h>
#include <iostream>  // <-- Required for std::ios and std::cout
#include <fstream> //check for exist file
#include <tlhelp32.h> //Process32FirstW & Process32NextW
#include <mssip.h> //CryptSIPRetrieveSubjectGuid
#include "ntdll.h"
#include "XorString.h"
#include "resource.h"
#include "x86_instruction_length.h"
#include "detours.h"
#include <strsafe.h>

#pragma comment(lib, "dbghelp.lib" )
#pragma comment(lib,"Shlwapi.lib")
#pragma comment(lib, "detours.lib")
#pragma comment(lib, "Crypt32.lib")

int BaseAddressStart = 0;
int BaseAddressEnd = 0;
// Global or DLL scope: HINSTANCE is passed to DllMain
HINSTANCE g_hInstance = nullptr;

#pragma comment(linker,"/BASE:0x400000 /FILEALIGN:0x200 /MERGE:.rdata=.text /MERGE:.data=.text /SECTION:.text,EWR /IGNORE:4078")

#pragma pack(1)
OPENFILENAME ofn;
char szFilePath[2048];

#define NTSTATUS long

#ifdef _M_X64
typedef NTSTATUS(WINAPI* NtQueryInformationProcessPtr)(
	HANDLE           ProcessHandle,
	PROCESSINFOCLASS ProcessInformationClass,
	PVOID            ProcessInformation,
	ULONG            ProcessInformationLength,
	PSIZE_T          ReturnLength  // <- x64 needs SIZE_T
	);
#else
typedef NTSTATUS(WINAPI* NtQueryInformationProcessPtr)(
	HANDLE           ProcessHandle,
	PROCESSINFOCLASS ProcessInformationClass,
	PVOID            ProcessInformation,
	ULONG            ProcessInformationLength,
	PULONG           ReturnLength  // <- x86 uses ULONG
	);
#endif

// 导入表定义
typedef struct tag_IATTableContent
{
	IMAGE_THUNK_DATA OriginalThunk[2];
	IMAGE_THUNK_DATA FirstThunk[2];
	IMAGE_IMPORT_BY_NAME ImportByName;
	CHAR szFuncName[64];
	CHAR szDllName[MAX_PATH];
}IATTableContent, * LPIATTableContent;

LONG WINAPI ExpFilter(EXCEPTION_POINTERS* pExp, DWORD dwExpCode);

struct IAT_Module_Info
{
	DWORD ImageBase;
	DWORD ImageSize;
	BYTE* EntryPoint;
	char DllName[256];
	char DllFileName[1000];
};

static std::list<IAT_Module_Info> gs_ModuleList;

struct IAT_Import_Information
{
	DWORD IATAddress;
	char IATModuleName[256];
	char IATFunctionName[256];
};

static std::list<IAT_Import_Information> listOfIATImports;
std::unordered_map<std::string, BOOL> IAT_TO_IMPORT;
BOOL ModifyIATTableToLoadDll(DWORD dwProcessId);

#pragma comment( lib, "ntdll" )

#ifdef __cplusplus
extern "C"
{
#endif
#define RTL_USER_PROCESS_PARAMETERS_NORMALIZED              0x01
#define PS_ATTRIBUTE_NUMBER_MASK    0x0000ffff
#define PS_ATTRIBUTE_THREAD         0x00010000 // Attribute may be used with thread creation
#define PS_ATTRIBUTE_INPUT          0x00020000 // Attribute is input only
#define PS_ATTRIBUTE_ADDITIVE       0x00040000 // Attribute may be "accumulated", e.g. bitmasks, counters, etc.

#define PsAttributeValue(Number, Thread, Input, Additive) \
        (((Number) & PS_ATTRIBUTE_NUMBER_MASK) | \
        ((Thread) ? PS_ATTRIBUTE_THREAD : 0) | \
        ((Input) ? PS_ATTRIBUTE_INPUT : 0) | \
        ((Additive) ? PS_ATTRIBUTE_ADDITIVE : 0))

#define PS_ATTRIBUTE_PARENT_PROCESS \
        PsAttributeValue(PsAttributeParentProcess, FALSE, TRUE, TRUE) // 0x60000
#define PS_ATTRIBUTE_DEBUG_OBJECT \
        PsAttributeValue(PsAttributeDebugObject, FALSE, TRUE, TRUE) // 0x60001
#define PS_ATTRIBUTE_TOKEN \
        PsAttributeValue(PsAttributeToken, FALSE, TRUE, TRUE) // 0x60002
#define PS_ATTRIBUTE_CLIENT_ID \
        PsAttributeValue(PsAttributeClientId, TRUE, FALSE, FALSE) // 0x10003
#define PS_ATTRIBUTE_TEB_ADDRESS \
        PsAttributeValue(PsAttributeTebAddress, TRUE, FALSE, FALSE) // 0x10004
#define PS_ATTRIBUTE_IMAGE_NAME \
        PsAttributeValue(PsAttributeImageName, FALSE, TRUE, FALSE) // 0x20005
#define PS_ATTRIBUTE_IMAGE_INFO \
        PsAttributeValue(PsAttributeImageInfo, FALSE, FALSE, FALSE) // 0x6
#define PS_ATTRIBUTE_MEMORY_RESERVE \
        PsAttributeValue(PsAttributeMemoryReserve, FALSE, TRUE, FALSE) // 0x20007
#define PS_ATTRIBUTE_PRIORITY_CLASS \
        PsAttributeValue(PsAttributePriorityClass, FALSE, TRUE, FALSE) // 0x20008
#define PS_ATTRIBUTE_ERROR_MODE \
        PsAttributeValue(PsAttributeErrorMode, FALSE, TRUE, FALSE) // 0x20009
#define PS_ATTRIBUTE_STD_HANDLE_INFO \
        PsAttributeValue(PsAttributeStdHandleInfo, FALSE, TRUE, FALSE) // 0x2000A
#define PS_ATTRIBUTE_HANDLE_LIST \
        PsAttributeValue(PsAttributeHandleList, FALSE, TRUE, FALSE) // 0x2000B
#define PS_ATTRIBUTE_GROUP_AFFINITY \
        PsAttributeValue(PsAttributeGroupAffinity, TRUE, TRUE, FALSE) // 0x2000C
#define PS_ATTRIBUTE_PREFERRED_NODE \
        PsAttributeValue(PsAttributePreferredNode, FALSE, TRUE, FALSE) // 0x2000D
#define PS_ATTRIBUTE_IDEAL_PROCESSOR \
        PsAttributeValue(PsAttributeIdealProcessor, TRUE, TRUE, FALSE) // 0x2000E
#define PS_ATTRIBUTE_MITIGATION_OPTIONS \
        PsAttributeValue(PsAttributeMitigationOptions, FALSE, TRUE, FALSE) // 0x60010
#define PS_ATTRIBUTE_PROTECTION_LEVEL \
        PsAttributeValue(PsAttributeProtectionLevel, FALSE, TRUE, FALSE) // 0x20011
#define PS_ATTRIBUTE_SECURE_PROCESS \
        PsAttributeValue(PsAttributeSecureProcess, FALSE, TRUE, FALSE) // 0x20012
#define PS_ATTRIBUTE_JOB_LIST \
        PsAttributeValue(PsAttributeJobList, FALSE, TRUE, FALSE) // 0x20013
#define PS_ATTRIBUTE_CHILD_PROCESS_POLICY \
        PsAttributeValue(PsAttributeChildProcessPolicy, FALSE, TRUE, FALSE) // 0x20014
#define PS_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY \
        PsAttributeValue(PsAttributeAllApplicationPackagesPolicy, FALSE, TRUE, FALSE) // 0x20015
#define PS_ATTRIBUTE_WIN32K_FILTER \
        PsAttributeValue(PsAttributeWin32kFilter, FALSE, TRUE, FALSE) // 0x20016
#define PS_ATTRIBUTE_SAFE_OPEN_PROMPT_ORIGIN_CLAIM \
        PsAttributeValue(PsAttributeSafeOpenPromptOriginClaim, FALSE, TRUE, FALSE) // 0x20017
#define PS_ATTRIBUTE_BNO_ISOLATION \
        PsAttributeValue(PsAttributeBnoIsolation, FALSE, TRUE, FALSE) // 0x20018
#define PS_ATTRIBUTE_DESKTOP_APP_POLICY \
        PsAttributeValue(PsAttributeDesktopAppPolicy, FALSE, TRUE, FALSE) // 0x20019
#define PS_ATTRIBUTE_CHPE \
        PsAttributeValue(PsAttributeChpe, FALSE, TRUE, TRUE) // 0x6001A
#define PS_ATTRIBUTE_MITIGATION_AUDIT_OPTIONS \
        PsAttributeValue(PsAttributeMitigationAuditOptions, FALSE, TRUE, FALSE) // 0x2001B
#define PS_ATTRIBUTE_MACHINE_TYPE \
        PsAttributeValue(PsAttributeMachineType, FALSE, TRUE, TRUE) // 0x6001C
#define PS_ATTRIBUTE_COMPONENT_FILTER \
        PsAttributeValue(PsAttributeComponentFilter, FALSE, TRUE, FALSE) // 0x2001D
#define PS_ATTRIBUTE_ENABLE_OPTIONAL_XSTATE_FEATURES \
        PsAttributeValue(PsAttributeEnableOptionalXStateFeatures, TRUE, TRUE, FALSE) // 0x3001E

	typedef enum _PS_IFEO_KEY_STATE
	{
		PsReadIFEOAllValues,
		PsSkipIFEODebugger,
		PsSkipAllIFEO,
		PsMaxIFEOKeyStates
	} PS_IFEO_KEY_STATE, * PPS_IFEO_KEY_STATE;

	NTSYSAPI
		NTSTATUS
		NTAPI
		RtlDestroyProcessParameters(PRTL_USER_PROCESS_PARAMETERS ProcessParameters);

	NTSYSAPI
		BOOLEAN
		NTAPI
		RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress);

	NTSYSAPI
		VOID
		NTAPI
		RtlInitUnicodeString(PUNICODE_STRING DestinationString, PWSTR SourceString);
	NTSYSAPI
		NTSTATUS
		NTAPI
		RtlCreateProcessParametersEx(
			PRTL_USER_PROCESS_PARAMETERS* pProcessParameters,
			PUNICODE_STRING ImagePathName,
			PUNICODE_STRING DllPath,
			PUNICODE_STRING CurrentDirectory,
			PUNICODE_STRING CommandLine,
			PVOID Environment,
			PUNICODE_STRING WindowTitle,
			PUNICODE_STRING DesktopInfo,
			PUNICODE_STRING ShellInfo,
			PUNICODE_STRING RuntimeData,
			ULONG Flags
		);
	NTSYSCALLAPI
		NTSTATUS
		NTAPI
		NtCreateUserProcess(
			_Out_ PHANDLE ProcessHandle,
			_Out_ PHANDLE ThreadHandle,
			_In_ ACCESS_MASK ProcessDesiredAccess,
			_In_ ACCESS_MASK ThreadDesiredAccess,
			_In_opt_ POBJECT_ATTRIBUTES ProcessObjectAttributes,
			_In_opt_ POBJECT_ATTRIBUTES ThreadObjectAttributes,
			_In_ ULONG ProcessFlags,
			_In_ ULONG ThreadFlags,
			_In_ PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
			_Inout_ PPS_CREATE_INFO CreateInfo,
			_In_ PPS_ATTRIBUTE_LIST AttributeList
		);

	NTSYSAPI
		PVOID
		NTAPI
		RtlAllocateHeap(
			_In_ PVOID HeapHandle,
			_In_opt_ ULONG Flags,
			_In_ SIZE_T Size
		);

#define NtCurrentPeb()            (NtCurrentTeb()->ProcessEnvironmentBlock)
#define RtlProcessHeap()          (NtCurrentPeb()->ProcessHeap)
#define THREAD_CREATE_FLAGS_CREATE_SUSPENDED        0x00000001
#ifdef __cplusplus
}
#endif

void OutputDebugStringFormat(const char* fmt, ...)
{
	char buffer[512];
	va_list args;
	va_start(args, fmt);
	vsnprintf(buffer, sizeof(buffer), fmt, args);
	va_end(args);
	OutputDebugStringA(buffer);
}

// Converts char* to wchar_t* (UTF-16)
std::wstring CharToWString(const char* str) {
	int size_needed = MultiByteToWideChar(CP_UTF8, 0, str, -1, NULL, 0);
	std::wstring wstrTo(size_needed, 0);
	MultiByteToWideChar(CP_UTF8, 0, str, -1, &wstrTo[0], size_needed);
	// Remove the extra null terminator added by std::wstring
	if (!wstrTo.empty() && wstrTo.back() == L'\0') wstrTo.pop_back();
	return wstrTo;
}

std::string WStringToChar(LPCWSTR wstr)
{
	if (!wstr) return std::string();

	int size_needed = WideCharToMultiByte(
		CP_ACP,            // ANSI code page
		0,                 // flags
		wstr,              // source
		-1,                // null-terminated
		nullptr,           // no output yet
		0,
		nullptr,
		nullptr
	);

	std::string strTo(size_needed, 0);
	WideCharToMultiByte(
		CP_ACP,
		0,
		wstr,
		-1,
		&strTo[0],
		size_needed,
		nullptr,
		nullptr
	);

	// Remove the null terminator added by WideCharToMultiByte
	if (!strTo.empty() && strTo.back() == '\0') strTo.pop_back();

	return strTo;
}

DWORD getVolumeHash()
{
	DWORD serialNum = 0;

	// Determine if this volume uses an NTFS file system.      
	GetVolumeInformationA("c:\\", NULL, 0, &serialNum, NULL, NULL, NULL, 0);
	return serialNum;
}

WORD getCpuHash()
{
	int cpuinfo[4] = { 0, 0, 0, 0 };
	__cpuid(cpuinfo, 0);
	WORD hash = 0;
	WORD* ptr = (WORD*)(&cpuinfo[0]);
	for (DWORD i = 0; i < 8; i++)
		hash += ptr[i];

	return hash;
}

const char* getMachineName()
{
	static char computerName[1024];
	DWORD size = 1024;
	GetComputerNameA(computerName, &size);
	return &(computerName[0]);
}

std::string RandomString(int len)
{
	// Use current time as seed for random generator 
	srand((DWORD)time(0));
	std::string str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	std::string newstr;
	int pos;
	while (newstr.size() != len) {
		pos = ((rand() % (str.size() - 1)));
		newstr += str.substr(pos, 1);
	}
	return newstr;
}

std::string UniqueRandomString(int len)
{
	// Use current time as seed for random generator 
	srand((DWORD)getVolumeHash());
	std::string str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	std::string newstr;
	int pos;
	while (newstr.size() != len) {
		pos = ((rand() % (str.size() - 1)));
		newstr += str.substr(pos, 1);
	}
	return newstr;
}

void OutputDebugStringFormatA(const char* format, ...)
{
	char buffer[1024]; // adjust size as needed
	va_list args;
	va_start(args, format);
	_vsnprintf_s(buffer, sizeof(buffer), _TRUNCATE, format, args);
	va_end(args);

	OutputDebugStringA(buffer);
}

void print_PE_section_info(HANDLE hModule) // hModule is the handle to a loaded Module (.exe or .dll)
{
	// get the location of the module's IMAGE_NT_HEADERS structure
	IMAGE_NT_HEADERS* pNtHdr = ImageNtHeader(hModule);

	// section table immediately follows the IMAGE_NT_HEADERS
	IMAGE_SECTION_HEADER* pSectionHdr = (IMAGE_SECTION_HEADER*)(pNtHdr + 1);

	const char* imageBase = (const char*)hModule;
	char scnName[sizeof(pSectionHdr->Name) + 1];
	scnName[sizeof(scnName) - 1] = '\0'; // enforce nul-termination for scn names that are the whole length of pSectionHdr->Name[]

	for (int scn = 0; scn < pNtHdr->FileHeader.NumberOfSections; ++scn)
	{
		// Note: pSectionHdr->Name[] is 8 bytes long. If the scn name is 8 bytes long, ->Name[] will
		// not be nul-terminated. For this reason, copy it to a local buffer that's nul-terminated
		// to be sure we only print the real scn name, and no extra garbage beyond it.
		strncpy(scnName, (const char*)pSectionHdr->Name, sizeof(pSectionHdr->Name));

		if (scn == 0) {
			BaseAddressStart = (DWORD)imageBase + pSectionHdr->VirtualAddress;
			BaseAddressEnd = (DWORD)imageBase + pSectionHdr->VirtualAddress + pSectionHdr->Misc.VirtualSize - 1;
		}

		OutputDebugStringFormatA("  Section %3d: %p...%p %-10s (%u bytes)\n",
			scn,
			imageBase + pSectionHdr->VirtualAddress,
			imageBase + pSectionHdr->VirtualAddress + pSectionHdr->Misc.VirtualSize - 1,
			scnName,
			pSectionHdr->Misc.VirtualSize);
		++pSectionHdr;
	}
}

BOOL bCompare(const BYTE* pData, const BYTE* bMask, const char* szMask)
{
	for (; *szMask; ++szMask, ++pData, ++bMask)
	{
		if (*szMask == 'x' && *pData != *bMask)
			return 0;
	}
	return (*szMask) == NULL;
}

DWORD FindPattern(DWORD dwStartAddress, DWORD dwSize, const char* szPattern, int codeOffset, BOOL extract)
{
	// Parse pattern (e.g. "8B 0D ?? ?? ?? ?? 03 48")
	std::vector<BYTE> bytes;
	std::string mask;

	std::istringstream iss(szPattern);
	std::string s;
	while (iss >> s)
	{
		if (s == "??")
		{
			bytes.push_back(0x00);
			mask.push_back('?');
		}
		else
		{
			BYTE b = (BYTE)strtol(s.c_str(), nullptr, 16);
			bytes.push_back(b);
			mask.push_back('x');
		}
	}

	// Scan memory
	for (DWORD i = 0; i < dwSize - dwStartAddress; i++)
	{
		if (bCompare((BYTE*)(dwStartAddress + i), bytes.data(), mask.c_str()))
		{
			if (extract)
				return *(DWORD*)(dwStartAddress + i + codeOffset);
			else
				return (DWORD)(dwStartAddress + i + codeOffset);
		}
	}
	return NULL;
}

DWORD PointerFindPattern(DWORD dwStartAddress, DWORD dwSize, BYTE* bMask, char* szMask, int codeOffset, BOOL extract)
{
	for (DWORD i = 0; i < dwSize - dwStartAddress; i++)
	{
		__try
		{
			if (bCompare((BYTE*)(dwStartAddress + i), bMask, szMask))
			{
				if (extract)
					return *(DWORD*)(dwStartAddress + i + codeOffset);
				else
					return  (DWORD)(dwStartAddress + i + codeOffset);
			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {}
	}
	return NULL;
}

void __cdecl MemMove(LPVOID lpAddress, void* Src, SIZE_T dwSize)
{
	DWORD flOldProtect; // [esp+0h] [ebp-4h] BYREF

	flOldProtect = 0;
	VirtualProtect(lpAddress, dwSize, 0x40u, &flOldProtect);
	memmove(lpAddress, Src, dwSize);
	VirtualProtect(lpAddress, dwSize, flOldProtect, &flOldProtect);
}

bool IsBadReadPtr(void* p)
{
	MEMORY_BASIC_INFORMATION mbi = { 0 };
	if (::VirtualQuery(p, &mbi, sizeof(mbi)))
	{
		DWORD mask = (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
		bool b = !(mbi.Protect & mask);
		// check the page is not a guard page
		if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) b = true;

		return b;
	}
	return true;
}

BOOL SnapShotModules(DWORD dwPID)
{
	BOOL           bRet = TRUE;

	// Get all modules for this process:
	std::vector<HMODULE> hModules;
	const HMODULE hSelf = GetModuleHandle(NULL);
	{
		DWORD nModules;
		EnumProcessModules(GetCurrentProcess(), NULL, 0, &nModules);
		hModules.resize(nModules);
		EnumProcessModules(GetCurrentProcess(), &hModules[0], nModules, &nModules);
	}

	if (!hSelf)
	{
		//myprintf("Invalid Process Handle\n");
		return FALSE;
	}

	gs_ModuleList.clear();

	IAT_Module_Info modulefullInfo = { 0 };
	MODULEINFO modinfo = { 0 };
	char moduleName[256] = { 0 };
	char moduleFileName[1000] = { 0 };

	char myProcessFilePath[1000] = { 0 };
	GetModuleFileNameExA(GetCurrentProcess(), NULL, myProcessFilePath, 1000);
	LPCSTR MyProcessFileName = PathFindFileNameA(myProcessFilePath);
	for (auto hModule : hModules) {
		if (hModule == hSelf)
			continue;

		GetModuleInformation(GetCurrentProcess(), hModule, &modinfo, sizeof(modinfo));
		GetModuleBaseNameA(GetCurrentProcess(), hModule, moduleName, sizeof(moduleName) / sizeof(char));
		GetModuleFileNameA(hModule, moduleFileName, sizeof(moduleFileName) / sizeof(char));
		if (_strcmpi(moduleName, MyProcessFileName) == 0) continue;
		strcpy(modulefullInfo.DllName, moduleName);
		modulefullInfo.ImageSize = modinfo.SizeOfImage;
		modulefullInfo.ImageBase = (DWORD)modinfo.lpBaseOfDll;
		modulefullInfo.EntryPoint = (BYTE*)modinfo.EntryPoint;
		strcpy(modulefullInfo.DllFileName, moduleFileName);
		gs_ModuleList.push_back(modulefullInfo);
	}

	return TRUE;
}

/************************************************************************/
/*
Function : Retrieve API info by its addr and the module it belongs to
Params   : pBuf points to the image mapped to our space
Returns: found all or not.
*/
/************************************************************************/
BOOL GetAPIInfo(DWORD ptrAPI, const IAT_Module_Info* iat_module_info, DWORD ptrAPIObfuscated = NULL)
{
	//try to load the dll into our space
	HMODULE hDll = NULL;
	if (iat_module_info)
		hDll = GetModuleHandleA(iat_module_info->DllName);
	if (!hDll)
		hDll = LoadLibraryA(iat_module_info->DllFileName);
	if (!hDll)
		return FALSE;
	//now ask for info from Export
	PIMAGE_DOS_HEADER pDOSHDR = (PIMAGE_DOS_HEADER)hDll;
	PIMAGE_NT_HEADERS pNTHDR = (PIMAGE_NT_HEADERS)((BYTE*)pDOSHDR + pDOSHDR->e_lfanew);
	if (pNTHDR->OptionalHeader.NumberOfRvaAndSizes < IMAGE_DIRECTORY_ENTRY_EXPORT + 1)
		return FALSE;
	PIMAGE_EXPORT_DIRECTORY pExpDIR = (PIMAGE_EXPORT_DIRECTORY)
		((BYTE*)pDOSHDR
			+ pNTHDR->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
	DWORD dwFunctions = pExpDIR->NumberOfFunctions;
	DWORD* ptrAddrFunc = (DWORD*)((BYTE*)pDOSHDR + pExpDIR->AddressOfFunctions);
	DWORD i = 0;

	//get index by address
	for (i = 0; i < dwFunctions; i++)
	{
		if (ptrAPIObfuscated && ((DWORD)pDOSHDR + ptrAddrFunc[i]) == ptrAPIObfuscated)
			break;
		if (!ptrAPIObfuscated && ((DWORD)pDOSHDR + ptrAddrFunc[i]) == *(DWORD*)ptrAPI)
			break;
	}

	//not match
	if (i == dwFunctions)
		return FALSE;

	//get name and ordinal
	DWORD dwNames = pExpDIR->NumberOfNames;
	DWORD* pNames = (DWORD*)((BYTE*)pDOSHDR + pExpDIR->AddressOfNames);
	WORD* pNameOrd = (WORD*)((BYTE*)pDOSHDR + pExpDIR->AddressOfNameOrdinals);
	DWORD j = 0;
	char* pszName = NULL;
	SIZE_T nLen = 0;
	//myprintf("hhhhh\n");
	for (j = 0; j < dwNames; j++)
	{
		if (pNameOrd[j] == i)
		{
			pszName = (char*)pDOSHDR + pNames[j];
			nLen = strlen(pszName);
			/*myprintf("%X\t%04X\t%s\n",
				*(DWORD *)ptrAPI,
				j,
				pszName
			);*/

			//Save information
			IAT_Import_Information iat_found = { 0 };
			iat_found.IATAddress = ptrAPI;
			strcpy(iat_found.IATFunctionName, pszName);
			strcpy(iat_found.IATModuleName, iat_module_info->DllName);
			listOfIATImports.push_back(iat_found);

			//lazy quickfix lol.
			IAT_TO_IMPORT[pszName] = TRUE;

			//Still has IAT IMPORTS it didn't finish finding.
			if (IAT_TO_IMPORT.end() != find_if(IAT_TO_IMPORT.begin(), IAT_TO_IMPORT.end(), [](const std::unordered_map<std::string, BOOL>::value_type& iatIsFound)
				{ return iatIsFound.second == FALSE; }))
				return FALSE; //still has a some unfound IAT Imports, keep searching.
			else
				return TRUE; //found all can quit searching now.

			/*
			if(ptrAPIObfuscated)
				myprintf("Added Obfuscated %X %X, %s -> %s\n", ptrAPI, ptrAPIObfuscated, iat_module_info->DllName, pszName);
			else
				myprintf("Added %X %X, %s -> %s\n", ptrAPI, *(DWORD*)ptrAPI, iat_module_info->DllName, pszName);
			*/
		}
	}
	return FALSE;
}

/************************************************************************/
/*
Function : rebuild Import Info according to IAT
Params   : ptrIAT point to the page where IAT in
ppBuf [IN/OUT] is the memory space for the exe, may be updated
dwImageSize is the exe's image size                                                                  */
/************************************************************************/
void FixImport(DWORD dwPID, DWORD ptrIAT, DWORD ptrIATEnd, DWORD dwImageSize)
{
	if (gs_ModuleList.size() == 0) {
		//myprintf("No Modules loaded, can't fix anything\n");
		return;
	}

	//now verify every DWORD item is a valid FuncPtr with some dll.
	//we need to snapshot the process.
	std::list<IAT_Module_Info>::iterator it;
	IAT_Module_Info iat_module_info;
	//myprintf("ptrIAT = %X ptrIATEnd = %X\n", ptrIAT, ptrIATEnd);

	DWORD ptrIndex = ptrIAT;
	DWORD dwModBase = NULL;  //利用局部性原理，减少比较
	DWORD dwModSize = NULL;
	DWORD dwModHit = NULL;

	DWORD test = 0;

	while (TRUE)
	{
		//thz should always continue, even if BadPtr or invalid funcptr
		//myprintf("ptrIndex = %X\n", ptrIndex);
		if (ptrIndex <= ptrIATEnd
			&& (IsBadReadPtr((const void*)ptrIndex, sizeof(DWORD))
				|| IsBadReadPtr((const void*)*(DWORD*)ptrIndex, sizeof(DWORD))))
		{
			ptrIndex += sizeof(DWORD);
			continue;
		}

		//now we may end, be careful
		if (ptrIndex > ptrIATEnd
			&& (IsBadReadPtr((const void*)ptrIndex, sizeof(DWORD)) || *(DWORD*)ptrIndex == NULL)
			&& (IsBadReadPtr((const void*)(ptrIndex + sizeof(DWORD)), sizeof(DWORD)) || *(DWORD*)(ptrIndex + sizeof(DWORD)) == NULL))
		{
			break;
		}

		if (ptrIndex > ptrIATEnd
			&& (IsBadReadPtr((const void*)ptrIndex, sizeof(DWORD)) || IsBadReadPtr((const void*)*(DWORD*)ptrIndex, sizeof(DWORD))))
		{
			ptrIndex += sizeof(DWORD);
			continue;
		}

		//////////////////////////////////////////////////////////////////////////
		//whether in a module range
		dwModHit = NULL;

		//局部性原理，减少遍历
		if (*(DWORD*)ptrIndex >= dwModBase
			&& *(DWORD*)ptrIndex < dwModBase + dwModSize)
		{
			dwModHit = dwModBase;
		}

		//have to loop every module
		if (dwModHit == NULL)
		{
			for (it = gs_ModuleList.begin(); it != gs_ModuleList.end(); it++)
			{
				iat_module_info = *it;
				dwModBase = (DWORD)iat_module_info.ImageBase;
				dwModSize = (DWORD)iat_module_info.ImageSize;

				if (*(DWORD*)ptrIndex >= dwModBase
					&& *(DWORD*)ptrIndex < dwModBase + dwModSize)
				{
					//myprintf("ptrIndex %X %X, Mod: %X, Size: %X\n", *(DWORD *)ptrIndex, ptrIndex, dwModBase, dwModSize);
					//myprintf("Module: %s\n", iat_module_info.DllName);
					break;
				}
				memset(&iat_module_info, 0, sizeof(IAT_Module_Info));
			}//end for(
		}//end if(NULL == 

		if (iat_module_info.ImageBase == 0 && iat_module_info.ImageSize == 0) {
			bool passDone = false;
			bool ptrIndexInc = false;
			bool Found = false;
			IAT_Module_Info iat_module_info_temp;

			DWORD deObfuscatedAddress = *(DWORD*)ptrIndex;
		retryPass:
			//myprintf("Check = %X %X %X\n", deObfuscatedAddress, (BYTE)deObfuscatedAddress, *(BYTE*)deObfuscatedAddress);

			for (it = gs_ModuleList.begin(); it != gs_ModuleList.end(); it++)
			{
				iat_module_info_temp = *it;
				dwModBase = (DWORD)iat_module_info_temp.ImageBase;
				dwModSize = (DWORD)iat_module_info_temp.ImageSize;

				if (deObfuscatedAddress >= dwModBase
					&& deObfuscatedAddress < dwModBase + dwModSize)
				{
					//myprintf("ptrIndex %X %X, Mod: %X, Size: %X\n", deObfuscatedAddress, ptrIndex, dwModBase, dwModSize);
					//myprintf("Module: %s\n", iat_module_info.DllName);
					Found = true;
					break;
				}
			}

			if (Found) {
				//myprintf("Found Check = %X\n", deObfuscatedAddress);
				if (GetAPIInfo(ptrIndex, &iat_module_info_temp, deObfuscatedAddress)) return;
				ptrIndex += sizeof(DWORD);
				continue;
			}
			else if (!passDone) {
				passDone = true;
				if (!IsBadReadPtr((const void*)deObfuscatedAddress, sizeof(DWORD)) && *(BYTE*)deObfuscatedAddress == 0xE9) //JMP relative
					deObfuscatedAddress = (*(DWORD*)(deObfuscatedAddress + 1)) + deObfuscatedAddress + 5;
				else if (!IsBadReadPtr((const void*)deObfuscatedAddress, sizeof(DWORD)) && *(BYTE*)deObfuscatedAddress == 0x68 && *(BYTE*)(deObfuscatedAddress + 5) == 0xC3) { //PUSH
					//myprintf("PUSH = %X %X +5[%X]\n", deObfuscatedAddress, *(DWORD*)(deObfuscatedAddress + 1), *(BYTE*)(deObfuscatedAddress + 5));
					deObfuscatedAddress = *(DWORD*)(deObfuscatedAddress + 1);
				}
				else if (!IsBadReadPtr((const void*)deObfuscatedAddress, sizeof(DWORD)) && *(BYTE*)deObfuscatedAddress == 0xA1 && *(BYTE*)(deObfuscatedAddress + 5) == 0xC3) { //A1 MOV EAX, [XXXXXX]
					//myprintf("A1 = %X %X +5[%X]\n", deObfuscatedAddress, *(DWORD*)(deObfuscatedAddress + 1), *(BYTE*)(deObfuscatedAddress + 5));
					deObfuscatedAddress = *(DWORD*)(deObfuscatedAddress + 1);
				}
				else if (!IsBadReadPtr((const void*)deObfuscatedAddress, sizeof(DWORD)) && *(BYTE*)deObfuscatedAddress == 0xFF && *(BYTE*)(deObfuscatedAddress + 1) == 0x35 && *(BYTE*)(deObfuscatedAddress + 6) == 0x58) { //push [XXXXXX]
					//myprintf("PUSH2 = %X %X\n", deObfuscatedAddress, *(DWORD*)(deObfuscatedAddress + 2));
					deObfuscatedAddress = *(DWORD*)(deObfuscatedAddress + 2);
				}
				else if (!ptrIndexInc && (BYTE)deObfuscatedAddress == 0xC8) { //enter (invalid opcode)
					//myprintf("invalid 0xC8 = %X %X %X\n", ptrIndex, deObfuscatedAddress, (DWORD*)deObfuscatedAddress);
					if (!IsBadReadPtr((const void*)ptrIndex, sizeof(DWORD))) {
						int inc = insn_len((void*)ptrIndex);
						deObfuscatedAddress += *(DWORD*)(ptrIndex + insn_len((void*)ptrIndex));
						ptrIndexInc = true;
						//myprintf("invalid 0xC8 = %X %X %X\n", ptrIndex, deObfuscatedAddress, (DWORD*)deObfuscatedAddress);
						if (inc > 0)
							passDone = false;
					}
					else {
						ptrIndex += sizeof(DWORD);
						continue;
					}
				}

				goto retryPass;
			}

			//myprintf("not found import :(\n");
			ptrIndex += sizeof(DWORD);
			continue;
		}

		//now *ptrIndex in dwModBase
		//now retrieve API info (Hint, name) from the module's export
		//myprintf("ptrIndex %X %X, Mod: %X, Size: %X\n", *(DWORD *)ptrIndex, ptrIndex, dwModBase, dwModSize);
		if (GetAPIInfo(ptrIndex, &iat_module_info)) return;
		ptrIndex += sizeof(DWORD);
	}
}

/************************************************************************/
/*
Function : Get AddressOfEntryPoint  (or Original Entry Point)
Params   : lpAddr is the Base where the exe mapped into
Return   : OEP (RVA)             */
/************************************************************************/
DWORD GetOEP(LPVOID lpAddr)
{
	PIMAGE_DOS_HEADER pDOSHDR = (PIMAGE_DOS_HEADER)lpAddr;
	PIMAGE_NT_HEADERS pNTHDR = (PIMAGE_NT_HEADERS)((unsigned char*)pDOSHDR + pDOSHDR->e_lfanew);
	return pNTHDR->OptionalHeader.AddressOfEntryPoint;
}

/************************************************************************/
/*
Function : Retrieve a process's Import Info only by IAT
Param    : lpAddr is the address the exe mapped into (within our space)
ptrIATEnd [out] used to receive the 1st IAT we found (FF25 XXXX, FF15YYYY)
Return   : the beginning of the page where IAT in
Search for FF25 XXXX,  or FF15 yyyy
HelloWorld.exe
004001E0 > .  EA07D577      DD USER32.MessageBoxA
004001E4      00000000      DD 00000000
004001E8 >/$  6A 00         PUSH 0                                   ; /Style = MB_OK|MB_APPLMODAL
004001EA  |.  6A 00         PUSH 0                                   ; |Title = NULL
004001EC  |.  6A 00         PUSH 0                                   ; |Text = NULL
004001EE  |.  6A 00         PUSH 0                                   ; |hOwner = NULL
004001F0  |.  E8 01000000   CALL <JMP.&USER32.MessageBoxA>           ; \MessageBoxA
004001F5  \.  C3            RETN
004001F6   $- FF25 E0014000 JMP DWORD PTR DS:[<&USER32.MessageBoxA>] ;  USER32.MessageBoxA
Notepad.exe
0100740B   .  FF15 38130001      CALL DWORD PTR DS:[<&msvcrt.__set_app_ty>;  msvcrt.__set_app_type
MSPaint.exe
1000CA65    8B35 58D10110   MOV ESI,DWORD PTR DS:[<&KERNEL32.LCMapSt>; kernel32.LCMapStringW
*/
/************************************************************************/

/*
Need to check all of these
– 8B0D MOV ECX,[ADDRESS]
– 8B15 MOV EDX,[ADDRESS]
– 8B1D MOV EBX,[ADDRESS]
– 8B25 MOV ESP,[ADDRESS]
– 8B2D MOV EBP,[ADDRESS]
– 8B35 MOV ESI,[ADDRESS]
– 8B3D MOV EDI,[ADDRESS]
– A1 MOV EAX,[ADDRESS]
- FF15 CALL [ADDRESS]
– FF25 JMP [ADDRESS]
– FF35 PUSH [ADDRESS]
*/

DWORD SearchIAT(LPVOID lpAddr, DWORD dwImageSize, DWORD pImageBase, DWORD dwMaxIATImageSize, DWORD* ptrIATEnd)
{
	DWORD pImageSectionStart = 0;
	DWORD instruction_length;
	DWORD* ptrFuncAddr = NULL;     //like xxx in JMP DWORD PTR DS:[XXXX]
	DWORD ptrFuncAddrHighest = NULL;
	DWORD dwOEP = NULL;
	BYTE* pCode = NULL;
	DWORD i = NULL;
	WORD  wJMP = 0x25FF;
	WORD  wCALL = 0x15FF;

	__try {
		dwOEP = GetOEP(lpAddr);
		i = dwOEP;
		pCode = (BYTE*)((BYTE*)lpAddr + dwOEP);

		// get the location of the module's IMAGE_NT_HEADERS structure
		IMAGE_NT_HEADERS* pNtHdr = ImageNtHeader(lpAddr);
		// section table immediately follows the IMAGE_NT_HEADERS
		IMAGE_SECTION_HEADER* pSectionHdr = (IMAGE_SECTION_HEADER*)(pNtHdr + 1);

		bool got = false;
		for (int scn = 0; scn < pNtHdr->FileHeader.NumberOfSections; ++scn)
		{
			char* name = (char*)pSectionHdr->Name;
			DWORD SectionStart = (DWORD)lpAddr + pSectionHdr->VirtualAddress;
			DWORD SectionEnd = (DWORD)lpAddr + pSectionHdr->VirtualAddress + pSectionHdr->Misc.VirtualSize - 1;

			if (got) {
				pImageSectionStart = SectionStart;
				break;
			}

			if (SectionStart == pImageBase + dwOEP && SectionEnd < dwImageSize) {
				got = true;
				//next one is imports.
				++pSectionHdr;
				continue;
			}
			++pSectionHdr;
		}

		if (!pImageSectionStart)
			pImageSectionStart = dwImageSize;

		//myprintf("Found OEP at %X, ImageBase = %X\nImageSize = %X ImageSectionStart = %X\n", dwOEP, pImageBase, dwImageSize, pImageSectionStart);

		//search for FF 25 XXXX, FF 15 YYYY from OEP, had better use Disasm engine but we just do it simply
		while (i < pImageSectionStart)
		{
			if (!IsBadReadPtr((const void*)pCode, sizeof(WORD)) &&
				(memcmp(pCode, &wJMP, sizeof(WORD)) && memcmp(pCode, &wCALL, sizeof(WORD))))
			{
				instruction_length = insn_len(pCode);
				pCode += instruction_length;
				i += instruction_length;
				continue;
			}

			//check illegal, *ptrFuncAddr > pImageBase  && *ptrFuncAddr <= pImageBase + dwImageSize
			ptrFuncAddr = (DWORD*)(pCode + sizeof(WORD));

			if ((IsBadReadPtr((const void*)ptrFuncAddr, sizeof(DWORD)) || IsBadReadPtr((const void*)*(DWORD*)ptrFuncAddr, sizeof(DWORD)))
				|| *ptrFuncAddr < (DWORD)pImageBase || *ptrFuncAddr >= (DWORD)pImageBase + dwImageSize)
			{
				instruction_length = insn_len(pCode);
				pCode += instruction_length;
				i += instruction_length;
				continue;
			}

			//Exit Bad Area
			if (IsBadReadPtr((const void*)ptrFuncAddr, sizeof(DWORD)) || IsBadReadPtr((const void*)*(DWORD*)ptrFuncAddr, sizeof(DWORD)))
				break;

			//need to fix relocation
			if (!IsBadWritePtr((LPVOID)ptrFuncAddr, sizeof(DWORD))) {
				if (*(DWORD*)ptrFuncAddr != (DWORD)lpAddr + *(DWORD*)ptrFuncAddr - (DWORD)pImageBase)
					*(DWORD*)ptrFuncAddr = (DWORD)lpAddr + *(DWORD*)ptrFuncAddr - (DWORD)pImageBase;
			}

			//now found one item that may belongs to IAT
			ptrFuncAddr = (DWORD*)*ptrFuncAddr;

			if ((DWORD)ptrFuncAddr > ptrFuncAddrHighest) {
				ptrFuncAddrHighest = (DWORD)ptrFuncAddr;
				//myprintf("highest = %X\n", ptrFuncAddrHighest);
			}

			//recheck illegal, 
			//for system dlls, what about user dlls? well, whatever, there must be system dlls
			//what if we found IAT for system dlls, so we found the user dlls.
			//What if the IAT tables are not continous????????
			if ((IsBadReadPtr((const void*)ptrFuncAddr, sizeof(DWORD)) || IsBadReadPtr((const void*)*(DWORD*)ptrFuncAddr, sizeof(DWORD))) || *ptrFuncAddr < dwMaxIATImageSize)
			{
				instruction_length = insn_len(pCode);
				pCode += instruction_length;
				i += instruction_length;
				continue;
			}
			break;
		}
		//now it seems ptrFuncAddr points some item in IAT, 
		//make ptrFuncAddr point to the beginning of the page
		//we use 0xFFFEFFFF, because ptrFuncAddr is the memory addr we allocated, not by loadlibrary
		*ptrIATEnd = (DWORD)ptrFuncAddrHighest;
		ptrFuncAddr = (DWORD*)(((DWORD)ptrFuncAddr & 0xFFFFF000) + ((DWORD)lpAddr & 0x0FFF));
	}
	__except (1) {
		return pImageSectionStart;
	}


	//quick fix.
	if ((DWORD)ptrFuncAddr > pImageSectionStart)
		return pImageSectionStart;

	return (DWORD)ptrFuncAddr;

	//return NULL;
}

unsigned long Get_Import_Address(char* DLL, char* Library, char* Import, int ordinal = -1)
{
	HMODULE mhLoadedDLL = NULL;
	do
	{
		if (!DLL) {
			//mhLoadedDLL = GetPeb(GetCurrentProcess());

#ifdef _M_X64
			PEB* peb = (PEB*)__readgsqword(0x60);
#else
			PEB* peb = (PEB*)__readfsdword(0x30);
#endif

			mhLoadedDLL = (HMODULE)peb->ImageBaseAddress;
		}
		else
			mhLoadedDLL = GetModuleHandleA(DLL);
		Sleep(100);
	} while (!mhLoadedDLL);

	MODULEINFO modinfo;
	GetModuleInformation(GetCurrentProcess(), mhLoadedDLL, &modinfo, sizeof(MODULEINFO));
	DWORD ModuleSize = (unsigned long)modinfo.SizeOfImage;

	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)mhLoadedDLL;
	PIMAGE_NT_HEADERS NtHeader;
	PIMAGE_IMPORT_DESCRIPTOR ImportDescriptor;
	UINT Index = 0;


	NtHeader = (PIMAGE_NT_HEADERS)(((PBYTE)DosHeader) + DosHeader->e_lfanew);
	if (NtHeader->Signature != IMAGE_NT_SIGNATURE)
		return 0;

	ImportDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)(((PBYTE)DosHeader) + NtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);

	if (mhLoadedDLL) {
		ULONG Sz;
		ImportDescriptor = (PIMAGE_IMPORT_DESCRIPTOR)ImageDirectoryEntryToDataEx(mhLoadedDLL, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &Sz, nullptr);
	}

	//
	// Iterate over import descriptors/DLLs.
	//
	for (Index = 0; (ImportDescriptor[Index].Characteristics != 0 || ImportDescriptor[Index].Name); Index++) {
		PSTR dllName = (PSTR)(((PBYTE)DosHeader) + ImportDescriptor[Index].Name);

		if (!IsBadStringPtrA(dllName, MAX_PATH) && _strcmpi(dllName, Library) == 0) {
			// This the DLL we are after.
			PIMAGE_THUNK_DATA Thunk;
			PIMAGE_THUNK_DATA OrigThunk;

			Thunk = (PIMAGE_THUNK_DATA)(((PBYTE)DosHeader) + ImportDescriptor[Index].FirstThunk);
			OrigThunk = (PIMAGE_THUNK_DATA)(((PBYTE)DosHeader) + ImportDescriptor[Index].OriginalFirstThunk);

			//Reset
			Thunk = (PIMAGE_THUNK_DATA)(((PBYTE)DosHeader) + ImportDescriptor[Index].FirstThunk);
			OrigThunk = (PIMAGE_THUNK_DATA)(((PBYTE)DosHeader) + ImportDescriptor[Index].OriginalFirstThunk);

			for (; OrigThunk->u1.Function != NULL; OrigThunk++, Thunk++)
			{
				if (ordinal != -1) {
					if ((OrigThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG) && IMAGE_ORDINAL(OrigThunk->u1.Ordinal) == ordinal) //send ordinal
						return (DWORD)Thunk; //Address of import returns.
				}

				if (OrigThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG) { // Ordinal import - we can handle named imports only, so skip it.
					continue;
				}

				PIMAGE_IMPORT_BY_NAME importt = (PIMAGE_IMPORT_BY_NAME)(((PBYTE)DosHeader) + OrigThunk->u1.AddressOfData);

				if (!IsBadStringPtrA(importt->Name, MAX_PATH) && _strcmpi(Import, (char*)importt->Name) == 0) {
					return (DWORD)Thunk; //Address of import returns.
				}
			}
			//First get all modules loaded, so you can find the maximum ImageBase+ImageSize for IAT Max Size calculation.
			if (gs_ModuleList.size() == 0) {
				BOOL bRet = SnapShotModules((DWORD)GetCurrentProcess());
				if (!bRet)
				{
					//myprintf("Failed to get Modules\n");
					return 0;
				}
			}
			DWORD dwMaxIATImageSize = 0x70000000;
			if (gs_ModuleList.size() > 0) {
				auto max_it = std::max_element(gs_ModuleList.begin(), gs_ModuleList.end(), [](const IAT_Module_Info& l, const IAT_Module_Info& h) {
					return l.ImageBase < h.ImageBase;
					});

				if (max_it->ImageBase > 0)
					dwMaxIATImageSize = (DWORD)max_it->ImageBase + max_it->ImageSize;

				//myprintf("Highest Imported DLL = %X %s\n", max_it->ImageBase, max_it->DllName);
			}

			//now we do more, retrieve the Page where IAT in
			DWORD ptrIATEnd = NULL;
			DWORD ptrIAT = SearchIAT(mhLoadedDLL, ModuleSize, NtHeader->OptionalHeader.ImageBase, dwMaxIATImageSize, &ptrIATEnd);
			//myprintf("Rebuilding IAT,Found IAT in page %X, IAT End %X\n", ptrIAT, ptrIATEnd);
			if (listOfIATImports.size() == 0)
				FixImport((DWORD)GetCurrentProcess(), ptrIAT, ptrIATEnd, ModuleSize);
			if (listOfIATImports.size() > 0) {
				auto match = std::find_if(listOfIATImports.cbegin(), listOfIATImports.cend(), [Library, Import](const IAT_Import_Information& s) {
					return _strcmpi(s.IATModuleName, Library) == 0 && _strcmpi(s.IATFunctionName, Import) == 0;
					});
				if (match != listOfIATImports.cend()) {
					//myprintf("Found IAT = %X, %s %s\n", match->IATAddress, match->IATModuleName, match->IATFunctionName);
					return match->IATAddress;
				}

				/*
				std::list<IAT_Import_Information>::iterator i;
				for (i = listOfIATImports.begin();
					i != listOfIATImports.end();
					i++)
				{
					myprintf("Module: %s Import: %s Address: %X\n", i->IATModuleName, i->IATFunctionName, i->IATAddress);
				}
				*/
			}
			else {
				//myprintf("Couldn't find module %s, import %s\n", Library, Import);
				return 0;
			}
		}
	}

	return 0;
}

void ShowDebugConsole()
{
	AllocConsole();
	SetConsoleOutputCP(CP_UTF8);
	SetConsoleCP(CP_UTF8);
	AttachConsole(GetCurrentProcessId());

	freopen("CONIN$", "r", stdin);
	freopen("CONOUT$", "w", stdout);
	freopen("CONOUT$", "w", stderr);

	std::ios::sync_with_stdio(true);

	char charConsoleName[128];
	sprintf(charConsoleName, _XOR_("Debug Console | PID: %08X (%d)"), GetCurrentProcessId(), GetCurrentProcessId());
	SetConsoleTitleA(charConsoleName);
}

const char* WINAPI f_BugTrapBitch2(UINT SDKVersion)
{
	return _XOR_("Fuck off bitch");
}


void WINAPIV DebugOut(const char* fmt, ...) {
	char s[1025];
	va_list args;
	va_start(args, fmt);
	wvsprintfA(s, fmt, args);
	va_end(args);
	OutputDebugStringA(s);
}

// NtCreateFile prototype
typedef NTSTATUS(NTAPI* NtCreateFile_t)(
	PHANDLE            FileHandle,
	ACCESS_MASK        DesiredAccess,
	POBJECT_ATTRIBUTES ObjectAttributes,
	PIO_STATUS_BLOCK   IoStatusBlock,
	PLARGE_INTEGER     AllocationSize,
	ULONG              FileAttributes,
	ULONG              ShareAccess,
	ULONG              CreateDisposition,
	ULONG              CreateOptions,
	PVOID              EaBuffer,
	ULONG              EaLength
	);

// NtWriteFile prototype
typedef NTSTATUS(NTAPI* NtWriteFile_t)(
	HANDLE FileHandle,
	HANDLE Event,
	PVOID ApcRoutine,
	PVOID ApcContext,
	PIO_STATUS_BLOCK IoStatusBlock,
	PVOID Buffer,
	ULONG Length,
	PLARGE_INTEGER ByteOffset,
	PULONG Key
	);

bool NtWriteFile(const std::string& filePath, const void* buffer, ULONG size)
{
	HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
	if (!ntdll) return false;

	auto NtCreateFile = (NtCreateFile_t)GetProcAddress(ntdll, "NtCreateFile");
	auto NtWriteFile = (NtWriteFile_t)GetProcAddress(ntdll, "NtWriteFile");

	if (!NtCreateFile || !NtWriteFile) return false;

	std::wstring wFilePath = CharToWString(filePath.c_str());
	std::wstring ntPath = L"\\??\\" + wFilePath; // NT path

	UNICODE_STRING ustr;
	RtlInitUnicodeString(&ustr, (PWSTR)ntPath.c_str());


	OBJECT_ATTRIBUTES oa;
	InitializeObjectAttributes(&oa, &ustr, OBJ_CASE_INSENSITIVE, NULL, NULL);

	IO_STATUS_BLOCK iosb;
	HANDLE hFile = NULL;

	NTSTATUS status = NtCreateFile(
		&hFile,
		FILE_GENERIC_WRITE | SYNCHRONIZE,
		&oa,
		&iosb,
		NULL,
		FILE_ATTRIBUTE_NORMAL,
		FILE_SHARE_READ,
		FILE_OVERWRITE_IF,
		FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
		NULL,
		0
	);

	if (status < 0) {
		OutputDebugStringFormatA("NtCreateFile failed: 0x%X", status);
		return false;
	}

	status = NtWriteFile(
		hFile,
		NULL,
		NULL,
		NULL,
		&iosb,
		(PVOID)buffer,
		size,
		NULL,
		NULL
	);

	CloseHandle(hFile);

	if (status < 0) {
		OutputDebugStringFormatA("NtWriteFile failed: 0x%X", status);
		return false;
	}

	return true;
}

void CreateUserProcessAndIATTableInject(const char* filePath, const char* commandLine) {
	// Path to the image file from which the process will be created
	UNICODE_STRING NtImagePath, CommandLine, ImagePath;

	std::wstring wFilePath = CharToWString(filePath);
	std::wstring ntPath = L"\\??\\" + wFilePath; // NT path
	std::wstring cmdLine = CharToWString(commandLine); // FixCommandLine(CharToWString(commandLine)); // full command line

	// Initialize UNICODE_STRING structures
	RtlInitUnicodeString(&ImagePath, (PWSTR)wFilePath.c_str());
	RtlInitUnicodeString(&NtImagePath, (PWSTR)ntPath.c_str());
	RtlInitUnicodeString(&CommandLine, (PWSTR)cmdLine.c_str());

	// Create the process parameters
	PRTL_USER_PROCESS_PARAMETERS ProcessParameters = NULL;
	PRTL_USER_PROCESS_PARAMETERS OwnParameters = NtCurrentPeb()->ProcessParameters;

	NTSTATUS status = RtlCreateProcessParametersEx(&ProcessParameters, &ImagePath, NULL, NULL, &CommandLine, NULL, NULL, &OwnParameters->DesktopInfo, NULL, NULL, RTL_USER_PROCESS_PARAMETERS_NORMALIZED);

	if (status != 0) {
		OutputDebugStringFormat(_XOR_("RtlCreateProcessParametersEx failed: 0x%X"), status);
		return;
	}

	// Initialize the PS_CREATE_INFO structure
	PS_CREATE_INFO CreateInfo = { 0 };
	CreateInfo.Size = sizeof(PS_CREATE_INFO);
	CreateInfo.State = PsCreateInitialState;

	//Skip Image File Execution Options debugger
	CreateInfo.InitState.u1.InitFlags = PsSkipIFEODebugger;
	// Allow to Execute DllFile.
	CreateInfo.InitState.u1.s1.ProhibitedImageCharacteristics = IMAGE_FILE_DLL;
	CreateInfo.InitState.AdditionalFileAccess = FILE_READ_ATTRIBUTES | FILE_READ_DATA;

	OBJECT_ATTRIBUTES objAttr = { sizeof(OBJECT_ATTRIBUTES) };
	PPS_STD_HANDLE_INFO stdHandleInfo = (PPS_STD_HANDLE_INFO)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(PS_STD_HANDLE_INFO));
	PCLIENT_ID clientId = (PCLIENT_ID)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(PS_ATTRIBUTE));
	PSECTION_IMAGE_INFORMATION SecImgInfo = (PSECTION_IMAGE_INFORMATION)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SECTION_IMAGE_INFORMATION));
	PPS_ATTRIBUTE_LIST AttributeList = (PS_ATTRIBUTE_LIST*)RtlAllocateHeap(RtlProcessHeap(), HEAP_ZERO_MEMORY, sizeof(PS_ATTRIBUTE_LIST));

	// Create necessary attributes
	AttributeList->TotalLength = sizeof(PS_ATTRIBUTE_LIST);
	AttributeList->Attributes[0].Attribute = PS_ATTRIBUTE_CLIENT_ID;
	AttributeList->Attributes[0].Size = sizeof(CLIENT_ID);
	AttributeList->Attributes[0].ValuePtr = clientId;

	AttributeList->Attributes[1].Attribute = PS_ATTRIBUTE_IMAGE_INFO;
	AttributeList->Attributes[1].Size = sizeof(SECTION_IMAGE_INFORMATION);
	AttributeList->Attributes[1].ValuePtr = SecImgInfo;

	AttributeList->Attributes[2].Attribute = PS_ATTRIBUTE_IMAGE_NAME;
	AttributeList->Attributes[2].Size = NtImagePath.Length;
	AttributeList->Attributes[2].ValuePtr = NtImagePath.Buffer;

	AttributeList->Attributes[3].Attribute = PS_ATTRIBUTE_STD_HANDLE_INFO;
	AttributeList->Attributes[3].Size = sizeof(PS_STD_HANDLE_INFO);
	AttributeList->Attributes[3].ValuePtr = stdHandleInfo;

	DWORD64 policy = PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_OFF;//PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON;

	// Add process mitigation attribute
	AttributeList->Attributes[4].Attribute = PS_ATTRIBUTE_MITIGATION_OPTIONS;
	AttributeList->Attributes[4].Size = sizeof(DWORD64);
	AttributeList->Attributes[4].ValuePtr = &policy;

	// Spoof Parent Process Id as explorer.exe
	//DWORD trayPID;
	//HWND trayWnd = FindWindowW(_XOR_W(L"Shell_TrayWnd"), NULL);
	//GetWindowThreadProcessId(trayWnd, &trayPID);
	//HANDLE hParent = OpenProcess(PROCESS_ALL_ACCESS, false, trayPID);

	//DWORD currentPID = GetCurrentProcessId();
	//HANDLE hParent = OpenProcess(PROCESS_CREATE_PROCESS, FALSE, currentPID);

	HANDLE hParent = NULL;
	if (!DuplicateHandle(
		GetCurrentProcess(),   // source process
		GetCurrentProcess(),   // source handle (pseudo-handle works)
		GetCurrentProcess(),   // target process
		&hParent,          // out handle
		PROCESS_CREATE_PROCESS,// desired access
		FALSE,                 // not inheritable
		0                      // options
	))
	{
		OutputDebugStringA("DuplicateHandle failed");
	}

	if (hParent)
	{
		OutputDebugStringFormat("Parent [%d][%d]", GetCurrentProcessId(), hParent);
		AttributeList->Attributes[5].Attribute = PS_ATTRIBUTE_PARENT_PROCESS;
		AttributeList->Attributes[5].Size = sizeof(HANDLE);
		AttributeList->Attributes[5].ValuePtr = hParent;
	}
	else
	{
		AttributeList->TotalLength -= sizeof(PS_ATTRIBUTE);
	}

	HANDLE hElevatedToken = NULL;
	// Open current process token as an example, then duplicate to get a primary token
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, &hElevatedToken))
	{
		OutputDebugStringA("OpenProcessToken failed\n");
		AttributeList->TotalLength -= sizeof(PS_ATTRIBUTE);
	}
	else {
		HANDLE hPrimaryToken = NULL;
		if (!DuplicateTokenEx(
			hElevatedToken,
			TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
			NULL,
			SecurityImpersonation,
			TokenPrimary,
			&hPrimaryToken))
		{
			OutputDebugStringA("DuplicateTokenEx failed\n");
			CloseHandle(hElevatedToken);
			AttributeList->TotalLength -= sizeof(PS_ATTRIBUTE);
		}
		else {
			OutputDebugStringFormat("Token [%d]", (ULONG_PTR)hPrimaryToken);
			AttributeList->Attributes[6].Attribute = PS_ATTRIBUTE_TOKEN;
			AttributeList->Attributes[6].Size = sizeof(HANDLE);
			AttributeList->Attributes[6].ValuePtr = hPrimaryToken;
		}
	}

	// Create the process
	HANDLE hProcess = NULL, hThread = NULL;
	status = NtCreateUserProcess(&hProcess, &hThread, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, &objAttr, &objAttr, CREATE_SUSPENDED, THREAD_CREATE_FLAGS_CREATE_SUSPENDED, ProcessParameters, &CreateInfo, AttributeList);

	if (status != 0) {
		OutputDebugStringFormat(_XOR_("NtCreateUserProcess failed: 0x%X"), status);
		return;
	}

	OutputDebugStringFormat(_XOR_("Process Created Id: %d"), GetProcessId(hProcess));

	// Create Remote Thread dll injection.
	if (GetProcessId(hProcess) > 0) {
		/*
		DWORD dwProcessId = GetProcessId(hProcess);

		if (dwProcessId <= NULL)
			return;

		//Drop the DLL.
		char path[MAX_PATH];
		if (!GetSystemWow64Directory(path, MAX_PATH))
			GetSystemDirectory(path, MAX_PATH);

		//Drop the DLL 2.
		CHAR szDllPath[MAX_PATH * 2] = {};
		char szDllPathFull[MAX_PATH];

		strcpy(szDllPath, UniqueRandomString(14).c_str());
		strcat(szDllPath, _XOR_(".dll"));
		sprintf(szDllPathFull, _XOR_("%s\\%s"), path, szDllPath);


		// Open target process
		HANDLE hProcess = OpenProcess(
			PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
			FALSE, dwProcessId
		);

		DebugOut("Open Process: [%X]", hProcess);

		if (!hProcess) return;

		// Get LoadLibraryA address
		LPVOID loadLibraryAddr = (LPVOID)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
		DebugOut("LoadLibrary: [%X]", loadLibraryAddr);
		if (!loadLibraryAddr) {
			CloseHandle(hProcess);
			return;
		}

		// Allocate memory in target process
		LPVOID remoteMem = VirtualAllocEx(hProcess, NULL, strlen(szDllPathFull) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

		DebugOut("VirtualAllocEx: [%X]", remoteMem);
		if (!remoteMem) {
			CloseHandle(hProcess);
			return;
		}

		// Write DLL path to target process memory
		if (!WriteProcessMemory(hProcess, remoteMem, szDllPathFull, strlen(szDllPathFull) + 1, NULL)) {
			DebugOut("Failed to WriteProcessMemory: [%X]", hProcess);
			VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
			CloseHandle(hProcess);
			return;
		}

		// Create remote thread to load DLL
		HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryAddr, remoteMem, 0, NULL);
		DebugOut("CreateRemoteThread: [%X]", hThread);
		if (!hThread) {
			DebugOut("Failed to CreateRemoteThread: [%X]", hThread);
			VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
			CloseHandle(hProcess);
			return;
		}

		WaitForSingleObject(hThread, INFINITE);
		CloseHandle(hThread);
		VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		DebugOut("Finish Remote Dll Injection");
		*/

		ModifyIATTableToLoadDll(GetProcessId(hProcess)); // Modify IAT table
	}

	// Resume the main thread
	DWORD suspendCount = ResumeThread(hThread);
	if (suspendCount == (DWORD)-1) {
		OutputDebugStringFormat(_XOR_("Failed to resume thread, error: %d"), GetLastError());
	}

	// Clean up
	if (hParent) CloseHandle(hParent);
	if (hThread) CloseHandle(hThread);
	if (hElevatedToken) CloseHandle(hElevatedToken);

	RtlFreeHeap(RtlProcessHeap(), 0, AttributeList);
	RtlFreeHeap(RtlProcessHeap(), 0, stdHandleInfo);
	RtlFreeHeap(RtlProcessHeap(), 0, clientId);
	RtlFreeHeap(RtlProcessHeap(), 0, SecImgInfo);
	RtlDestroyProcessParameters(ProcessParameters);
}

BOOL ModifyIATTableToLoadDll(DWORD dwProcessId)
{
	if (dwProcessId <= NULL)
		return FALSE;

	LPVOID lpBaseAddress = NULL;

	HANDLE hProcess = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, dwProcessId);
	if (NULL == hProcess)
		return FALSE;

	// Get Exe Base Address	
	NtQueryInformationProcessPtr My_NtQueryInformationProcess = (NtQueryInformationProcessPtr)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
	if (NULL == My_NtQueryInformationProcess)
		return FALSE;

	PEB _PEBStruct = {};
	SIZE_T dwRetSize = 0;
	PROCESS_BASIC_INFORMATION BasicInfo = {};
	HRESULT hRet = My_NtQueryInformationProcess(hProcess, ProcessBasicInformation, &BasicInfo, sizeof(BasicInfo), &dwRetSize);
	if (hRet < 0)
		return FALSE;

	if (!ReadProcessMemory(hProcess, (LPVOID)BasicInfo.PebBaseAddress, &_PEBStruct, sizeof(PEB), &dwRetSize) || dwRetSize != sizeof(PEB))
		return FALSE;

	lpBaseAddress = (LPVOID)_PEBStruct.ImageBaseAddress;

	BYTE* lpBuffer = new BYTE[1024 * 4];
	if (NULL == lpBuffer)
		return FALSE;
	memset(lpBuffer, 0, 1024 * 4);
	if (!ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, 1024 * 4, &dwRetSize) || dwRetSize != 1024 * 4)
		return FALSE;

	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)lpBuffer;
	PIMAGE_NT_HEADERS pNTHeader = (PIMAGE_NT_HEADERS)((ULONG_PTR)DosHeader + DosHeader->e_lfanew);
	if (NULL == pNTHeader)
		return FALSE;
	PIMAGE_DATA_DIRECTORY pDataDirectory = &(pNTHeader->OptionalHeader.DataDirectory[0]);
	if (NULL == pDataDirectory)
		return FALSE;

	PIMAGE_IMPORT_DESCRIPTOR pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(pDataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress + (LONG_PTR)lpBaseAddress);
	DWORD dwIATDESCSize = pDataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size + sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2;
	BYTE* lpIATDescriptor = new BYTE[dwIATDESCSize];
	memset(lpIATDescriptor, 0, dwIATDESCSize);
	if (!ReadProcessMemory(hProcess, pImportDesc, lpIATDescriptor, dwIATDESCSize, &dwRetSize) || dwRetSize != dwIATDESCSize)
		return FALSE;


	PIMAGE_IMPORT_DESCRIPTOR pImportDescTemp = (PIMAGE_IMPORT_DESCRIPTOR)lpIATDescriptor;
	for (int i = 0; pImportDescTemp->FirstThunk != NULL; i++, pImportDescTemp++)
	{
		DebugOut("Import Descriptor %d : %x\n", i, pImportDescTemp->Name);
	}
	memset(pImportDescTemp, 0, sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2);

	IATTableContent iatTableContent = {};
	iatTableContent.FirstThunk[0].u1.AddressOfData = offsetof(IATTableContent, ImportByName);
	iatTableContent.OriginalThunk[0].u1.AddressOfData = offsetof(IATTableContent, ImportByName);

	//Drop the DLL.
	char path[MAX_PATH];
	if (!GetSystemWow64DirectoryA(path, MAX_PATH))
		GetSystemDirectoryA(path, MAX_PATH);

	CHAR szDllPath[MAX_PATH * 2] = {};
	strcpy(szDllPath, UniqueRandomString(14).c_str());
	strcat(szDllPath, _XOR_(".dll"));

	char szDllPathFull[MAX_PATH];
	sprintf(szDllPathFull, _XOR_("%s\\%s"), path, szDllPath);

	HMODULE hModule = nullptr;
	GetModuleHandleEx(
		GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
		GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(LPCTSTR)&f_BugTrapBitch2,  // Any function inside the DLL
		&hModule
	);

	HRSRC myResource = ::FindResource(hModule, MAKEINTRESOURCE(IDR_RCDATA1), RT_RCDATA);
	unsigned int myResourceSize = ::SizeofResource(hModule, myResource);
	HGLOBAL myResourceData = ::LoadResource(hModule, myResource);
	void* pMyBinaryData = ::LockResource(myResourceData);

	//NtWriteFile(szDllPathFull, pMyBinaryData, myResourceSize);
	std::ofstream f(szDllPathFull, std::ios::out | std::ios::binary);
	f.write((char*)pMyBinaryData, myResourceSize);
	f.close();

	UnlockResource(myResourceData);
	FreeResource(myResourceData);

	StringCchCopyA(iatTableContent.szDllName, MAX_PATH, szDllPath);
	DebugOut("LoadDll: %s\n", szDllPath);
	DebugOut("LoadDllPath: %s\n", szDllPathFull);
	StringCchCopyA((char*)(iatTableContent.ImportByName.Name), 64, _XOR_("BugTrapBitch")); //DLL Export.

	LPVOID lpAllocAddr = (LPVOID)((((LONG_PTR)lpBaseAddress + pNTHeader->OptionalHeader.SizeOfImage) / 4096 + 1) * 4096);
	DWORD dwAllocSize = ((dwIATDESCSize + sizeof(IATTableContent)) / 4096 + 1) * 4096;
	LPVOID lpNewImport = VirtualAllocEx(hProcess, NULL, dwAllocSize, MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
	if (lpNewImport == NULL)
	{
		if (lpBuffer != NULL)
		{
			delete[] lpBuffer;
		}
		if (lpIATDescriptor != NULL)
		{
			delete[] lpIATDescriptor;
		}
		CloseHandle(hProcess);
		DebugOut("Failed to load dll");
		return FALSE;
	}

	pImportDescTemp->FirstThunk = (LONG_PTR)lpNewImport + dwIATDESCSize + offsetof(IATTableContent, FirstThunk) - (LONG_PTR)lpBaseAddress;
	pImportDescTemp->OriginalFirstThunk = (LONG_PTR)lpNewImport + dwIATDESCSize + offsetof(IATTableContent, OriginalThunk) - (LONG_PTR)lpBaseAddress;
	pImportDescTemp->Name = (LONG_PTR)lpNewImport + dwIATDESCSize + offsetof(IATTableContent, szDllName) - (LONG_PTR)lpBaseAddress;
	iatTableContent.FirstThunk[0].u1.AddressOfData = (LONG_PTR)lpNewImport + dwIATDESCSize + offsetof(IATTableContent, ImportByName) - (LONG_PTR)lpBaseAddress;
	iatTableContent.OriginalThunk[0].u1.AddressOfData = (LONG_PTR)lpNewImport + dwIATDESCSize + offsetof(IATTableContent, ImportByName) - (LONG_PTR)lpBaseAddress;

	WriteProcessMemory(hProcess, lpNewImport, lpIATDescriptor, dwIATDESCSize, &dwRetSize);
	WriteProcessMemory(hProcess, (BYTE*)lpNewImport + dwRetSize, &iatTableContent, sizeof(IATTableContent), &dwRetSize);

	//这里修改导入表的入口点
	DWORD dwOldProtect = 0;
	IMAGE_DATA_DIRECTORY DataDir = {};
	DataDir.VirtualAddress = (LONG_PTR)lpNewImport - (LONG_PTR)lpBaseAddress;
	DataDir.Size = dwIATDESCSize - sizeof(IMAGE_IMPORT_DESCRIPTOR);

	DWORD dwOffset = (BYTE*)pNTHeader - lpBuffer + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) + sizeof(IMAGE_DATA_DIRECTORY) * IMAGE_DIRECTORY_ENTRY_IMPORT;

	VirtualProtectEx(hProcess, (LPVOID)(dwOffset + (LONG_PTR)lpBaseAddress), 8, PAGE_READWRITE, &dwOldProtect);
	WriteProcessMemory(hProcess, (LPVOID)((LONG_PTR)lpBaseAddress + dwOffset), &DataDir, sizeof(IMAGE_DATA_DIRECTORY), &dwRetSize);
	VirtualProtectEx(hProcess, (LPVOID)(dwOffset + (LONG_PTR)lpBaseAddress), 8, dwOldProtect, &dwOldProtect);

	CloseHandle(hProcess);
	if (NULL != lpBuffer)
	{
		delete[] lpBuffer;
	}
	if (NULL != lpIATDescriptor)
	{
		delete[] lpIATDescriptor;
	}
	DebugOut("Dll loaded.");
	return TRUE;
}

typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(
	HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);

DWORD GetParentProcessId(HANDLE hProcess)
{
	PROCESS_BASIC_INFORMATION pbi;
	ULONG len = 0;
	auto NtQueryInformationProcess =
		(pNtQueryInformationProcess)GetProcAddress(
			GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");

	if (NtQueryInformationProcess &&
		NtQueryInformationProcess(hProcess, ProcessBasicInformation,
			&pbi, sizeof(pbi), &len) == 0)
	{
		return (DWORD)(ULONG_PTR)pbi.InheritedFromUniqueProcessId;
	}
	return 0;
}

uintptr_t GetRemoteModuleBase(DWORD dwProcessId, const char* exportName) {
	if (!dwProcessId || !exportName)
		return 0;

	HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, dwProcessId);
	if (!hProcess) return 0;

	MEMORY_BASIC_INFORMATION mbi{};
	uintptr_t addr = 0;
	uintptr_t maxAddr = (uintptr_t)0x7FFFFFFF; // scan up to 2GB for 32-bit

	while (addr < maxAddr) {
		if (VirtualQueryEx(hProcess, (LPCVOID)addr, &mbi, sizeof(mbi)) == 0)
			break;

		if ((mbi.State & MEM_COMMIT) && (mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_READWRITE | PAGE_READONLY))) {
			// Check for 'MZ' signature
			WORD mz = 0;
			if (ReadProcessMemory(hProcess, mbi.BaseAddress, &mz, sizeof(mz), nullptr) && mz == IMAGE_DOS_SIGNATURE) {
				IMAGE_DOS_HEADER dos{};
				if (ReadProcessMemory(hProcess, mbi.BaseAddress, &dos, sizeof(dos), nullptr)) {
					IMAGE_NT_HEADERS32 nt32{};
					if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + dos.e_lfanew, &nt32, sizeof(nt32), nullptr)) {
						if (nt32.Signature == IMAGE_NT_SIGNATURE) {
							uint32_t exportRva = nt32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
							if (exportRva) {
								IMAGE_EXPORT_DIRECTORY exp{};
								if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + exportRva, &exp, sizeof(exp), nullptr)) {
									if (exp.NumberOfNames > 0) {
										DWORD* nameRvas = new DWORD[exp.NumberOfNames];
										if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + exp.AddressOfNames, nameRvas, sizeof(DWORD) * exp.NumberOfNames, nullptr)) {
											for (DWORD i = 0; i < exp.NumberOfNames; i++) {
												char name[256] = {};
												if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + nameRvas[i], name, sizeof(name), nullptr)) {
													// Check for the specific export you want
													if (strcmp(name, exportName) == 0) {
														delete[] nameRvas;
														CloseHandle(hProcess);
														return (uintptr_t)mbi.BaseAddress; // base of ntdll.dll
													}
												}
											}
										}
										delete[] nameRvas;
									}
								}
							}
						}
					}
				}
			}
		}

		addr = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
	}

	CloseHandle(hProcess);
	return 0;
}

// Helper: read arbitrary data from remote process
template<typename T>
bool ReadRemote(HANDLE hProcess, uintptr_t remoteAddr, T& out) {
	SIZE_T read = 0;
	return ReadProcessMemory(hProcess, (LPCVOID)remoteAddr, &out, sizeof(T), &read) && read == sizeof(T);
}

// Helper: read an arbitrary sized blob
bool ReadRemoteBuffer(HANDLE hProcess, uintptr_t remoteAddr, void* buffer, SIZE_T size) {
	SIZE_T read = 0;
	return ReadProcessMemory(hProcess, (LPCVOID)remoteAddr, buffer, size, &read) && read == size;
}

// Helper: read an arbitrary sized blob
bool ReadRemoteBuffer(DWORD dwProcessId, uintptr_t remoteAddr, void* buffer, SIZE_T size) {
	SIZE_T read = 0;

	if (dwProcessId <= NULL)
		return 0;

	HANDLE hProcess = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, dwProcessId);
	if (NULL == hProcess)
		return 0;

	return ReadProcessMemory(hProcess, (LPCVOID)remoteAddr, buffer, size, &read) && read == size;
}

// Returns remote address of EAT entry (pointer) for 'function' exported by module at remoteBase.
// hProcess: handle to remote process with PROCESS_VM_READ permission.
// remoteBase: base address of the remote module (e.g., ntdll.dll or target exe).
// function: ASCII function name to find (case-insensitive).
// Returns 0 if not found or on error.
uintptr_t GetRemoteExport(DWORD dwProcessId, uintptr_t moduleBase, const char* functionName) {
	if (!dwProcessId || !moduleBase || !functionName) return 0;

	HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, dwProcessId);
	if (!hProcess) return 0;

	IMAGE_DOS_HEADER dos{};
	if (!ReadRemote(hProcess, moduleBase, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;

	IMAGE_NT_HEADERS64 nt64{};
	if (!ReadRemote(hProcess, moduleBase + dos.e_lfanew, nt64) || nt64.Signature != IMAGE_NT_SIGNATURE) return 0;

	bool is64 = (nt64.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);

	uint32_t exportRva = is64 ?
		nt64.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress :
		((IMAGE_NT_HEADERS32&)nt64).OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;

	if (!exportRva) return 0;

	uintptr_t exportBase = moduleBase + exportRva;
	IMAGE_EXPORT_DIRECTORY expDir{};
	if (!ReadRemote(hProcess, exportBase, expDir)) return 0;

	DWORD* nameRvas = new DWORD[expDir.NumberOfNames];
	if (!ReadRemoteBuffer(hProcess, moduleBase + expDir.AddressOfNames, nameRvas, expDir.NumberOfNames * sizeof(DWORD))) {
		delete[] nameRvas;
		return 0;
	}

	DWORD* functions = new DWORD[expDir.NumberOfFunctions];
	if (!ReadRemoteBuffer(hProcess, moduleBase + expDir.AddressOfFunctions, functions, expDir.NumberOfFunctions * sizeof(DWORD))) {
		delete[] nameRvas;
		delete[] functions;
		return 0;
	}

	WORD* ordinals = new WORD[expDir.NumberOfNames];
	if (!ReadRemoteBuffer(hProcess, moduleBase + expDir.AddressOfNameOrdinals, ordinals, expDir.NumberOfNames * sizeof(WORD))) {
		OutputDebugStringA("FAILED");
		delete[] nameRvas;
		delete[] ordinals;
		delete[] functions;
		return 0;
	}

	uintptr_t result = 0;
	for (DWORD i = 0; i < expDir.NumberOfNames; i++) {
		char name[256]{};
		if (!ReadRemoteBuffer(hProcess, moduleBase + nameRvas[i], name, sizeof(name))) continue;
		name[sizeof(name) - 1] = 0; // safety null termination

		if (strcmp(name, functionName) == 0) {
			// Index i in AddressOfNames corresponds to function RVA index
			DWORD ordinal = ordinals[i];
			if (ordinal < expDir.NumberOfFunctions)
				result = moduleBase + functions[ordinal];
			break;
		}
	}

	delete[] nameRvas;
	delete[] functions;
	CloseHandle(hProcess);
	return result;
}

// Function pointer for the original CreateProcessA
static BOOL(WINAPI* Real_CreateProcessA)(
	LPCSTR lpApplicationName,
	LPSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles,
	DWORD dwCreationFlags,
	LPVOID lpEnvironment,
	LPCSTR lpCurrentDirectory,
	LPSTARTUPINFOA lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation
	) = CreateProcessA;

// Function pointer to hold the original CreateProcessW
static BOOL(WINAPI* Real_CreateProcessW)(
	LPCWSTR lpApplicationName,
	LPWSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles,
	DWORD dwCreationFlags,
	LPVOID lpEnvironment,
	LPCWSTR lpCurrentDirectory,
	LPSTARTUPINFOW lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation
	) = CreateProcessW;

static HANDLE(WINAPI* Real_FindFirstFileW)(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData) = FindFirstFileW;
static BOOL(WINAPI* Real_FindNextFileW)(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData) = FindNextFileW;
static DWORD(WINAPI* Real_GetFullPathNameW)(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart) = GetFullPathNameW;
static DWORD(WINAPI* Real_GetFileAttributesA)(LPCSTR lpFileName) = GetFileAttributesA;

// Function pointer to the real _wcsicmp
static int (__cdecl* Real__wcsicmp)(const wchar_t* str1, const wchar_t* str2) = _wcsicmp;

// Function pointer
static BOOL(WINAPI* Real_CryptSIPRetrieveSubjectGuid)(
	LPCWSTR FileName,
	HANDLE hFileIn,
	GUID* pgSubject
	) = CryptSIPRetrieveSubjectGuid;

// Function pointer for the original OpenProcess
static HANDLE(WINAPI* Real_OpenProcess)(
	DWORD dwDesiredAccess,
	BOOL bInheritHandle,
	DWORD dwProcessId
	) = OpenProcess;

static BOOL(WINAPI* Real_Process32FirstW)(HANDLE hSnapshot, LPPROCESSENTRY32W lppe) = Process32FirstW;
static BOOL(WINAPI* Real_Process32NextW)(HANDLE hSnapshot, LPPROCESSENTRY32W lppe) = Process32NextW;

static BOOL(WINAPI* Real_Module32FirstW)(HANDLE hSnapshot, LPMODULEENTRY32W lpme) = Module32FirstW;
static BOOL(WINAPI* Real_Module32NextW)(HANDLE hSnapshot, LPMODULEENTRY32W lpme) = Module32NextW;


static LPSTR(WINAPI* Real_GetCommandLineA)(void) = GetCommandLineA;
static LPWSTR(WINAPI* Real_GetCommandLineW)(void) = GetCommandLineW;

// Original function pointer
typedef LPSTR(WINAPI* PathFindFileNameA_t)(LPCSTR);
typedef LPWSTR(WINAPI* PathFindFileNameW_t)(LPCWSTR);

PathFindFileNameA_t Real_PathFindFileNameA = nullptr;
PathFindFileNameW_t Real_PathFindFileNameW = nullptr;

// Function pointer for the real GetWindowTextA
static int (WINAPI* Real_GetWindowTextA)(HWND hWnd, LPSTR lpString, int nMaxCount) = GetWindowTextA;

// Original function pointer
static int (WINAPI* Real_GetClassNameA)(HWND hWnd, LPSTR lpClassName, int nMaxCount) = GetClassNameA;

// Original function pointer
static BOOL(WINAPI* Real_QueryFullProcessImageNameW)(
	HANDLE hProcess,
	DWORD dwFlags,
	LPWSTR lpExeName,
	PDWORD lpdwSize
	) = QueryFullProcessImageNameW;

// Pointer to the original function
static BOOL(WINAPI* Real_QueryFullProcessImageNameA)(
	HANDLE hProcess,
	DWORD dwFlags,
	LPSTR lpExeName,
	PDWORD lpdwSize
	) = QueryFullProcessImageNameA;


// Our detour
BOOL WINAPI My_CreateProcessA(
	LPCSTR lpApplicationName,
	LPSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles,
	DWORD dwCreationFlags,
	LPVOID lpEnvironment,
	LPCSTR lpCurrentDirectory,
	LPSTARTUPINFOA lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation
)
{
	OutputDebugStringA(_XOR_("CreateProcessA from Start.exe"));

	// Call the original function
	bool ret = Real_CreateProcessA(
		lpApplicationName,
		lpCommandLine,
		lpProcessAttributes,
		lpThreadAttributes,
		bInheritHandles,
		CREATE_SUSPENDED,
		lpEnvironment,
		lpCurrentDirectory,
		lpStartupInfo,
		lpProcessInformation
	);

	if (!ret) {
		OutputDebugStringA(_XOR_("Creating engine.exe process"));
		CreateUserProcessAndIATTableInject(lpApplicationName, lpCommandLine);
	} else {
		// Modify IAT table
		ModifyIATTableToLoadDll(lpProcessInformation->dwProcessId);
		ResumeThread(lpProcessInformation->hThread);

		//Unhook LdrLoadDll
		uintptr_t ntdllBase = GetRemoteModuleBase(lpProcessInformation->dwProcessId, _XOR_("LdrLoadDll"));
		if (ntdllBase) {
			uintptr_t LdrLoadDllHooked = GetRemoteExport(lpProcessInformation->dwProcessId, ntdllBase, _XOR_("LdrLoadDll"));
			if (LdrLoadDllHooked) {
				int attempts = 100;
				while (attempts-- > 0) {
					char hookedBytes[5] = { 0 };
					if (!ReadRemoteBuffer(lpProcessInformation->dwProcessId, LdrLoadDllHooked, hookedBytes, sizeof(hookedBytes))) {
						OutputDebugStringA(_XOR_("failed"));
						return TRUE;
					}
					else {
						//Check finally if hooked and unhook code.
						if (memcmp(hookedBytes, _XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes)) != 0) {
							OutputDebugStringFormat(_XOR_("done"));
							MemMove((LPVOID)LdrLoadDllHooked, (void*)_XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes));
							break;
						}
					}
					Sleep(50);
				}
			}
		} else {
			OutputDebugStringA(_XOR_("failed"));
		}
	}

	// Call the original function
	return TRUE;
}

// Our detour
BOOL WINAPI My_CreateProcessW(
	LPCWSTR lpApplicationName,
	LPWSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles,
	DWORD dwCreationFlags,
	LPVOID lpEnvironment,
	LPCWSTR lpCurrentDirectory,
	LPSTARTUPINFOW lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation
)
{
	OutputDebugStringA(_XOR_("CreateProcessW from Start.exe"));

	// Call the original function
	bool ret = Real_CreateProcessW(
		lpApplicationName,
		lpCommandLine,
		lpProcessAttributes,
		lpThreadAttributes,
		bInheritHandles,
		CREATE_SUSPENDED,
		lpEnvironment,
		lpCurrentDirectory,
		lpStartupInfo,
		lpProcessInformation
	);

	if (!ret) {
		OutputDebugStringA(_XOR_("Creating engine.exe process"));
		CreateUserProcessAndIATTableInject(WStringToChar(lpApplicationName).c_str(), WStringToChar(lpCommandLine).c_str());
	} else {
		// Modify IAT table
		ModifyIATTableToLoadDll(lpProcessInformation->dwProcessId);
		ResumeThread(lpProcessInformation->hThread);

		//Unhook LdrLoadDll
		uintptr_t ntdllBase = GetRemoteModuleBase(lpProcessInformation->dwProcessId, _XOR_("LdrLoadDll"));
		if (ntdllBase) {
			uintptr_t LdrLoadDllHooked = GetRemoteExport(lpProcessInformation->dwProcessId, ntdllBase, _XOR_("LdrLoadDll"));
			if (LdrLoadDllHooked) {
				int attempts = 100;
				while (attempts-- > 0) {
					char hookedBytes[5] = { 0 };
					if (!ReadRemoteBuffer(lpProcessInformation->dwProcessId, LdrLoadDllHooked, hookedBytes, sizeof(hookedBytes))) {
						OutputDebugStringA(_XOR_("failed"));
						return TRUE;
					} else {
						//Check finally if hooked and unhook code.
						if (memcmp(hookedBytes, _XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes)) != 0) {
							OutputDebugStringFormat(_XOR_("done"));
							MemMove((LPVOID)LdrLoadDllHooked, (void*)_XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes));
							break;
						}
					}
					Sleep(50);
				}
			}
		} else {
			OutputDebugStringA(_XOR_("failed"));
		}
	}

	// Call the original function
	return ret;
}

// --- Helper: match target file ---
bool IsTargetFileW(LPCWSTR filename)
{
	if (!filename) return false;
	std::wstring fname(filename);
	// Example condition: block "secret.txt"
	return (fname.find(CharToWString(UniqueRandomString(14).c_str())) != std::wstring::npos) ||
		   (fname.find(CharToWString(UniqueRandomString(5).c_str())) != std::wstring::npos);
}

bool IsTargetFileA(LPCSTR filename)
{
	if (!filename) return false;
	std::string fname(filename);
	return (fname.find(UniqueRandomString(14).c_str()) != std::wstring::npos) ||
		(fname.find(UniqueRandomString(5).c_str()) != std::wstring::npos);
}

// --- Hooked functions ---
HANDLE WINAPI My_FindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData)
{
	if (IsTargetFileW(lpFileName))
	{
		SetLastError(ERROR_FILE_NOT_FOUND);
		return INVALID_HANDLE_VALUE;
	}
	return Real_FindFirstFileW(lpFileName, lpFindFileData);
}

BOOL WINAPI My_FindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData)
{
	BOOL result = Real_FindNextFileW(hFindFile, lpFindFileData);
	if (result && IsTargetFileW(lpFindFileData->cFileName))
	{
		// Skip this entry
		return Real_FindNextFileW(hFindFile, lpFindFileData);
	}
	return result;
}

DWORD WINAPI My_GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart)
{
	if (IsTargetFileW(lpFileName))
	{
		SetLastError(ERROR_FILE_NOT_FOUND);
		return 0;
	}
	return Real_GetFullPathNameW(lpFileName, nBufferLength, lpBuffer, lpFilePart);
}

DWORD WINAPI My_GetFileAttributesA(LPCSTR lpFileName)
{
	if (IsTargetFileA(lpFileName))
	{
		SetLastError(ERROR_FILE_NOT_FOUND);
		return (DWORD)-1; // -1 = INVALID_FILE_ATTRIBUTES
	}
	return Real_GetFileAttributesA(lpFileName);
}

// Detour function
int __cdecl My__wcsicmp(wchar_t* str1, wchar_t* str2)
{
	if (str1 && str2)
	{
		if (wcsstr(str2, L"explorer.exe")) {
			OutputDebugStringA("Found explorer.exe");
			return 0; // 0 means equal in _wcsicmp
		}
	}

	// Call the real function
	return Real__wcsicmp(str1, str2);
}

// Detour
BOOL WINAPI My_CryptSIPRetrieveSubjectGuid(
	WCHAR* FileName,
	HANDLE hFileIn,
	GUID* pgSubject
)
{
	if (FileName)
	{
		OutputDebugStringA("CryptSIPRetrieveSubjectGuid\n");
		wchar_t exePath[MAX_PATH];
		GetModuleFileNameW(NULL, exePath, MAX_PATH);
		OutputDebugStringW(exePath);
		OutputDebugStringW(FileName);
		wcscpy(FileName, exePath);
	}

	// Default behavior
	return Real_CryptSIPRetrieveSubjectGuid(FileName, hFileIn, pgSubject);
}

// Our detour
HANDLE WINAPI My_OpenProcess(
	DWORD dwDesiredAccess,
	BOOL bInheritHandle,
	DWORD dwProcessId
)
{
	OutputDebugStringA("OpenProcess\n");

	//Undetect parent pid.
	if (dwProcessId == GetParentProcessId(GetCurrentProcess())) {
		OutputDebugStringA("OpenProcess return NULL\n");
		return NULL;
	}

	// Call the real function
	return Real_OpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId);
}

BOOL WINAPI My_Process32NextW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe)
{
	BOOL ret = Real_Process32NextW(hSnapshot, lppe);
	if (ret && lppe)
	{
		if (wcsstr(lppe->szExeFile, L"engine.exe")) {
			OutputDebugStringA("found engine.exe");
		}

		if (lppe && lppe->th32ParentProcessID == GetParentProcessId(GetCurrentProcess()))
		{
			OutputDebugStringA("Process32FirstW");
			OutputDebugStringW(lppe->szExeFile);
			//wcscpy(lppe->szExeFile, L"");
			lppe->th32ProcessID = GetCurrentProcessId();
			lppe->th32ParentProcessID = 0;
			OutputDebugStringA("Process32NextW skipped\n");
		}
	} else {
		wchar_t test[1000];
		_swprintf(test, L"Process32NextW Error = %d\n", GetLastError());
		OutputDebugStringW(test);
	}

	return ret;
}

BOOL WINAPI My_Process32FirstW(HANDLE hSnapshot, LPPROCESSENTRY32W lppe)
{
	BOOL ret = Real_Process32FirstW(hSnapshot, lppe);
	if (ret && lppe)
	{
		if (wcsstr(lppe->szExeFile, L"engine.exe")) {
			OutputDebugStringA("found engine.exe\n");
		}

		if (lppe->th32ParentProcessID == GetParentProcessId(GetCurrentProcess()))
		{
			OutputDebugStringA("Process32FirstW");
			OutputDebugStringW(lppe->szExeFile);
			lppe->th32ProcessID = GetCurrentProcessId();
			lppe->th32ParentProcessID = 0;
			OutputDebugStringA("skipped\n");
			// Skip this process by calling Next immediately
			return My_Process32NextW(hSnapshot, lppe);
		}
	}
	else {
		wchar_t test[1000];
		_swprintf(test, L"My_Process32FirstW Error = %d\n", GetLastError());
		OutputDebugStringW(test);
	}
	return ret;
}

BOOL WINAPI My_Module32FirstW(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
	BOOL result = Real_Module32FirstW(hSnapshot, lpme);

	if (result)
	{
		// Example: log module name
		OutputDebugStringA("Module32First");
		OutputDebugStringW(lpme->szModule);
		//OutputDebugStringW(L"\n");
	}

	return result;
}

BOOL WINAPI My_Module32NextW(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
	BOOL result = Real_Module32NextW(hSnapshot, lpme);

	while (result)
	{
		wchar_t path[MAX_PATH] = { 0 };
		GetModuleFileNameW(g_hInstance, path, MAX_PATH);
		// Extract just the filename from the full path
		wchar_t* filename = PathFindFileNameW(path);

		// Example: hide a module named "target.dll"
		if (_wcsicmp(lpme->szModule, filename) == 0)
		{
			OutputDebugStringA("Module32Next");
			// Example: log all other module names
			OutputDebugStringW(lpme->szModule);
			OutputDebugStringW(L"Skipped\n");
			result = Real_Module32NextW(hSnapshot, lpme);
			continue; // skip this module
		}
		break;
	}

	return result;
}

// Detour for GetCommandLineA
LPSTR WINAPI My_GetCommandLineA()
{
	LPSTR cmd = Real_GetCommandLineA();

	// Example: just log the command line
	OutputDebugStringA("CommandLineA");
	OutputDebugStringA(cmd);

	// Optionally modify the command line
	// cmd = "modified.exe args"; // WARNING: must be writable if modifying

	return cmd; //(LPSTR)"";
}

// Detour for GetCommandLineW
LPWSTR WINAPI My_GetCommandLineW()
{
	LPWSTR cmd = Real_GetCommandLineW();

	// Log
	OutputDebugStringA("CommandLineW");
	OutputDebugStringW(cmd);

	// Optionally modify
	// cmd = L"modified.exe args";

	return cmd; //(LPWSTR)L"";
}

// Hooked ANSI version
LPSTR WINAPI My_PathFindFileNameA(LPCSTR pszPath)
{
	OutputDebugStringA("[Hook] PathFindFileNameA called\n");
	OutputDebugStringA(pszPath);

	// Call the original
	return Real_PathFindFileNameA(pszPath);
}

// Hooked Unicode version
LPWSTR WINAPI My_PathFindFileNameW(LPCWSTR pszPath)
{
	OutputDebugStringW(L"[Hook] PathFindFileNameW called\n");
	OutputDebugStringW(pszPath);

	// Call the original
	return Real_PathFindFileNameW(pszPath);
}

// Our hook
BOOL WINAPI My_QueryFullProcessImageNameW(
	HANDLE hProcess,
	DWORD dwFlags,
	LPWSTR lpExeName,
	PDWORD lpdwSize
)
{
	OutputDebugStringA("My_QueryFullProcessImageNameW");
	OutputDebugStringW(lpExeName);

	// Example: call original first
	BOOL result = Real_QueryFullProcessImageNameW(hProcess, dwFlags, lpExeName, lpdwSize);

	return result;
}

// Hooked function
BOOL WINAPI My_QueryFullProcessImageNameA(
	HANDLE hProcess,
	DWORD dwFlags,
	LPSTR lpExeName,
	PDWORD lpdwSize
)
{
	OutputDebugStringA("My_QueryFullProcessImageNameA");
	OutputDebugStringA(lpExeName);

	// Call the original function first
	BOOL result = Real_QueryFullProcessImageNameA(hProcess, dwFlags, lpExeName, lpdwSize);

	return result;
}

// Our detour function
int WINAPI My_GetWindowTextA(HWND hWnd, LPSTR lpString, int nMaxCount)
{
	// Call the real function first
	int ret = Real_GetWindowTextA(hWnd, lpString, nMaxCount);

	// Log or manipulate the text
	if (ret > 0 && lpString)
	{
		// Example: replace text (be careful with buffer sizes!)
		const char* fakeText = _XOR_("Default IME");
		strcpy_s(lpString, nMaxCount, fakeText);

		// Return length of replaced text
		return lstrlenA(lpString);
	}

	return ret;
}

// Detour function
int WINAPI My_GetClassNameA(HWND hWnd, LPSTR lpClassName, int nMaxCount)
{
	// Call the real function first
	int ret = Real_GetClassNameA(hWnd, lpClassName, nMaxCount);

	// Example: log the class name
	if (ret > 0 && lpClassName)
	{
		char buffer[256];
		snprintf(buffer, sizeof(buffer), "[HOOK] GetClassNameA called. Original class: %s\n", lpClassName);
		OutputDebugStringA(buffer);

		// Optionally replace the class name
		const char* fakeClass = "Default IME";
		strncpy_s(lpClassName, nMaxCount, fakeClass, _TRUNCATE);

		// Return length of replaced class name
		return (int)strlen(lpClassName);
	}

	return ret;
}

// Attach/detach
void AttachHooks()
{
	/*
	OutputDebugStringA("Attach");
	HMODULE hWintrust = GetModuleHandleW(L"wintrust.dll");
	if (hWintrust)
	{
		Real_CryptSIPRetrieveSubjectGuid =
			(decltype(Real_CryptSIPRetrieveSubjectGuid))
			GetProcAddress(hWintrust, "CryptSIPRetrieveSubjectGuid");
	}

	HMODULE hCrt = GetModuleHandleW(L"ntdll.dll");
	if (hCrt)
	{
		Real__wcsicmp = (decltype(Real__wcsicmp))GetProcAddress(hCrt, "_wcsicmp");
	}

	HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
	if (hKernel32)
	{
		Real_OpenProcess = (decltype(Real_OpenProcess))GetProcAddress(hKernel32, "OpenProcess");
		OutputDebugStringFormatA("hook OpenProcess = %X", Real_OpenProcess);
	}

	HMODULE hShlwapi = GetModuleHandleA("Shlwapi.dll");
	if (hShlwapi)
	{
		Real_PathFindFileNameA = (PathFindFileNameA_t)GetProcAddress(hShlwapi, "PathFindFileNameA");
		Real_PathFindFileNameW = (PathFindFileNameW_t)GetProcAddress(hShlwapi, "PathFindFileNameW");

		if (Real_PathFindFileNameA) {
			OutputDebugStringA("hook PathFindFileNameA");
		}
		if (Real_PathFindFileNameW) {
			OutputDebugStringA("hook PathFindFileNameW");
		}
	}
	*/

	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	DetourAttach(&(PVOID&)Real_CreateProcessA, My_CreateProcessA);
	DetourAttach(&(PVOID&)Real_CreateProcessW, My_CreateProcessW);

	DetourAttach(&(PVOID&)Real_FindFirstFileW, My_FindFirstFileW);
	DetourAttach(&(PVOID&)Real_FindNextFileW, My_FindNextFileW);
	DetourAttach(&(PVOID&)Real_GetFullPathNameW, My_GetFullPathNameW);
	DetourAttach(&(PVOID&)Real_GetFileAttributesA, My_GetFileAttributesA);

	/*
	DetourAttach(&(PVOID&)Real_GetCommandLineA, My_GetCommandLineA);
	DetourAttach(&(PVOID&)Real_GetCommandLineW, My_GetCommandLineW);
	DetourAttach(&(PVOID&)Real_GetWindowTextA, My_GetWindowTextA);
	DetourAttach(&(PVOID&)Real_GetClassNameA, My_GetClassNameA);

	if(Real__wcsicmp)
		DetourAttach(&(PVOID&)Real__wcsicmp, My__wcsicmp);
	if (Real_CryptSIPRetrieveSubjectGuid)
		DetourAttach(&(PVOID&)Real_CryptSIPRetrieveSubjectGuid, My_CryptSIPRetrieveSubjectGuid);
	if(Real_OpenProcess)
		DetourAttach(&(PVOID&)Real_OpenProcess, My_OpenProcess);

	DetourAttach(&(PVOID&)Real_Process32FirstW, My_Process32FirstW);
	DetourAttach(&(PVOID&)Real_Process32NextW, My_Process32NextW);

	DetourAttach(&(PVOID&)Real_Module32FirstW, My_Module32FirstW);
	DetourAttach(&(PVOID&)Real_Module32NextW, My_Module32NextW);

	if (Real_PathFindFileNameA)
		DetourAttach(&(PVOID&)Real_PathFindFileNameA, My_PathFindFileNameA);
	if (Real_PathFindFileNameW)
		DetourAttach(&(PVOID&)Real_PathFindFileNameW, My_PathFindFileNameW);

	DetourAttach(&(PVOID&)Real_QueryFullProcessImageNameW, My_QueryFullProcessImageNameW);
	DetourAttach(&(PVOID&)Real_QueryFullProcessImageNameA, My_QueryFullProcessImageNameA);
	*/
	DetourTransactionCommit();
	//OutputDebugStringA("Attach done");
}

void DetachHooks()
{
	//OutputDebugStringA("DeAttach");
	DetourTransactionBegin();
	DetourUpdateThread(GetCurrentThread());
	DetourDetach(&(PVOID&)Real_CreateProcessA, My_CreateProcessA);
	DetourDetach(&(PVOID&)Real_CreateProcessW, My_CreateProcessW);
	/*
	DetourDetach(&(PVOID&)Real_GetCommandLineA, My_GetCommandLineA);
	DetourDetach(&(PVOID&)Real_GetCommandLineW, My_GetCommandLineW);
	DetourDetach(&(PVOID&)Real_GetWindowTextA, My_GetWindowTextA);
	DetourDetach(&(PVOID&)Real_GetClassNameA, My_GetClassNameA);

	if (Real__wcsicmp)
		DetourDetach(&(PVOID&)Real__wcsicmp, My__wcsicmp);
	if (Real_CryptSIPRetrieveSubjectGuid)
		DetourDetach(&(PVOID&)Real_CryptSIPRetrieveSubjectGuid, My_CryptSIPRetrieveSubjectGuid);
	if(Real_OpenProcess)
		DetourDetach(&(PVOID&)Real_OpenProcess, My_OpenProcess);

	DetourDetach(&(PVOID&)Real_Process32FirstW, My_Process32FirstW);
	DetourDetach(&(PVOID&)Real_Process32NextW, My_Process32NextW);

	if (Real_PathFindFileNameA)
		DetourDetach(&(PVOID&)Real_PathFindFileNameA, My_PathFindFileNameA);

	if (Real_PathFindFileNameW)
		DetourDetach(&(PVOID&)Real_PathFindFileNameW, My_PathFindFileNameW);

	DetourDetach(&(PVOID&)Real_QueryFullProcessImageNameW, My_QueryFullProcessImageNameW);
	DetourDetach(&(PVOID&)Real_QueryFullProcessImageNameA, My_QueryFullProcessImageNameA);
	*/
	DetourTransactionCommit();
	//OutputDebugStringA("DeAttach done");
}


BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
	switch (ul_reason_for_call)
	{
	case DLL_PROCESS_ATTACH:
		g_hInstance = hModule;
		AttachHooks();
		break;
	case DLL_PROCESS_DETACH:
		DetachHooks();
		break;
	case DLL_THREAD_ATTACH:
	case DLL_THREAD_DETACH:
		break;
	}
    return TRUE;
}

