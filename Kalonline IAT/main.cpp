#pragma once
#define WIN32_LEAN_AND_MEAN		// Exclude rarely-used stuff from Windows headers
#define _CRT_SECURE_NO_DEPRECATE
//#define DEBUGMODE
// Windows Header Files:
#include <windows.h>
#include <wow64apiset.h>
// C RunTime Header Files
#include <stdlib.h>
#include <malloc.h>
#include <memory.h>
#include <tchar.h>
#include <commctrl.h>
#include <time.h>
#include <winbase.h>
#include <commdlg.h>
#include <shellapi.h>
#include <windowsx.h>
#include <aclapi.h>
#include <filesystem>
#include <stdio.h>
#include <Windows.h>
#include <tlhelp32.h> /* PROCESSENTRY32 */
#include <conio.h> /* _getch() */
#include <strsafe.h> //IAT DLL injection (StringCchCopyA)
#include <shlwapi.h> /* StrStrI  PathFindFileName IAT */
#include <psapi.h> //GetModuleInformation IAT
#include <tlhelp32.h> //MODULEENTRY32 IAT / Kill Process
#include <utility> /* FindTopWindow */
#include <process.h> //Kill Process
#include <winbase.h> //Kill Process
#include <string.h>
#include <fstream> //check for exist file
#include <algorithm>
#include <iterator>
#include <iostream>
#include <winnt.h>
#include <intrin.h>
#include <Commdlg.h> //File Dialog
#include "resource.h"
#include "XorString.h"
#include "ntdll.h"
#include "PEFile.h"
#include "ManualMap.h"
#include "inputbox.h"
#include <thread>
#include <vector>
#include <filesystem>

#pragma comment(lib, "shlwapi.lib") /* unresolved external symbol __imp__StrStrIW@8  PathFindFileName IAT */
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "psapi.lib") //GetModuleInformation IAT
#pragma comment(lib, "advapi32.lib")

#pragma comment(linker,"/BASE:0x400000 /FILEALIGN:0x200 /MERGE:.rdata=.text /MERGE:.data=.text /SECTION:.text,EWR /IGNORE:4078")

#pragma pack(1)
OPENFILENAMEW ofn;
wchar_t szFilePath[2048];
char* CustomDllName;

#define NTSTATUS long

#ifdef _M_X64
typedef NTSTATUS(WINAPI* NtQueryInformationProcessPtr)(
	HANDLE           ProcessHandle,
	PROCESSINFOCLASS ProcessInformationClass,
	PVOID            ProcessInformation,
	ULONG            ProcessInformationLength,
	PSIZE_T          ReturnLength  // <-- SIZE_T pointer on x64
	);
#else
typedef NTSTATUS(WINAPI* NtQueryInformationProcessPtr)(
	HANDLE           ProcessHandle,
	PROCESSINFOCLASS ProcessInformationClass,
	PVOID            ProcessInformation,
	ULONG            ProcessInformationLength,
	PULONG           ReturnLength  // <-- ULONG pointer on x86
	);
#endif

// Define necessary types and constants
typedef NTSTATUS(NTAPI* NtQueryInformationThread_t)(
	HANDLE          ThreadHandle,
	LONG            ThreadInformationClass,
	PVOID           ThreadInformation,
	ULONG           ThreadInformationLength,
	PULONG          ReturnLength
	);

#define ThreadQuerySetWin32StartAddress 0x09

// 导入表定义
typedef struct tag_IATTableContent
{
	IMAGE_THUNK_DATA OriginalThunk[2];
	IMAGE_THUNK_DATA FirstThunk[2];
	IMAGE_IMPORT_BY_NAME ImportByName;
	CHAR szFuncName[64];
	CHAR szDllName[MAX_PATH];
} IATTableContent, *LPIATTableContent;

#pragma comment( lib, "ntdll" )
std::string UniqueRandomString(int len);
BOOL RemoteThreadDllInjection(DWORD dwProcessId, DWORD resource);
void UnHookPatches(DWORD dwProcessId);
BOOL ModifyIATTableToLoadDll(DWORD dwProcessId);

static DWORD SuspendEngineThreadsInProcess(HANDLE hProcess);
static DWORD ResumeEngineThreadsInProcess(HANDLE hProcess);
static HMODULE GetRemoteModuleHandle(HANDLE hProcess, const char* moduleName);
static BOOL GetRemoteModuleInfo(HANDLE hProcess, HMODULE hModule, MODULEINFO* moduleInfo);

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

// Helper to enable a privilege in the current process token.
static bool EnablePrivilege(LPCTSTR privilegeName) {
	HANDLE hToken = nullptr;
	TOKEN_PRIVILEGES tp;
	LUID luid;

	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
		return false;

	if (!LookupPrivilegeValue(nullptr, privilegeName, &luid)) {
		CloseHandle(hToken);
		return false;
	}

	tp.PrivilegeCount = 1;
	tp.Privileges[0].Luid = luid;
	tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

	bool success = AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
		GetLastError() != ERROR_NOT_ALL_ASSIGNED;

	CloseHandle(hToken);
	return success;
}

// Helper to retrieve the current user's SID. Caller must LocalFree the returned SID.
static PSID GetCurrentUserSid() {
	HANDLE hToken = nullptr;
	DWORD dwSize = 0;
	PTOKEN_USER pTokenUser = nullptr;
	PSID pSid = nullptr;

	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
		return nullptr;

	GetTokenInformation(hToken, TokenUser, nullptr, 0, &dwSize);
	if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
		CloseHandle(hToken);
		return nullptr;
	}

	pTokenUser = (PTOKEN_USER)LocalAlloc(LPTR, dwSize);
	if (!pTokenUser) {
		CloseHandle(hToken);
		return nullptr;
	}

	if (!GetTokenInformation(hToken, TokenUser, pTokenUser, dwSize, &dwSize)) {
		LocalFree(pTokenUser);
		CloseHandle(hToken);
		return nullptr;
	}

	dwSize = GetLengthSid(pTokenUser->User.Sid);
	pSid = (PSID)LocalAlloc(LPTR, dwSize);
	if (pSid)
		CopySid(dwSize, pSid, pTokenUser->User.Sid);

	LocalFree(pTokenUser);
	CloseHandle(hToken);
	return pSid;
}

/**
 * Grants the specified access permissions to the current user on a file.
 * The function enables SeTakeOwnershipPrivilege, takes ownership of the file,
 * and modifies its DACL to include an ACE granting the requested permissions.
 *
 * @param filePath Full path to the file (e.g., L"C:\\Windows\\System32\\version.dll")
 * @param desiredAccess A combination of access rights (e.g., DELETE | GENERIC_WRITE)
 * @return true if all operations succeeded, false otherwise.
 */
bool GrantFilePermissions(const std::string& filePath, DWORD desiredAccess) {
	// 1. Enable required privileges.
	if (!EnablePrivilege(SE_TAKE_OWNERSHIP_NAME)) {
		OutputDebugStringFormat(_XOR_("Failed to enable SeTakeOwnershipPrivilege."));
		return false;
	}
	// SeRestorePrivilege is optional; ignore failure.
	EnablePrivilege(SE_RESTORE_NAME);

	// 2. Get current user's SID.
	PSID pCurrentUserSid = GetCurrentUserSid();
	if (!pCurrentUserSid) {
		OutputDebugStringFormat(_XOR_("Failed to get current user SID."));
		return false;
	}

	// 3. Take ownership of the file.
	DWORD dwRes = SetNamedSecurityInfoA(
		const_cast<LPSTR>(filePath.c_str()),
		SE_FILE_OBJECT,
		OWNER_SECURITY_INFORMATION,
		pCurrentUserSid,   // new owner
		nullptr,           // no group change
		nullptr,           // no DACL change
		nullptr            // no SACL change
	);

	if (dwRes != ERROR_SUCCESS) {
		OutputDebugStringFormat(_XOR_("SetNamedSecurityInfo (set owner) failed: %d"), dwRes);
		LocalFree(pCurrentUserSid);
		return false;
	}

	// 4. Build an EXPLICIT_ACCESS structure for the desired permissions.
	EXPLICIT_ACCESS ea = { 0 };
	ea.grfAccessPermissions = desiredAccess;
	ea.grfAccessMode = GRANT_ACCESS;
	ea.grfInheritance = NO_INHERITANCE;
	BuildTrusteeWithSid(&ea.Trustee, pCurrentUserSid);

	// 5. Create a new ACL containing this ACE.
	PACL pNewDacl = nullptr;
	dwRes = SetEntriesInAcl(1, &ea, nullptr, &pNewDacl);
	if (dwRes != ERROR_SUCCESS) {
		OutputDebugStringFormat(_XOR_("SetEntriesInAcl failed: %d"), dwRes);
		LocalFree(pCurrentUserSid);
		return false;
	}

	// 6. Apply the new DACL to the file.
	dwRes = SetNamedSecurityInfoA(
		const_cast<LPSTR>(filePath.c_str()),
		SE_FILE_OBJECT,
		DACL_SECURITY_INFORMATION,
		nullptr,           // owner unchanged
		nullptr,           // group unchanged
		pNewDacl,          // the new DACL
		nullptr            // no SACL change
	);

	if (dwRes != ERROR_SUCCESS) {
		OutputDebugStringFormat(_XOR_("SetNamedSecurityInfo (set DACL) failed: %d"), dwRes);
	}
	else {
		OutputDebugStringFormat(_XOR_("Permissions granted successfully."));
	}

	// Cleanup.
	LocalFree(pNewDacl);
	LocalFree(pCurrentUserSid);
	return (dwRes == ERROR_SUCCESS);
}

DWORD WINAPI SuspendProcessThreads(LPVOID lpThreadParameter) {
	// Get the process handle from the parameter
	HANDLE hProcess = (HANDLE)lpThreadParameter;

	while (true) {
		SuspendEngineThreadsInProcess(hProcess);
		Sleep(1000); // Adjust interval as needed
	}
	return TRUE;
}

// Helper: suspend all threads in a process
// Helper: suspend only threads belonging to Shield.dll in a specific process
static DWORD SuspendEngineThreadsInProcess(HANDLE hProcess) {
	DWORD suspendedCount = 0;
	DWORD processId = GetProcessId(hProcess);

	if (processId == 0) {
		return 0; // Invalid process handle
	}

	// First, get Shield.dll base address in the target process
	HMODULE hShield = GetRemoteModuleHandle(hProcess, _XOR_("Engine.dll"));

	OutputDebugStringFormat(_XOR_("Engine.dll in target process: %p\n"), hShield);

	if (!hShield) {
		// Shield.dll not loaded in target process
		return 0;
	}

	// Get Shield.dll memory range in target process
	MODULEINFO moduleInfo = { 0 };
	if (!GetRemoteModuleInfo(hProcess, hShield, &moduleInfo)) {
		return 0;
	}

	uintptr_t shieldBase = reinterpret_cast<uintptr_t>(moduleInfo.lpBaseOfDll);
	uintptr_t shieldEnd = shieldBase + static_cast<uintptr_t>(moduleInfo.SizeOfImage);

	// Load NtQueryInformationThread dynamically from ntdll.dll
	HMODULE hNtdll = GetModuleHandleA(_XOR_("ntdll.dll"));
	if (!hNtdll) return 0;

	NtQueryInformationThread_t NtQueryInformationThread =
		(NtQueryInformationThread_t)GetProcAddress(hNtdll, _XOR_("NtQueryInformationThread"));

	if (!NtQueryInformationThread) return 0;

	// Snapshot all threads in the system
	HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (hSnap == INVALID_HANDLE_VALUE) return 0;

	THREADENTRY32 te;
	te.dwSize = sizeof(te);

	DWORD currentThreadId = GetCurrentThreadId();

	if (Thread32First(hSnap, &te)) {
		do {
			// Only consider threads owned by the target process
			if (te.th32OwnerProcessID != processId) continue;

			// Skip the current thread (don't suspend yourself)
			if (te.th32ThreadID == currentThreadId) continue;

			// Open thread with rights to query info and suspend
			HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
				FALSE, te.th32ThreadID);
			if (!hThread) {
				// Try with just suspend rights if query fails
				hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
				if (!hThread) continue;
			}

			// Query the thread's Win32 start address
			PVOID startAddr = nullptr;
			NTSTATUS st = NtQueryInformationThread(hThread,
				ThreadQuerySetWin32StartAddress,
				&startAddr,
				(ULONG)sizeof(startAddr),
				nullptr);

			if (st >= 0 && startAddr != nullptr) {
				uintptr_t addr = reinterpret_cast<uintptr_t>(startAddr);

				// Check if the thread start address is inside Shield.dll range
				if (addr >= shieldBase && addr < shieldEnd) {
					DWORD prev = SuspendThread(hThread);
					if (prev != (DWORD)-1) {
						suspendedCount++;
						OutputDebugStringFormat(_XOR_("Suspended Engine.dll thread: %d (start: %p)\n"),
							te.th32ThreadID, startAddr);
					}
				}
			}

			CloseHandle(hThread);
			te.dwSize = sizeof(te);

		} while (Thread32Next(hSnap, &te));
	}

	CloseHandle(hSnap);

	OutputDebugStringFormat(_XOR_("Suspended %d Engine.dll threads in process %d\n"),
		suspendedCount, processId);

	return suspendedCount;
}

// Function to resume Engine.dll threads
static DWORD ResumeEngineThreadsInProcess(HANDLE hProcess) {
	DWORD resumedCount = 0;
	DWORD processId = GetProcessId(hProcess);

	if (processId == 0) return 0;

	// Get Shield.dll info again
	HMODULE hShield = GetRemoteModuleHandle(hProcess, _XOR_("Engine.dll"));
	if (!hShield) return 0;

	MODULEINFO moduleInfo = { 0 };
	if (!GetRemoteModuleInfo(hProcess, hShield, &moduleInfo)) return 0;

	uintptr_t shieldBase = reinterpret_cast<uintptr_t>(moduleInfo.lpBaseOfDll);
	uintptr_t shieldEnd = shieldBase + static_cast<uintptr_t>(moduleInfo.SizeOfImage);

	// Load NtQueryInformationThread
	HMODULE hNtdll = GetModuleHandleA(_XOR_("ntdll.dll"));
	if (!hNtdll) return 0;

	NtQueryInformationThread_t NtQueryInformationThread =
		(NtQueryInformationThread_t)GetProcAddress(hNtdll, _XOR_("NtQueryInformationThread"));

	if (!NtQueryInformationThread) return 0;

	// Snapshot threads
	HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (hSnap == INVALID_HANDLE_VALUE) return 0;

	THREADENTRY32 te;
	te.dwSize = sizeof(te);

	if (Thread32First(hSnap, &te)) {
		do {
			if (te.th32OwnerProcessID != processId) continue;

			HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
				FALSE, te.th32ThreadID);
			if (!hThread) continue;

			PVOID startAddr = nullptr;
			NTSTATUS st = NtQueryInformationThread(hThread,
				ThreadQuerySetWin32StartAddress,
				&startAddr,
				(ULONG)sizeof(startAddr),
				nullptr);

			if (st >= 0 && startAddr != nullptr) {
				uintptr_t addr = reinterpret_cast<uintptr_t>(startAddr);

				if (addr >= shieldBase && addr < shieldEnd) {
					DWORD prev = ResumeThread(hThread);
					if (prev != (DWORD)-1) {
						resumedCount++;
						OutputDebugStringFormat(_XOR_("Resumed Engine.dll thread: %d (start: %p, previous count: %d)\n"),
							te.th32ThreadID, startAddr, prev);
					}
				}
			}

			CloseHandle(hThread);
			te.dwSize = sizeof(te);

		} while (Thread32Next(hSnap, &te));
	}

	CloseHandle(hSnap);

	OutputDebugStringFormat(_XOR_("Resumed %d Shield.dll threads in process %d\n"),
		resumedCount, processId);

	return resumedCount;
}

// Helper to get module handle from remote process
static HMODULE GetRemoteModuleHandle(HANDLE hProcess, const char* moduleName) {
	HMODULE hMods[1024];
	DWORD cbNeeded;

	if (EnumProcessModulesEx(hProcess, hMods, sizeof(hMods), &cbNeeded, LIST_MODULES_ALL)) {
		for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
			char szModName[MAX_PATH];

			if (GetModuleFileNameExA(hProcess, hMods[i], szModName, sizeof(szModName))) {
				// Extract just the filename from the path
				char* fileName = strrchr(szModName, '\\');
				if (fileName) {
					fileName++; // Skip the backslash
				}
				else {
					fileName = szModName;
				}

				// Compare module names (case-insensitive)
				if (_stricmp(fileName, moduleName) == 0) {
					return hMods[i];
				}
			}
		}
	}

	return NULL;
}

// Helper to get module information from remote process
static BOOL GetRemoteModuleInfo(HANDLE hProcess, HMODULE hModule, MODULEINFO* moduleInfo) {
	return GetModuleInformation(hProcess, hModule, moduleInfo, sizeof(MODULEINFO));
}

void CreateUserProcessAndRemoteThreadInject(wchar_t* filePath) {
	// Path to the image file from which the process will be created
	UNICODE_STRING NtImagePath, CommandLine, ImagePath;

	std::wstring wFilePath = filePath; //CharToWString(filePath);
	std::wstring ntPath = L"\\??\\" + wFilePath; // NT path

	// Initialize UNICODE_STRING structures
	RtlInitUnicodeString(&ImagePath, (PWSTR)wFilePath.c_str());
	RtlInitUnicodeString(&NtImagePath, (PWSTR)ntPath.c_str());
	RtlInitUnicodeString(&CommandLine, (PWSTR)L"");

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
	CreateInfo.State = PsCreateInitialState;
	CreateInfo.Size = sizeof(CreateInfo);
	//Skip Image File Execution Options debugger
	CreateInfo.InitState.u1.InitFlags = PsSkipIFEODebugger;
	CreateInfo.InitState.u1.s1.DetectManifest = TRUE;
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
	DWORD trayPID;
	HWND trayWnd = FindWindowW(_XORW_(L"Shell_TrayWnd"), NULL);
	GetWindowThreadProcessId(trayWnd, &trayPID);
	HANDLE hParent = OpenProcess(PROCESS_ALL_ACCESS, false, trayPID);
	bool removed = false;
	if (hParent)
	{
		AttributeList->Attributes[5].Attribute = PS_ATTRIBUTE_PARENT_PROCESS;
		AttributeList->Attributes[5].Size = sizeof(HANDLE);
		AttributeList->Attributes[5].ValuePtr = hParent;
	}
	else
	{
		AttributeList->TotalLength -= sizeof(PS_ATTRIBUTE);
		removed = true;
	}

	// Open the access token associated with the current process
	HANDLE hElevatedToken = NULL;
	// Open current process token as an example, then duplicate to get a primary token
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, &hElevatedToken))
	{
		OutputDebugStringA("OpenProcessToken failed\n");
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
			if (removed) {
				AttributeList->Attributes[5].Attribute = PS_ATTRIBUTE_TOKEN;
				AttributeList->Attributes[5].Size = sizeof(HANDLE);
				AttributeList->Attributes[5].ValuePtr = hPrimaryToken;
			}
			else {
				AttributeList->Attributes[6].Attribute = PS_ATTRIBUTE_TOKEN;
				AttributeList->Attributes[6].Size = sizeof(HANDLE);
				AttributeList->Attributes[6].ValuePtr = hPrimaryToken;
			}
		}
	}

	// Create the process
	HANDLE hProcess = NULL, hThread = NULL;
	status = NtCreateUserProcess(&hProcess, &hThread, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, &objAttr, &objAttr, CREATE_SUSPENDED, THREAD_CREATE_FLAGS_CREATE_SUSPENDED, ProcessParameters, &CreateInfo, AttributeList);

	if (status != 0) {
		OutputDebugStringFormat(_XOR_("NtCreateUserProcess failed: 0x%X"), status);
		return;
	}

	// Create Remote Thread dll injection.
	if(GetProcessId(hProcess) > 0)
		RemoteThreadDllInjection(GetProcessId(hProcess), IDR_RCDATA2);

	// Resume the main thread
	ResumeThread(hThread);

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

void RegistryDllInjector(const char* dllName, const char* dllFunc) {
	HKEY hKey;
	const char* subKey = _XOR_("SOFTWARE\\WOW6432Node\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}");

	LONG result = RegOpenKeyExA(
		HKEY_LOCAL_MACHINE,
		subKey,
		0,
		KEY_SET_VALUE,
		&hKey
	);

	if (result != ERROR_SUCCESS)
	{
		OutputDebugStringFormat(_XOR_("RegOpenKeyEx failed: %d"), result);
		return;
	}

	result = RegSetValueExA(
		hKey,
		_XOR_("Dll"),
		0,
		REG_SZ,
		(const BYTE*)dllName,
		(DWORD)((strlen(dllName) + 1))
	);

	if (result != ERROR_SUCCESS)
	{
		OutputDebugStringFormat(_XOR_("Failed to set Dll value: %d"), result);
		RegCloseKey(hKey);
		return;
	}

	result = RegSetValueExA(
		hKey,
		_XOR_("FuncName"),
		0,
		REG_SZ,
		(const BYTE*)dllFunc,
		(DWORD)((strlen(dllFunc) + 1))
	);

	if (result != ERROR_SUCCESS)
	{
		OutputDebugStringFormat(_XOR_("Failed to set FuncName value : %d"), result);
		RegCloseKey(hKey);
		return;
	}

	RegCloseKey(hKey);

	OutputDebugStringFormat(_XOR_("Registry updated successfully.\n"));
}

bool DllSizeMatches(const char* path, DWORD resourceSize)
{
	namespace fs = std::filesystem;

	std::error_code ec;
	if (!fs::exists(path, ec))
		return false;

	auto fileSize = fs::file_size(path, ec);
	if (ec)
		return false;

	return fileSize == resourceSize;
}

bool WriteFileWithRetries(const char* path, void* data, size_t size, int maxRetries = 20)
{
	for (int i = 1; i <= maxRetries; i++)
	{
		std::ofstream f(path, std::ios::binary | std::ios::trunc);

		if (f)
		{
			f.write((char*)data, size);

			if (f.good())
			{
				f.close();
				return true; // success
			}
		}

		// Backoff: wait longer each retry (anti-spin + AV bypass friendly)
		std::this_thread::sleep_for(std::chrono::milliseconds(50 * i));
	}

	return false; // failed after retries
}

bool RenameFileInSyswow64(const char* oldPath, const char* newPath)
{
	return MoveFileExA(oldPath, newPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
}

std::string GetNextBakName(const std::string& originalPath) {
	namespace fs = std::filesystem;

	std::string baseBak = originalPath + _XOR_(".bak");

	// If ".bak" doesn't exist yet, use it
	if (!fs::exists(baseBak)) {
		return baseBak;
	}

	// Otherwise, try ".bak2", ".bak3", ...
	for (int i = 2; ; ++i) {
		std::string candidate = originalPath + _XOR_(".bak") + std::to_string(i);
		if (!fs::exists(candidate)) {
			return candidate;
		}
	}
}

void RenameWithAutoBak(const char* szDllPathFull) {
	std::string newName = GetNextBakName(szDllPathFull);
	RenameFileInSyswow64(szDllPathFull, newName.c_str());
}

void DropDllToSyswow64() {
	// Drop DLL to SystemWow64 directory
	try {
		std::string targetFile = _XOR_("C:\\Windows\\SYSWOW64\\winmm.dll");
		DWORD permissions = DELETE | GENERIC_WRITE;   // Delete and overwrite access

		if (GrantFilePermissions(targetFile, permissions)) {
			OutputDebugStringFormat(_XOR_("You can now delete or overwrite the file."));
			// Now you can open the file with DELETE | GENERIC_WRITE, etc.
		}
		else {
			OutputDebugStringFormat(_XOR_("Operation failed."));
		}

		char path[MAX_PATH];
		if (!GetSystemWow64DirectoryA(path, MAX_PATH))
			GetSystemDirectoryA(path, MAX_PATH);

		char szDllPathFull[MAX_PATH];

		snprintf(szDllPathFull, MAX_PATH, _XOR_("%s\\kalonline.dll"), path);

		DWORD attrib = GetFileAttributesA(szDllPathFull);

		if (attrib == INVALID_FILE_ATTRIBUTES)
		{
			HRSRC myResource = FindResourceA(NULL, MAKEINTRESOURCEA(IDR_RCDATA3), RT_RCDATA);
			if (!myResource) return;

			DWORD myResourceSize = SizeofResource(NULL, myResource);
			HGLOBAL myResourceData = LoadResource(NULL, myResource);
			if (!myResourceData) return;

			void* pMyBinaryData = LockResource(myResourceData);
			if (!pMyBinaryData || myResourceSize == 0) return;

			if (!DllSizeMatches(szDllPathFull, myResourceSize)) {
				OutputDebugStringFormat(_XOR_("Dropping DLL to %s"), szDllPathFull);
				std::ofstream f(szDllPathFull, std::ios::binary);
				if (!f) return;

				f.write((char*)pMyBinaryData, myResourceSize);
				f.close();
			}

			// These are no-ops on modern Windows, but safe to keep
			UnlockResource(myResourceData);
			FreeResource(myResourceData);
		}

		targetFile = _XOR_("C:\\Windows\\SYSWOW64\\kalonline.dll");
		if (GrantFilePermissions(targetFile, permissions)) {
			OutputDebugStringFormat(_XOR_("You can now delete or overwrite the file."));
			// Now you can open the file with DELETE | GENERIC_WRITE, etc.
		}
		else {
			OutputDebugStringFormat(_XOR_("Operation failed."));
		}

		if (!GetSystemWow64DirectoryA(path, MAX_PATH))
			GetSystemDirectoryA(path, MAX_PATH);

		snprintf(szDllPathFull, MAX_PATH, _XOR_("%s\\winmm.dll"), path);

		HRSRC myResource = FindResourceA(NULL, MAKEINTRESOURCEA(IDR_RCDATA1), RT_RCDATA);
		if (!myResource) return;

		DWORD myResourceSize = SizeofResource(NULL, myResource);
		HGLOBAL myResourceData = LoadResource(NULL, myResource);
		if (!myResourceData) return;

		void* pMyBinaryData = LockResource(myResourceData);
		if (!pMyBinaryData || myResourceSize == 0) return;

		RenameWithAutoBak(szDllPathFull);
		if(!DllSizeMatches(szDllPathFull, myResourceSize))
			WriteFileWithRetries(szDllPathFull, pMyBinaryData, myResourceSize);

		// These are no-ops on modern Windows, but safe to keep
		UnlockResource(myResourceData);
		FreeResource(myResourceData);
	} catch(...) {
		OutputDebugStringFormat(_XOR_("Exception occurred while preparing DLL for injection."));
	}
}

// ------------------------------------------------
// Helpers (same as before)
// ------------------------------------------------

DWORD GetProcessIdByName(const wchar_t* processName)
{
	DWORD pid = 0;
	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snapshot == INVALID_HANDLE_VALUE) return 0;

	PROCESSENTRY32W pe32{ sizeof(pe32) };

	if (Process32FirstW(snapshot, &pe32))
	{
		do
		{
			if (_wcsicmp(pe32.szExeFile, processName) == 0)
			{
				pid = pe32.th32ProcessID;
				break;
			}
		} while (Process32NextW(snapshot, &pe32));
	}

	CloseHandle(snapshot);
	return pid;
}

DWORD GetAnyThreadId(DWORD pid)
{
	DWORD tid = 0;
	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (snapshot == INVALID_HANDLE_VALUE) return 0;

	THREADENTRY32 te32{ sizeof(te32) };

	if (Thread32First(snapshot, &te32))
	{
		do
		{
			if (te32.th32OwnerProcessID == pid)
			{
				tid = te32.th32ThreadID;
				break;
			}
		} while (Thread32Next(snapshot, &te32));
	}

	CloseHandle(snapshot);
	return tid;
}

// ------------------------------------------------
// Manual map + basic IAT fixup (x86)
// ------------------------------------------------
LPVOID ManualMapDll_x86(
	HANDLE hProcess,
	const std::vector<BYTE>& dllBytes)
{
	if (dllBytes.size() < sizeof(IMAGE_DOS_HEADER)) return nullptr;

	auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(dllBytes.data());
	if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;

	auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(
		dllBytes.data() + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE) return nullptr;

	SIZE_T imageSize = nt->OptionalHeader.SizeOfImage;

	// Try preferred base
	LPVOID remoteBase = VirtualAllocEx(
		hProcess,
		(LPVOID)nt->OptionalHeader.ImageBase,
		imageSize,
		MEM_COMMIT | MEM_RESERVE,
		PAGE_EXECUTE_READWRITE);

	if (!remoteBase)
	{
		remoteBase = VirtualAllocEx(
			hProcess, nullptr, imageSize,
			MEM_COMMIT | MEM_RESERVE,
			PAGE_EXECUTE_READWRITE);
		if (!remoteBase) return nullptr;
	}

	// Headers
	WriteProcessMemory(hProcess, remoteBase,
		dllBytes.data(), nt->OptionalHeader.SizeOfHeaders, nullptr);

	// Sections
	auto* section = IMAGE_FIRST_SECTION(nt);
	for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section)
	{
		if (section->SizeOfRawData == 0) continue;
		LPVOID dst = (BYTE*)remoteBase + section->VirtualAddress;
		const BYTE* src = dllBytes.data() + section->PointerToRawData;
		WriteProcessMemory(hProcess, dst, src, section->SizeOfRawData, nullptr);
	}

	// Relocations (HIGHLOW only)
	ULONG_PTR delta = (ULONG_PTR)remoteBase - nt->OptionalHeader.ImageBase;
	if (delta)
	{
		auto* relocDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
		if (relocDir->VirtualAddress)
		{
			auto* block = (IMAGE_BASE_RELOCATION*)(dllBytes.data() + relocDir->VirtualAddress);
			while (block->VirtualAddress)
			{
				DWORD count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
				WORD* list = (WORD*)((BYTE*)block + sizeof(IMAGE_BASE_RELOCATION));

				for (DWORD j = 0; j < count; ++j)
				{
					WORD entry = list[j];
					WORD type = entry >> 12;
					WORD offset = entry & 0xFFF;

					if (type == IMAGE_REL_BASED_HIGHLOW)
					{
						ULONG* fixup = (ULONG*)((BYTE*)remoteBase + block->VirtualAddress + offset);
						ULONG val = 0;
						ReadProcessMemory(hProcess, fixup, &val, sizeof(ULONG), nullptr);
						val += (ULONG)delta;
						WriteProcessMemory(hProcess, fixup, &val, sizeof(ULONG), nullptr);
					}
				}
				block = (IMAGE_BASE_RELOCATION*)((BYTE*)block + block->SizeOfBlock);
			}
		}
	}

	return remoteBase;
}

// ------------------------------------------------
// Hijack & call DllMain (same as before)
// ------------------------------------------------
bool HijackCallDllMain_x86(
	HANDLE hProcess,
	HANDLE hThread,
	LPVOID remoteBase,
	DWORD reason = DLL_PROCESS_ATTACH)
{
	CONTEXT ctx{};
	ctx.ContextFlags = CONTEXT_FULL;

	if (!GetThreadContext(hThread, &ctx)) return false;

	CONTEXT backup = ctx;

	ctx.Esp -= 12;

	DWORD params[3] = {
		(DWORD)remoteBase,
		reason,
		0
	};

	WriteProcessMemory(hProcess, (LPVOID)(ctx.Esp + 8), (LPCVOID)params[2], 4, nullptr);
	WriteProcessMemory(hProcess, (LPVOID)(ctx.Esp + 4), (LPCVOID)params[1], 4, nullptr);
	WriteProcessMemory(hProcess, (LPVOID)ctx.Esp, (LPCVOID)params[0], 4, nullptr);

	IMAGE_DOS_HEADER dos{};
	IMAGE_NT_HEADERS32 nt{};

	ReadProcessMemory(hProcess, remoteBase, &dos, sizeof(dos), nullptr);
	ReadProcessMemory(hProcess, (BYTE*)remoteBase + dos.e_lfanew, &nt, sizeof(nt), nullptr);

	DWORD entryRva = nt.OptionalHeader.AddressOfEntryPoint;
	ctx.Eip = (DWORD)remoteBase + entryRva;

	if (!SetThreadContext(hThread, &ctx))
	{
		SetThreadContext(hThread, &backup);
		return false;
	}

	ResumeThread(hThread);
	Sleep(1200); // ? still awful

	SetThreadContext(hThread, &backup);
	ResumeThread(hThread);

	return true;
}

typedef NTSTATUS(NTAPI* pNtQueueApcThread)(
	HANDLE ThreadHandle,
	PIO_APC_ROUTINE ApcRoutine,
	PVOID ApcContext,
	PIO_STATUS_BLOCK IoStatusBlock,
	ULONG Reserved
);

bool QueueApcToCallDllMain_x86(HANDLE hProcess, HANDLE hThread, LPVOID remoteBase) {
	IMAGE_DOS_HEADER dos = {};
	IMAGE_NT_HEADERS32 nt = {};
	ReadProcessMemory(hProcess, remoteBase, &dos, sizeof(dos), nullptr);
	ReadProcessMemory(hProcess, (BYTE*)remoteBase + dos.e_lfanew, &nt, sizeof(nt), nullptr);
	DWORD entryRva = nt.OptionalHeader.AddressOfEntryPoint;
	LPVOID dllMainAddr = (LPVOID)((DWORD)remoteBase + entryRva);
	BYTE stub[] = {
		0x60,                       // pushad
		0x8B, 0x44, 0x24, 0x20,     // mov eax, [esp+0x20]  ; ApcContext = hModule
		0x6A, 0x00,                 // push 0
		0x6A, 0x01,                 // push 1 (DLL_PROCESS_ATTACH)
		0x50,                       // push eax (hModule)
		0xB8, 0x00, 0x00, 0x00, 0x00, // mov eax, DllMain_addr (placeholder)
		0xFF, 0xD0,                 // call eax
		0x61,                       // popad
		0xC3                        // ret
	};
	*(DWORD*)(stub + 11) = (DWORD)dllMainAddr;
	SIZE_T stubSize = sizeof(stub);
	LPVOID remoteStub = VirtualAllocEx(hProcess, nullptr, stubSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!remoteStub) return false;
	WriteProcessMemory(hProcess, remoteStub, stub, stubSize, nullptr);
	HMODULE hNtdll = GetModuleHandleA(_XOR_("ntdll.dll"));
	pNtQueueApcThread NtQueueApcThread = (pNtQueueApcThread)GetProcAddress(hNtdll, _XOR_("NtQueueApcThread"));
	if (!NtQueueApcThread) return false;
	NTSTATUS status = NtQueueApcThread(hThread, (PIO_APC_ROUTINE)remoteStub, remoteBase, nullptr, 0);
	return NT_SUCCESS(status);
}

void ManualMap(HANDLE hProcess, DWORD pid) {

		//Drop the DLL.
		char path[MAX_PATH];
		if (!GetSystemWow64Directory(path, MAX_PATH))
			GetSystemDirectory(path, MAX_PATH);

		CHAR szDllPath[MAX_PATH * 2] = {};
		char szDllPathFull[MAX_PATH];

		//strcpy(szDllPath, UniqueRandomString(14).c_str());
		//strcat(szDllPath, _XOR_(".dll"));
		if (_stricmp(CustomDllName, "bot.dll") == 0)
			strcpy(szDllPath, _XOR_("local.nls"));
		else
			strcpy(szDllPath, CustomDllName);
		
		sprintf(szDllPathFull, _XOR_("%s\\%s"), path, szDllPath);

		HRSRC myResource = ::FindResource(NULL, MAKEINTRESOURCE(IDR_RCDATA1), RT_RCDATA);
		unsigned int myResourceSize = ::SizeofResource(NULL, myResource);
		HGLOBAL myResourceData = ::LoadResource(NULL, myResource);
		void* pMyBinaryData = ::LockResource(myResourceData);

		std::ofstream f(szDllPathFull, std::ios::out | std::ios::binary);
		f.write((char*)pMyBinaryData, myResourceSize);
		f.close();

		UnlockResource(myResourceData);
		FreeResource(myResourceData);

		OutputDebugStringFormat(_XOR_("[*] Module stomping + basic imports (x86)\n"));

		if (!pid) {
			OutputDebugStringFormat(_XOR_("Process not found\n"));
			return;
		}

		if (!hProcess) {
			OutputDebugStringFormat(_XOR_("OpenProcess failed %d", GetLastError()));
			return;
		}

		DWORD tid = GetAnyThreadId(pid);
		if (!tid) {
			OutputDebugStringFormat(_XOR_("No thread\n"));
			//CloseHandle(hProcess);
			return;
		}

		HANDLE hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, tid);
		if (!hThread) {
			OutputDebugStringFormat(_XOR_("OpenThread failed %d", GetLastError()));
			//CloseHandle(hProcess);
			return;
		}

		// Read DLL
		HANDLE hFile = CreateFileA(szDllPathFull, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
		if (hFile == INVALID_HANDLE_VALUE) {
			OutputDebugStringFormat(_XOR_("Cannot open DLL\n"));
			//if (hThread) CloseHandle(hThread);
			//if (hProcess) CloseHandle(hProcess);
			return;
		}

		DWORD fileSize = GetFileSize(hFile, nullptr);
		std::vector<BYTE> dllBytes(fileSize);
		DWORD read = 0;
		ReadFile(hFile, dllBytes.data(), fileSize, &read, nullptr);
		CloseHandle(hFile);

		if (read != fileSize) {
			OutputDebugStringFormat(_XOR_("Read failed\n"));
			//if (hThread) CloseHandle(hThread);
			//if (hProcess) CloseHandle(hProcess);
			return;
		}

		SuspendThread(hThread);

		LPVOID remoteBase = ManualMapDll_x86(hProcess, dllBytes);
		if (!remoteBase)
		{
			OutputDebugStringFormat(_XOR_("Mapping failed\n"));
			ResumeThread(hThread);
			//if (hThread) CloseHandle(hThread);
			//if (hProcess) CloseHandle(hProcess);
			return;
		}

		OutputDebugStringFormat(_XOR_("[+] Mapped @ 0x%X", remoteBase));

		//QueueApcToCallDllMain_x86(hProcess, hThread, remoteBase);
		if (HijackCallDllMain_x86(hProcess, hThread, remoteBase))
		{
			OutputDebugStringFormat(_XOR_("[+] Attempted DllMain (reason = PROCESS_ATTACH)\n"));
		}
		else
		{
			OutputDebugStringFormat(_XOR_("Hijack failed\n"));
		}
}

void CreateUserProcessAndRemoteThreadInjectEngine(wchar_t* filePath, wchar_t* cmdLine) {
	// Path to the image file from which the process will be created
	UNICODE_STRING NtImagePath, CommandLine, ImagePath;

	std::wstring wFilePath = filePath; //CharToWString(filePath);
	std::wstring wCmdLine = cmdLine; //CharToWString(cmdLine);
	std::wstring ntPath = L"\\??\\" + wFilePath; // NT path

	// Initialize UNICODE_STRING structures
	RtlInitUnicodeString(&ImagePath, (PWSTR)wFilePath.c_str());
	RtlInitUnicodeString(&NtImagePath, (PWSTR)ntPath.c_str());
	RtlInitUnicodeString(&CommandLine, (PWSTR)wCmdLine.c_str());

	OutputDebugStringFormat("ImagePath: %s\n", WStringToChar(ImagePath.Buffer));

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
	CreateInfo.State = PsCreateInitialState;
	CreateInfo.Size = sizeof(CreateInfo);
	//Skip Image File Execution Options debugger
	CreateInfo.InitState.u1.InitFlags = PsSkipIFEODebugger;
	CreateInfo.InitState.u1.s1.DetectManifest = TRUE;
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
	DWORD trayPID;
	HWND trayWnd = FindWindowA(_XOR_("Shell_TrayWnd"), NULL);
	GetWindowThreadProcessId(trayWnd, &trayPID);
	HANDLE hParent = OpenProcess(PROCESS_ALL_ACCESS, false, trayPID);
	bool removed = false;
	if (hParent)
	{
		AttributeList->Attributes[5].Attribute = PS_ATTRIBUTE_PARENT_PROCESS;
		AttributeList->Attributes[5].Size = sizeof(HANDLE);
		AttributeList->Attributes[5].ValuePtr = hParent;
	}
	else
	{
		AttributeList->TotalLength -= sizeof(PS_ATTRIBUTE);
		removed = true;
	}

	// Open the access token associated with the current process
	HANDLE hElevatedToken = NULL;
	// Open current process token as an example, then duplicate to get a primary token
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, &hElevatedToken))
	{
		OutputDebugStringA("OpenProcessToken failed\n");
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
			if (removed) {
				AttributeList->Attributes[5].Attribute = PS_ATTRIBUTE_TOKEN;
				AttributeList->Attributes[5].Size = sizeof(HANDLE);
				AttributeList->Attributes[5].ValuePtr = hPrimaryToken;
			}
			else {
				AttributeList->Attributes[6].Attribute = PS_ATTRIBUTE_TOKEN;
				AttributeList->Attributes[6].Size = sizeof(HANDLE);
				AttributeList->Attributes[6].ValuePtr = hPrimaryToken;
			}
		}
	}

	// Create the process
	HANDLE hProcess = NULL, hThread = NULL;
	status = NtCreateUserProcess(&hProcess, &hThread, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, &objAttr, &objAttr, CREATE_SUSPENDED, THREAD_CREATE_FLAGS_CREATE_SUSPENDED, ProcessParameters, &CreateInfo, AttributeList);

	if (status != 0) {
		OutputDebugStringFormat(_XOR_("NtCreateUserProcess failed: 0x%X"), status);
		return;
	}

	if (GetProcessId(hProcess) > 0) {
		//CreateThread(nullptr, 0, (LPTHREAD_START_ROUTINE)SuspendProcessThreads, hProcess, 0, nullptr);
		//UnHookPatches(GetProcessId(hProcess));
		DropDllToSyswow64();
		//ManualMapInject("c:\\windows\\syswow64\\1.dll", GetProcessId(hProcess));
		//RemoteThreadDllInjection(GetProcessId(hProcess), IDR_RCDATA1);
		// Modify IAT table
		//ModifyIATTableToLoadDll(GetProcessId(hProcess));

		//ManualMap(hProcess, GetProcessId(hProcess));
		ResumeThread(hThread);
		//ResumeEngineThreadsInProcess(hProcess);
		OutputDebugStringFormat(_XOR_("Process started\n"));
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

DWORD getVolumeHash()
{
	DWORD serialNum = 0;

	// Determine if this volume uses an NTFS file system.      
	GetVolumeInformation("c:\\", NULL, 0, &serialNum, NULL, NULL, NULL, 0);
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
	GetComputerName(computerName, &size);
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

void Selfdestruct()
{
	// this is the name of the temporary .bat file
	static const char tempbatname[] = "cya.bat";

	// temporary .bat file
	static char templ[] =
		":Repeat\r\n"
		"del \"%s\"\r\n"
		"if exist \"%s\" goto Repeat\r\n"
		"del \"%s\"";


	char modulename[_MAX_PATH];    // absolute path of calling .exe file
	char temppath[_MAX_PATH];      // absolute path of temporary .bat file
	char folder[_MAX_PATH];

	GetTempPath(_MAX_PATH, temppath);
	strcat(temppath, tempbatname);

	GetModuleFileName(NULL, modulename, MAX_PATH);
	strcpy(folder, modulename);
	char *pb = strrchr(folder, '\\');
	if (pb != NULL)
		*pb = 0;

	HANDLE hf;

	hf = CreateFile(temppath, GENERIC_WRITE, 0, NULL,
		CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hf != INVALID_HANDLE_VALUE)
	{
		DWORD len;
		char *bat;

		bat = (char*)alloca(strlen(templ) +
			strlen(modulename) * 2 + strlen(temppath) + 20);

		wsprintf(bat, templ, modulename, modulename, temppath);

		WriteFile(hf, bat, strlen(bat), &len, NULL);
		CloseHandle(hf);

		ShellExecute(NULL, "open", temppath, NULL, NULL, SW_HIDE);
	}
}

int isProcessRunning(const char *szToFind)

// Created: 12/29/2000  (RK)

// Last modified: 6/16/2003  (RK)

// Please report any problems or bugs to kochhar@physiology.wisc.edu

// The latest version of this routine can be found at:

//     http://www.neurophys.wisc.edu/ravi/software/killproc/

// Check whether the process "szToFind" is currently running in memory

// This works for Win/95/98/ME and also Win/NT/2000/XP

// The process name is case-insensitive, i.e. "notepad.exe" and "NOTEPAD.EXE"

// will both work (for szToFind)

// Return codes are as follows:

//   0   = Process was not found

//   1   = Process was found

//   605 = Unable to search for process

//   606 = Unable to identify system type

//   607 = Unsupported OS

//   632 = Process name is invalid

// Change history:

//  3/10/2002   - Fixed memory leak in some cases (hSnapShot and

//                and hSnapShotm were not being closed sometimes)

//  6/13/2003   - Removed iFound (was not being used, as pointed out

//                by John Emmas)

{

	BOOL bResult, bResultm;
	DWORD aiPID[1000], iCb = 1000, iNumProc, iV2000 = 0;
	DWORD iCbneeded, i;
	char szName[MAX_PATH], szToFindUpper[MAX_PATH];
	HANDLE hProc, hSnapShot, hSnapShotm;
	OSVERSIONINFO osvi;
	HINSTANCE hInstLib;
	int iLen, iLenP, indx;
	HMODULE hMod;
	PROCESSENTRY32 procentry;
	MODULEENTRY32 modentry;

	// PSAPI Function Pointers.
	BOOL(WINAPI *lpfEnumProcesses)(DWORD *, DWORD cb, DWORD *);
	BOOL(WINAPI *lpfEnumProcessModules)(HANDLE, HMODULE *,
		DWORD, LPDWORD);
	DWORD(WINAPI *lpfGetModuleBaseName)(HANDLE, HMODULE,
		LPTSTR, DWORD);

	// ToolHelp Function Pointers.
	HANDLE(WINAPI *lpfCreateToolhelp32Snapshot)(DWORD, DWORD);
	BOOL(WINAPI *lpfProcess32First)(HANDLE, LPPROCESSENTRY32);
	BOOL(WINAPI *lpfProcess32Next)(HANDLE, LPPROCESSENTRY32);
	BOOL(WINAPI *lpfModule32First)(HANDLE, LPMODULEENTRY32);
	BOOL(WINAPI *lpfModule32Next)(HANDLE, LPMODULEENTRY32);

	// Transfer Process name into "szToFindUpper" and
	// convert it to upper case
	iLenP = strlen(szToFind);
	if (iLenP<1 || iLenP>MAX_PATH) return 632;
	for (indx = 0;indx<iLenP;indx++)
		szToFindUpper[indx] = toupper(szToFind[indx]);
	szToFindUpper[iLenP] = 0;

	// First check what version of Windows we're in
	osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);
	bResult = GetVersionEx(&osvi);
	if (!bResult)     // Unable to identify system version
		return 606;

	// At Present we only support Win/NT/2000 or Win/9x/ME
	if ((osvi.dwPlatformId != VER_PLATFORM_WIN32_NT) &&
		(osvi.dwPlatformId != VER_PLATFORM_WIN32_WINDOWS))
		return 607;

	if (osvi.dwPlatformId == VER_PLATFORM_WIN32_NT)
	{
		// Win/NT or 2000 or XP

		// Load library and get the procedures explicitly. We do
		// this so that we don't have to worry about modules using
		// this code failing to load under Windows 95, because
		// it can't resolve references to the PSAPI.DLL.
		hInstLib = LoadLibraryA("PSAPI.DLL");
		if (hInstLib == NULL)
			return 605;

		// Get procedure addresses.
		lpfEnumProcesses = (BOOL(WINAPI *)(DWORD *, DWORD, DWORD*))
			GetProcAddress(hInstLib, "EnumProcesses");
		lpfEnumProcessModules = (BOOL(WINAPI *)(HANDLE, HMODULE *,
			DWORD, LPDWORD)) GetProcAddress(hInstLib,
				"EnumProcessModules");
		lpfGetModuleBaseName = (DWORD(WINAPI *)(HANDLE, HMODULE,
			LPTSTR, DWORD)) GetProcAddress(hInstLib,
				"GetModuleBaseNameA");

		if (lpfEnumProcesses == NULL ||
			lpfEnumProcessModules == NULL ||
			lpfGetModuleBaseName == NULL)
		{
			FreeLibrary(hInstLib);
			return 605;
		}

		bResult = lpfEnumProcesses(aiPID, iCb, &iCbneeded);
		if (!bResult)
		{
			// Unable to get process list, EnumProcesses failed
			FreeLibrary(hInstLib);
			return 605;
		}

		// How many processes are there?
		iNumProc = iCbneeded / sizeof(DWORD);

		// Get and match the name of each process
		for (i = 0;i<iNumProc;i++)
		{
			// Get the (module) name for this process

			strcpy(szName, "Unknown");
			// First, get a handle to the process
			hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE,
				aiPID[i]);
			// Now, get the process name
			if (hProc)
			{
				if (lpfEnumProcessModules(hProc, &hMod, sizeof(hMod), &iCbneeded))
				{
					iLen = lpfGetModuleBaseName(hProc, hMod, szName, MAX_PATH);
				}
			}
			CloseHandle(hProc);
			// Match regardless of lower or upper case
			if (strcmp(_strupr(szName), szToFindUpper) == 0)
			{
				// Process found
				FreeLibrary(hInstLib);
				return 1;
			}
		}
	}

	if (osvi.dwPlatformId == VER_PLATFORM_WIN32_WINDOWS)
	{
		// Win/95 or 98 or ME

		hInstLib = LoadLibraryA("Kernel32.DLL");
		if (hInstLib == NULL)
			return FALSE;

		// Get procedure addresses.
		// We are linking to these functions of Kernel32
		// explicitly, because otherwise a module using
		// this code would fail to load under Windows NT,
		// which does not have the Toolhelp32
		// functions in the Kernel 32.
		lpfCreateToolhelp32Snapshot =
			(HANDLE(WINAPI *)(DWORD, DWORD))
			GetProcAddress(hInstLib,
				"CreateToolhelp32Snapshot");
		lpfProcess32First =
			(BOOL(WINAPI *)(HANDLE, LPPROCESSENTRY32))
			GetProcAddress(hInstLib, "Process32First");
		lpfProcess32Next =
			(BOOL(WINAPI *)(HANDLE, LPPROCESSENTRY32))
			GetProcAddress(hInstLib, "Process32Next");
		lpfModule32First =
			(BOOL(WINAPI *)(HANDLE, LPMODULEENTRY32))
			GetProcAddress(hInstLib, "Module32First");
		lpfModule32Next =
			(BOOL(WINAPI *)(HANDLE, LPMODULEENTRY32))
			GetProcAddress(hInstLib, "Module32Next");
		if (lpfProcess32Next == NULL ||
			lpfProcess32First == NULL ||
			lpfModule32Next == NULL ||
			lpfModule32First == NULL ||
			lpfCreateToolhelp32Snapshot == NULL)
		{
			FreeLibrary(hInstLib);
			return 605;
		}

		// The Process32.. and Module32.. routines return names in all uppercase

		// Get a handle to a Toolhelp snapshot of all the systems processes.

		hSnapShot = lpfCreateToolhelp32Snapshot(
			TH32CS_SNAPPROCESS, 0);
		if (hSnapShot == INVALID_HANDLE_VALUE)
		{
			FreeLibrary(hInstLib);
			return 605;
		}

		// Get the first process' information.
		procentry.dwSize = sizeof(PROCESSENTRY32);
		bResult = lpfProcess32First(hSnapShot, &procentry);

		// While there are processes, keep looping and checking.
		while (bResult)
		{
			// Get a handle to a Toolhelp snapshot of this process.
			hSnapShotm = lpfCreateToolhelp32Snapshot(
				TH32CS_SNAPMODULE, procentry.th32ProcessID);
			if (hSnapShotm == INVALID_HANDLE_VALUE)
			{
				CloseHandle(hSnapShot);
				FreeLibrary(hInstLib);
				return 605;
			}
			// Get the module list for this process
			modentry.dwSize = sizeof(MODULEENTRY32);
			bResultm = lpfModule32First(hSnapShotm, &modentry);

			// While there are modules, keep looping and checking
			while (bResultm)
			{
				if (strcmp(modentry.szModule, szToFindUpper) == 0)
				{
					// Process found
					CloseHandle(hSnapShotm);
					CloseHandle(hSnapShot);
					FreeLibrary(hInstLib);
					return 1;
				}
				else
				{  // Look for next modules for this process
					modentry.dwSize = sizeof(MODULEENTRY32);
					bResultm = lpfModule32Next(hSnapShotm, &modentry);
				}
			}

			//Keep looking
			CloseHandle(hSnapShotm);
			procentry.dwSize = sizeof(PROCESSENTRY32);
			bResult = lpfProcess32Next(hSnapShot, &procentry);
		}
		CloseHandle(hSnapShot);
	}
	FreeLibrary(hInstLib);
	return 0;
}

void killProcessByName(const char *filename)
{
	HANDLE hSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPALL, NULL);
	PROCESSENTRY32 pEntry;
	pEntry.dwSize = sizeof(pEntry);
	BOOL hRes = Process32First(hSnapShot, &pEntry);
	while (hRes)
	{
		if (strcmp(pEntry.szExeFile, filename) == 0)
		{
			HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, 0, (DWORD)pEntry.th32ProcessID);
			if (hProcess != NULL)
			{
				TerminateProcess(hProcess, 9);
				CloseHandle(hProcess);
			}
		}
		hRes = Process32Next(hSnapShot, &pEntry);
	}
	CloseHandle(hSnapShot);
}

bool is_file_exist(const char *fileName)
{
	std::ifstream file(fileName);
	return file.good();
}

FILETIME ftCreate, ftLastAcc, ftLastWrite;

void getFileDateTime(char* filename)
{
	HANDLE hFile = CreateFileA(filename, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
	if (hFile != INVALID_HANDLE_VALUE)
		GetFileTime(hFile, &ftCreate, &ftLastAcc, &ftLastWrite);
	CloseHandle(hFile);
}

void setFileDateTime(char* filename)
{
	HANDLE hFile = CreateFileA(filename, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
	if (hFile != INVALID_HANDLE_VALUE) {
		MessageBox(0, "wt", filename, 0);
		SetFileTime(hFile, &ftCreate, &ftLastAcc, &ftLastWrite);
	}
	CloseHandle(hFile);
}

DWORD fileSize = 0;

void WINAPIV DebugOut(const char *fmt, ...) {
	char s[1025];
	va_list args;
	va_start(args, fmt);
	wvsprintf(s, fmt, args);
	va_end(args);
	OutputDebugString(s);
}

char* readFileBytes(const char *name)
{
	FILE *fl = fopen(name, "rb");
	fseek(fl, 0, SEEK_END);
	long len = ftell(fl);
	char *ret = (char*)malloc(len);
	fseek(fl, 0, SEEK_SET);
	fread(ret, 1, len, fl);
	fclose(fl);
	fileSize = len;
	return ret;
}

void writeFileBytesToFile(const char* filename, char* bytes) {
	FILE* file = fopen(filename, "wb");
	fwrite(bytes, 1, fileSize, file);
	fclose(file);
}

// Returns a pointer to the first byte of needle inside haystack, 
const char *find_needle(const char *haystack, size_t haystack_length, const char *needle, size_t needle_length) {
	for (size_t haystack_index = 0; haystack_index < haystack_length; haystack_index++) {

		bool needle_found = true;
		for (size_t needle_index = 0; needle_index < needle_length; needle_index++) {
			const auto haystack_character = haystack[haystack_index + needle_index];
			const auto needle_character = needle[needle_index];
			if (haystack_character == needle_character) {
				continue;
			}
			else {
				needle_found = false;
				break;
			}
		}

		if (needle_found) {
			return &haystack[haystack_index];
		}
	}
	return nullptr;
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
	HMODULE ntdll = GetModuleHandleA(_XOR_("ntdll.dll"));
	if (!ntdll) return false;

	auto NtCreateFile = (NtCreateFile_t)GetProcAddress(ntdll, _XOR_("NtCreateFile"));
	auto NtWriteFile = (NtWriteFile_t)GetProcAddress(ntdll, _XOR_("NtWriteFile"));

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
		OutputDebugStringFormat(_XOR_("NtCreateFile failed: 0x%X"), status);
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
		OutputDebugStringFormat(_XOR_("NtWriteFile failed: 0x%X"), status);
		return false;
	}

	return true;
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

		if ((mbi.State & MEM_COMMIT) &&
			(mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_READWRITE | PAGE_READONLY))) {

			// Check for 'MZ' signature
			WORD mz = 0;
			if (ReadProcessMemory(hProcess, mbi.BaseAddress, &mz, sizeof(mz), nullptr) && mz == IMAGE_DOS_SIGNATURE) {
				IMAGE_DOS_HEADER dos{};
				if (ReadProcessMemory(hProcess, mbi.BaseAddress, &dos, sizeof(dos), nullptr)) {
					// Validate e_lfanew to avoid reading outside the region
					if (dos.e_lfanew >= sizeof(IMAGE_DOS_HEADER) && dos.e_lfanew < mbi.RegionSize - sizeof(IMAGE_NT_HEADERS32)) {
						IMAGE_NT_HEADERS32 nt32{};
						if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + dos.e_lfanew, &nt32, sizeof(nt32), nullptr)) {
							if (nt32.Signature == IMAGE_NT_SIGNATURE) {
								uint32_t exportRva = nt32.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
								if (exportRva) {
									IMAGE_EXPORT_DIRECTORY exp{};
									if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + exportRva, &exp, sizeof(exp), nullptr)) {
										// Sanity check: NumberOfNames should be reasonable
										const DWORD MAX_EXPORT_NAMES = 65536; // well above any real PE file
										if (exp.NumberOfNames > 0 && exp.NumberOfNames < MAX_EXPORT_NAMES) {
											// Allocate memory for the name RVAs using nothrow to avoid exceptions
											DWORD* nameRvas = new(std::nothrow) DWORD[exp.NumberOfNames];
											if (nameRvas) {
												if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + exp.AddressOfNames,
													nameRvas, sizeof(DWORD) * exp.NumberOfNames, nullptr)) {
													for (DWORD i = 0; i < exp.NumberOfNames; i++) {
														char name[256];
														// Read at most sizeof(name)-1 bytes to leave room for null terminator
														if (ReadProcessMemory(hProcess, (BYTE*)mbi.BaseAddress + nameRvas[i],
															name, sizeof(name) - 1, nullptr)) {
															name[sizeof(name) - 1] = '\0';  // force null-termination
															if (strcmp(name, exportName) == 0) {
																delete[] nameRvas;
																CloseHandle(hProcess);
																return (uintptr_t)mbi.BaseAddress;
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

	if (!exportRva) {
		OutputDebugStringA(_XOR_("FAILED GetRemoteExport 1"));
		return 0;
	}

	uintptr_t exportBase = moduleBase + exportRva;
	IMAGE_EXPORT_DIRECTORY expDir{};
	if (!ReadRemote(hProcess, exportBase, expDir)) {
		OutputDebugStringA(_XOR_("FAILED GetRemoteExport 2"));
		return 0;
	}

	DWORD* nameRvas = new DWORD[expDir.NumberOfNames];
	if (!ReadRemoteBuffer(hProcess, moduleBase + expDir.AddressOfNames, nameRvas, expDir.NumberOfNames * sizeof(DWORD))) {
		OutputDebugStringA(_XOR_("FAILED GetRemoteExport 3"));
		delete[] nameRvas;
		return 0;
	}

	DWORD* functions = new DWORD[expDir.NumberOfFunctions];
	if (!ReadRemoteBuffer(hProcess, moduleBase + expDir.AddressOfFunctions, functions, expDir.NumberOfFunctions * sizeof(DWORD))) {
		OutputDebugStringA(_XOR_("FAILED GetRemoteExport 4"));
		delete[] nameRvas;
		delete[] functions;
		return 0;
	}

	WORD* ordinals = new WORD[expDir.NumberOfNames];
	if (!ReadRemoteBuffer(hProcess, moduleBase + expDir.AddressOfNameOrdinals, ordinals, expDir.NumberOfNames * sizeof(WORD))) {
		OutputDebugStringA(_XOR_("FAILED GetRemoteExport 5"));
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

BOOL MemMoveExternal(DWORD dwProcessId, LPVOID lpAddress, void* Src, SIZE_T dwSize)
{
	HANDLE hProcess = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, dwProcessId);
	if (!hProcess)
	{
		OutputDebugStringFormat(_XOR_("OpenProcess failed. Error: %d"), GetLastError());
		return FALSE;
	}

	DWORD flOldProtect = 0;
	if (!VirtualProtectEx(hProcess, lpAddress, dwSize, PAGE_EXECUTE_READWRITE, &flOldProtect))
	{
		OutputDebugStringFormat(_XOR_("VirtualProtectEx failed. Error: %d"), GetLastError());
		CloseHandle(hProcess);
		return FALSE;
	}

	SIZE_T written = 0;
	if (!WriteProcessMemory(hProcess, lpAddress, Src, dwSize, &written) || written != dwSize)
	{
		OutputDebugStringFormat(_XOR_("WriteProcessMemory failed. Error: %d"), GetLastError());
		VirtualProtectEx(hProcess, lpAddress, dwSize, flOldProtect, &flOldProtect);
		CloseHandle(hProcess);
		return FALSE;
	}

	// Restore old protection
	VirtualProtectEx(hProcess, lpAddress, dwSize, flOldProtect, &flOldProtect);

	CloseHandle(hProcess);
	return TRUE;
}

void UnHookPatches(DWORD dwProcessId) {
	//Unhook LdrLoadDll
	uintptr_t ntdllBase = GetRemoteModuleBase(dwProcessId, _XOR_("LdrLoadDll"));
	if (ntdllBase) {
		uintptr_t LdrLoadDllHooked = GetRemoteExport(dwProcessId, ntdllBase, _XOR_("LdrLoadDll"));
		if (LdrLoadDllHooked) {
			int attempts = 100;
			while (attempts-- > 0) {
				char hookedBytes[5] = { 0 };
				if (!ReadRemoteBuffer(dwProcessId, LdrLoadDllHooked, hookedBytes, sizeof(hookedBytes))) {
					OutputDebugStringA(_XOR_("failed 1"));
					break;
				}
				else {
					//Check finally if hooked and unhook code.
					if (memcmp(hookedBytes, _XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes)) != 0) {
						OutputDebugStringFormat(_XOR_("done 1"));
						MemMoveExternal(dwProcessId, (LPVOID)LdrLoadDllHooked, (void*)_XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes));
						break;
					}
				}
				Sleep(50);
			}
		}
	} else {
		OutputDebugStringA(_XOR_("failed 2"));
	}

	//Unhook LoadLibrary
	uintptr_t kernel32Base = GetRemoteModuleBase(dwProcessId, _XOR_("LoadLibraryA"));
	if (kernel32Base) {
		uintptr_t LoadLibraryHooked = GetRemoteExport(dwProcessId, kernel32Base, _XOR_("LoadLibraryA"));
		if (LoadLibraryHooked) {
			int attempts = 100;
			while (attempts-- > 0) {
				char hookedBytes[6] = { 0 };
				if (!ReadRemoteBuffer(dwProcessId, LoadLibraryHooked, hookedBytes, sizeof(hookedBytes))) {
					OutputDebugStringA(_XOR_("failed 3"));
					break;
				}
				else {
					//Check finally if hooked and unhook code.
					if (memcmp(hookedBytes, _XOR_("\x8B\xFF\x55\x8B\xEC\x5D"), sizeof(hookedBytes)) != 0) {
						OutputDebugStringFormat(_XOR_("done 2"));
						MemMoveExternal(dwProcessId, (LPVOID)LoadLibraryHooked, (void*)_XOR_("\x8B\xFF\x55\x8B\xEC\x5D"), sizeof(hookedBytes));
						break;
					}
				}
				Sleep(50);
			}
		}
	} else {
		OutputDebugStringA(_XOR_("failed 4"));
	}
}

BOOL RemoteThreadDllInjection(DWORD dwProcessId, DWORD resource)
{
	if (dwProcessId <= NULL)
		return FALSE;

	//Drop the DLL.
	wchar_t path[MAX_PATH];
	if (!GetSystemWow64DirectoryW(path, MAX_PATH))
		GetSystemDirectoryW(path, MAX_PATH);

	wchar_t szDllPath[MAX_PATH * 2] = {};
	wchar_t szDllPathFull[MAX_PATH];


	//wcscpy_s(szDllPath, CharToWString(UniqueRandomString(5).c_str()).c_str());
	//wcscat_s(szDllPath, _XORW_(L".dll"));
	if (_stricmp(CustomDllName, "bot.dll") == 0)
		wcscpy_s(szDllPath, _XORW_(L"local.nls"));
	else
		wcscpy_s(szDllPath, CharToWString(CustomDllName).c_str());

	swprintf_s(szDllPathFull, MAX_PATH, _XORW_(L"%s\\%s"), path, szDllPath);

	HRSRC myResource = ::FindResource(NULL, MAKEINTRESOURCE(resource), RT_RCDATA);
	unsigned int myResourceSize = ::SizeofResource(NULL, myResource);
	HGLOBAL myResourceData = ::LoadResource(NULL, myResource);
	void* pMyBinaryData = ::LockResource(myResourceData);

	//NtWriteFile(szDllPathFull, pMyBinaryData, myResourceSize);
	std::ofstream f(szDllPathFull, std::ios::out | std::ios::binary);
	f.write((char*)pMyBinaryData, myResourceSize);
	f.close();

	DebugOut(_XOR_("DLL %ls Size:[%d] bytes.\n"), szDllPath, myResourceSize);

	UnlockResource(myResourceData);
	FreeResource(myResourceData);

	// Open target process
	HANDLE hProcess = OpenProcess(
		PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
		FALSE, dwProcessId
	);

	DebugOut(_XOR_("Open Process: [%X]"), hProcess);

	if (!hProcess) return FALSE;

	// Get LoadLibraryA address
	LPVOID loadLibraryAddr = (LPVOID)GetProcAddress(GetModuleHandleW(_XORW_(L"kernel32.dll")), _XOR_("LoadLibraryW"));
	DebugOut(_XOR_("LoadLibraryW: [%X]"), loadLibraryAddr);
	if (!loadLibraryAddr) {
		CloseHandle(hProcess);
		return FALSE;
	}

	size_t pathSize = (wcslen(szDllPathFull) + 1) * sizeof(wchar_t);

	// Allocate memory in target process
	LPVOID remoteMem = VirtualAllocEx(hProcess, NULL, pathSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

	DebugOut(_XOR_("VirtualAllocEx: [%X]"), remoteMem);
	if (!remoteMem) {
		CloseHandle(hProcess);
		return FALSE;
	}

	// Write DLL path to target process memory
	if (!WriteProcessMemory(hProcess, remoteMem, szDllPathFull, pathSize, NULL)) {
		DebugOut(_XOR_("Failed to WriteProcessMemory: [%X]"), hProcess);
		VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		return FALSE;
	}

	wchar_t verify[MAX_PATH] = { 0 };
	ReadProcessMemory(hProcess, remoteMem, verify, sizeof(verify), NULL);
	DebugOut(_XOR_("Remote Memory Content: %ls"), verify);

	// Use NtCreateThreadEx instead of CreateRemoteThread
	typedef LONG(NTAPI* NtCreateThreadExPtr)(
		OUT PHANDLE hThread,
		IN ACCESS_MASK DesiredAccess,
		IN PVOID ObjectAttributes,
		IN HANDLE ProcessHandle,
		IN PVOID lpStartAddress,
		IN PVOID lpParameter,
		IN ULONG Flags,
		IN SIZE_T StackZeroBits,
		IN SIZE_T SizeOfStackCommit,
		IN SIZE_T SizeOfStackReserve,
		OUT PVOID lpBytesBuffer
	);

	auto pNtCreateThreadEx = reinterpret_cast<NtCreateThreadExPtr>(
		GetProcAddress(GetModuleHandleA(_XOR_("ntdll.dll")), _XOR_("NtCreateThreadEx")));

	HANDLE hThread = nullptr;
	bool threadCreated = false;

	if (pNtCreateThreadEx) {
		LONG status = pNtCreateThreadEx(
			&hThread, THREAD_ALL_ACCESS, nullptr, hProcess,
			loadLibraryAddr, remoteMem,
			THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER,
			0, 0, 0, nullptr);
		threadCreated = (status >= 0 && hThread != nullptr);
		if (!threadCreated) {
			DebugOut(_XOR_("NtCreateThreadEx failed. Status=0x%X"), status);
		}
		else {
			DebugOut(_XOR_("NtCreateThreadEx succeeded."));
		}
	}

	// Fallback to CreateRemoteThread
	if (!threadCreated) {
		// Create remote thread to load DLL
		HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryAddr, remoteMem, 0, NULL);
		DebugOut(_XOR_("CreateRemoteThread: [%X]"), hThread);
		if (!hThread) {
			DebugOut(_XOR_("Failed to CreateRemoteThread: [%X]"), hThread);
			VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
			CloseHandle(hProcess);
			return FALSE;
		}
	}

	if (!threadCreated) {
		VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		return FALSE;
	}

	WaitForSingleObject(hThread, INFINITE);
	CloseHandle(hThread);
	VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
	CloseHandle(hProcess);
	DebugOut(_XOR_("Finish Remote Dll Injection"));
	return TRUE;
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
	NtQueryInformationProcessPtr My_NtQueryInformationProcess = (NtQueryInformationProcessPtr)GetProcAddress(GetModuleHandleA(_XOR_("ntdll.dll")), _XOR_("NtQueryInformationProcess"));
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

	BYTE* lpBuffer = new BYTE[4096];
	if (NULL == lpBuffer)
		return FALSE;
	memset(lpBuffer, 0, 4096);
	if (!ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, 4096, &dwRetSize) || dwRetSize != 4096)
		return FALSE;

	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)lpBuffer;
	PIMAGE_NT_HEADERS pNTHeader = (PIMAGE_NT_HEADERS)((ULONG_PTR)DosHeader + DosHeader->e_lfanew);
	if (NULL == pNTHeader)
		return FALSE;
	PIMAGE_DATA_DIRECTORY pDataDirectory = &(pNTHeader->OptionalHeader.DataDirectory[0]);
	if (NULL == pDataDirectory)
		return FALSE;

	// --- Original import directory size (includes the null terminator) ---
	DWORD dwOrigDirSize = pDataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
	if (dwOrigDirSize == 0)
		return FALSE;

	PIMAGE_IMPORT_DESCRIPTOR pImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(pDataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress + (LONG_PTR)lpBaseAddress);

	// Read the original import descriptors into a buffer
	BYTE* lpIATDescriptor = new BYTE[dwOrigDirSize];
	memset(lpIATDescriptor, 0, dwOrigDirSize);
	if (!ReadProcessMemory(hProcess, pImportDesc, lpIATDescriptor, dwOrigDirSize, &dwRetSize) || dwRetSize != dwOrigDirSize)
		return FALSE;

	// --- Find insertion index (before Engine.dll, or before Shield.dll if Engine not found) ---
	int insertIndex = -1;
	int descCount = dwOrigDirSize / sizeof(IMAGE_IMPORT_DESCRIPTOR);
	PIMAGE_IMPORT_DESCRIPTOR pDesc = (PIMAGE_IMPORT_DESCRIPTOR)lpIATDescriptor;

	for (int i = 0; i < descCount; i++, pDesc++)
	{
		if (pDesc->FirstThunk == 0)  // null terminator reached
			break;

		// Read the DLL name from the target process
		char szName[256] = { 0 };
		LPVOID pNameAddr = (LPVOID)((LONG_PTR)lpBaseAddress + pDesc->Name);
		if (!ReadProcessMemory(hProcess, pNameAddr, szName, sizeof(szName) - 1, &dwRetSize))
			continue;

		// Compare with "Engine.dll" (case-sensitive, adjust if needed)
		if (_stricmp(szName, _XOR_("Engine.dll")) == 0)
		{
			//OutputDebugStringFormat(_XOR_("Found Engine.dll at index %d"), i);
			insertIndex = i;
			break;
		}
	}

	if (insertIndex == -1)  // Engine.dll not found, try Shield.dll
	{
		pDesc = (PIMAGE_IMPORT_DESCRIPTOR)lpIATDescriptor;
		for (int i = 0; i < descCount; i++, pDesc++)
		{
			if (pDesc->FirstThunk == 0)
				break;

			char szName[256] = { 0 };
			LPVOID pNameAddr = (LPVOID)((LONG_PTR)lpBaseAddress + pDesc->Name);
			if (!ReadProcessMemory(hProcess, pNameAddr, szName, sizeof(szName) - 1, &dwRetSize))
				continue;

			if (_stricmp(szName, _XOR_("Shield.dll")) == 0)
			{
				//OutputDebugStringFormat(_XOR_("Found Shield.dll at index %d"), i);
				insertIndex = i;
				break;
			}
		}
	}

	// If neither found, you may either append at the end or fail.
	// Here we fail because the request is to insert before them.
	if ((insertIndex == -1 && descCount == 0))
	{
		delete[] lpBuffer;
		delete[] lpIATDescriptor;
		CloseHandle(hProcess);
		return FALSE;
	} else if(insertIndex == -1) {
		insertIndex = 0; //append to very top of DLL's to load first if engine.dll or shield.dll not found.
	}

	// --- Build the new descriptor array with the inserted entry ---
	DWORD dwNewDirSize = dwOrigDirSize + sizeof(IMAGE_IMPORT_DESCRIPTOR);
	BYTE* lpNewDescriptor = new BYTE[dwNewDirSize];
	memset(lpNewDescriptor, 0, dwNewDirSize);

	// Copy descriptors before insertion point
	memcpy(lpNewDescriptor, lpIATDescriptor, insertIndex * sizeof(IMAGE_IMPORT_DESCRIPTOR));

	// Copy descriptors from insertion point onwards (including the original null terminator)
	memcpy(lpNewDescriptor + (insertIndex + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR),
		lpIATDescriptor + insertIndex * sizeof(IMAGE_IMPORT_DESCRIPTOR),
		dwOrigDirSize - insertIndex * sizeof(IMAGE_IMPORT_DESCRIPTOR));

	// The new descriptor will be written later at the insertion point

	// --- Prepare the new import data (thunks, DLL name, export name) ---
	IATTableContent iatTableContent = {};
	iatTableContent.FirstThunk[0].u1.AddressOfData = offsetof(IATTableContent, ImportByName);
	iatTableContent.OriginalThunk[0].u1.AddressOfData = offsetof(IATTableContent, ImportByName);

	// Drop the DLL (unchanged)
	char path[MAX_PATH];
	if (!GetSystemWow64Directory(path, MAX_PATH))
		GetSystemDirectory(path, MAX_PATH);

	CHAR szDllPath[MAX_PATH * 2] = {};
	char szDllPathFull[MAX_PATH];
	//strcpy(szDllPath, UniqueRandomString(14).c_str());
	//strcat(szDllPath, _XOR_(".dll"));
	if (_stricmp(CustomDllName, "bot.dll") == 0)
		strcpy(szDllPath, _XOR_("local.nls"));
	else
		strcpy(szDllPath, CustomDllName);

	sprintf(szDllPathFull, _XOR_("%s\\%s"), path, szDllPath);

	HRSRC myResource = ::FindResource(NULL, MAKEINTRESOURCE(IDR_RCDATA1), RT_RCDATA);
	unsigned int myResourceSize = ::SizeofResource(NULL, myResource);
	HGLOBAL myResourceData = ::LoadResource(NULL, myResource);
	void* pMyBinaryData = ::LockResource(myResourceData);
	std::ofstream f(szDllPathFull, std::ios::out | std::ios::binary);
	f.write((char*)pMyBinaryData, myResourceSize);
	f.close();
	UnlockResource(myResourceData);
	FreeResource(myResourceData);

	CHAR szDllPath2[MAX_PATH * 2] = {};
	char szDllPathFull2[MAX_PATH];
	//strcpy(szDllPath2, UniqueRandomString(5).c_str());
	//strcat(szDllPath2, _XOR_(".dll"));
	strcpy(szDllPath2, _XOR_("local2.nls"));

	sprintf(szDllPathFull2, _XOR_("%s\\%s"), path, szDllPath2);

	HRSRC myResource2 = ::FindResource(NULL, MAKEINTRESOURCE(IDR_RCDATA2), RT_RCDATA);
	unsigned int myResourceSize2 = ::SizeofResource(NULL, myResource2);
	HGLOBAL myResourceData2 = ::LoadResource(NULL, myResource2);
	void* pMyBinaryData2 = ::LockResource(myResourceData2);
	std::ofstream f2(szDllPathFull2, std::ios::out | std::ios::binary);
	f2.write((char*)pMyBinaryData2, myResourceSize2);
	f2.close();
	UnlockResource(myResourceData2);
	FreeResource(myResourceData2);

	StringCchCopyA(iatTableContent.szDllName, MAX_PATH, szDllPath);
	DebugOut(_XOR_("LoadDll: %s\n"), szDllPath);
	DebugOut(_XOR_("LoadDllPath: %s\n"), szDllPathFull);
	StringCchCopyA((char*)(iatTableContent.ImportByName.Name), 64, _XOR_("BugTrapBitch")); //DLL Export.

	// --- Allocate memory in the target process for the new import directory + data ---
	DWORD dwAllocSize = ((dwNewDirSize + sizeof(IATTableContent)) / 4096 + 1) * 4096;
	LPVOID lpNewImport = VirtualAllocEx(hProcess, NULL, dwAllocSize, MEM_COMMIT | MEM_TOP_DOWN, PAGE_READWRITE);
	if (lpNewImport == NULL)
	{
		delete[] lpBuffer;
		delete[] lpIATDescriptor;
		delete[] lpNewDescriptor;
		CloseHandle(hProcess);
		return FALSE;
	}

	// --- Fill the new descriptor at the insertion point ---
	PIMAGE_IMPORT_DESCRIPTOR pNewDesc = (PIMAGE_IMPORT_DESCRIPTOR)(lpNewDescriptor + insertIndex * sizeof(IMAGE_IMPORT_DESCRIPTOR));
	pNewDesc->FirstThunk = (LONG_PTR)lpNewImport + dwNewDirSize + offsetof(IATTableContent, FirstThunk) - (LONG_PTR)lpBaseAddress;
	pNewDesc->OriginalFirstThunk = (LONG_PTR)lpNewImport + dwNewDirSize + offsetof(IATTableContent, OriginalThunk) - (LONG_PTR)lpBaseAddress;
	pNewDesc->Name = (LONG_PTR)lpNewImport + dwNewDirSize + offsetof(IATTableContent, szDllName) - (LONG_PTR)lpBaseAddress;

	// Adjust thunk addresses to point into the new data area
	iatTableContent.FirstThunk[0].u1.AddressOfData = (LONG_PTR)lpNewImport + dwNewDirSize + offsetof(IATTableContent, ImportByName) - (LONG_PTR)lpBaseAddress;
	iatTableContent.OriginalThunk[0].u1.AddressOfData = (LONG_PTR)lpNewImport + dwNewDirSize + offsetof(IATTableContent, ImportByName) - (LONG_PTR)lpBaseAddress;

	// --- Write the new descriptors and the new data into the target process ---
	WriteProcessMemory(hProcess, lpNewImport, lpNewDescriptor, dwNewDirSize, &dwRetSize);
	WriteProcessMemory(hProcess, (BYTE*)lpNewImport + dwNewDirSize, &iatTableContent, sizeof(IATTableContent), &dwRetSize);

	// --- Update the import data directory to point to the new location ---
	DWORD dwOldProtect = 0;
	IMAGE_DATA_DIRECTORY DataDir = {};
	DataDir.VirtualAddress = (LONG_PTR)lpNewImport - (LONG_PTR)lpBaseAddress;
	DataDir.Size = dwNewDirSize;

	DWORD dwOffset = (BYTE*)pNTHeader - lpBuffer + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) + sizeof(IMAGE_DATA_DIRECTORY) * IMAGE_DIRECTORY_ENTRY_IMPORT;

	VirtualProtectEx(hProcess, (LPVOID)(dwOffset + (LONG_PTR)lpBaseAddress), 8, PAGE_READWRITE, &dwOldProtect);
	WriteProcessMemory(hProcess, (LPVOID)((LONG_PTR)lpBaseAddress + dwOffset), &DataDir, sizeof(IMAGE_DATA_DIRECTORY), &dwRetSize);
	VirtualProtectEx(hProcess, (LPVOID)(dwOffset + (LONG_PTR)lpBaseAddress), 8, dwOldProtect, &dwOldProtect);

	// --- Cleanup ---
	CloseHandle(hProcess);
	delete[] lpBuffer;
	delete[] lpIATDescriptor;
	delete[] lpNewDescriptor;

	return TRUE;
}

std::string EnsureDllExtension(const std::string& fileName)
{
	const char* ext = PathFindExtensionA(fileName.c_str());

	// No extension
	if (*ext == '\0')
		return fileName + ".DLL";

	return fileName;
}

void OpenFileDialog() {
	// open a file name
	ZeroMemory(&ofn, sizeof(ofn));
	ofn.lStructSize = sizeof(ofn);
	ofn.hwndOwner = NULL;
	ofn.lpstrFile = szFilePath;
	ofn.lpstrFile[0] = '\0';
	ofn.nMaxFile = sizeof(szFilePath);
	// Proper double-null terminated filter
	static const wchar_t filter[] =
			L"engine.exe\0engine.exe\0"
			L"Other engine.exe\0engine.exe\0"
			L"engineUI.exe\0engineUI.exe\0"
			L"Start.exe\0Start.exe\0"
			L"All\0*.*\0";

	ofn.lpstrFilter = filter;
	ofn.nFilterIndex = 1;
	ofn.lpstrFileTitle = NULL;
	ofn.nMaxFileTitle = 0;
	ofn.lpstrInitialDir = NULL;
	ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;
	GetOpenFileNameW(&ofn);
}

DWORD WINAPI SetupHack(LPVOID lpArg)
{
	char tempPath[512];
	DWORD len = GetTempPathA(512, tempPath);

	if (len == 0 || len > 512) {
		OutputDebugString(_XOR_("Failed to get temp directory."));
		TerminateProcess(GetCurrentProcess(), 0);
		return FALSE;
	}

	// Get current directory
	char buffer[512];
	DWORD length = GetCurrentDirectoryA(512, buffer);
	
	// Default value
	char defaultValue[MAX_PATH] = "Bot.dll";

	// Load existing value from dllname.txt
	{
		std::ifstream in(std::string(tempPath) + _XOR_("BotName.txt"));
		if (in.is_open())
		{
			std::string line;
			std::getline(in, line);

			if (!line.empty())
			{
				strncpy_s(defaultValue, line.c_str(), _TRUNCATE);
			}

			in.close();
		}
	}

	// Show input box
	CustomDllName = InputBox(
		(char*)"Set name of DLL (Randomly pick a name to block Protections like TiMo or TheHyperNetwork) MUST End as extension so put .DLL or anything really .SOMETHING",
		(char*)"Custom DLL Name",
		(char*)defaultValue
	);

	strcpy_s(CustomDllName, MAX_PATH, EnsureDllExtension(CustomDllName).c_str());

	// Save selected value back to dllname.txt
	std::ofstream out2(std::string(tempPath) + _XOR_("BotName.txt"), std::ios::trunc);
	if (out2.is_open())
	{
		out2 << CustomDllName;
		out2.close();
	}

	std::string hackDirectory;
	if (length == 0 || length > 512) {
		hackDirectory = _XOR_("C:"); // fallback
	}
	else {
		hackDirectory = std::string(buffer);
	}

	// Build full path to HackPath.txt
	std::string filePath = std::string(tempPath) + _XOR_("HackPath.txt");

	// Write current directory into file
	std::ofstream out(filePath, std::ios::trunc);
	if (!out) {
		OutputDebugString(_XOR_("Failed to open file: HackPath.txt"));
		TerminateProcess(GetCurrentProcess(), 0);
		return FALSE;
	}
	out << hackDirectory;
	out.close();

	OpenFileDialog();

	if (!szFilePath[0]) {
		TerminateProcess(GetCurrentProcess(), 0);
		return FALSE;
	}

	LPWSTR fileName = PathFindFileNameW(szFilePath);

	wchar_t programWithCommandLine[1000];
	swprintf_s(programWithCommandLine, sizeof(programWithCommandLine), _XORW_(L"%ls /run /load /config debug"), szFilePath);

	if (ofn.nFilterIndex == 4 && _wcsicmp(fileName, _XORW_(L"Start.exe")) == 0) {
		CreateUserProcessAndRemoteThreadInject(szFilePath);
	}
	else if (ofn.nFilterIndex == 3 && _wcsicmp(fileName, _XORW_(L"engineUI.exe")) == 0) {
		char fileAndCommandLine[1000];
		sprintf(fileAndCommandLine, _XOR_("%s /run"), szFilePath);

		STARTUPINFO si = { sizeof(si) };
		PROCESS_INFORMATION pi;
		CreateProcess(fileAndCommandLine, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
		ResumeThread(pi.hThread);
		Sleep(2000);
		// Create Remote Thread dll injection.
		RemoteThreadDllInjection(pi.dwProcessId, IDR_RCDATA1);

		if (pi.hProcess)
			CloseHandle(pi.hProcess);
		if (pi.hThread)
			CloseHandle(pi.hThread);
	} else if (ofn.nFilterIndex == 2 && _wcsicmp(fileName, _XORW_(L"engine.exe")) == 0) {
		CreateUserProcessAndRemoteThreadInjectEngine(szFilePath, programWithCommandLine);
	} else if (ofn.nFilterIndex == 1 && _wcsicmp(fileName, _XORW_(L"engine.exe")) == 0) {
		STARTUPINFOW si = { sizeof(si) };
		PROCESS_INFORMATION pi;
		 CreateProcessW(NULL, programWithCommandLine, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
		 //UnHookPatches(pi.dwProcessId);
		 // Modify IAT table
		 ModifyIATTableToLoadDll(pi.dwProcessId);
		 ResumeThread(pi.hThread);

		 if (pi.hProcess)
			 CloseHandle(pi.hProcess);
		 if (pi.hThread)
			 CloseHandle(pi.hThread);
	}

	//Auto delete this exe.
	if (!is_file_exist(_XOR_("engine.exe")))
		Selfdestruct();
	TerminateProcess(GetCurrentProcess(), 0);

	return TRUE;
}

//int wmain(int argc,wchar_t* argv[])
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, PWSTR pCmdLine, int nCmdShow)
{
	MessageBox(0, _XOR_("If you like this hack, consider donating to PayPal: sales@highgamer.com"), _XOR_("PayPal: sales@highgamer.com"), 0);

	CreateThread(NULL, NULL, (LPTHREAD_START_ROUTINE)&SetupHack, NULL, NULL, NULL);
	while (true) {
		Sleep(100);
	}
	return 0;
}