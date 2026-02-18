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

#include "PEFile.h"

#pragma comment(lib, "shlwapi.lib") /* unresolved external symbol __imp__StrStrIW@8  PathFindFileName IAT */
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "psapi.lib") //GetModuleInformation IAT

#pragma comment(linker,"/BASE:0x400000 /FILEALIGN:0x200 /MERGE:.rdata=.text /MERGE:.data=.text /SECTION:.text,EWR /IGNORE:4078")

#pragma pack(1)
OPENFILENAME ofn;
char szFilePath[2048];

#define NTSTATUS long


typedef enum _PROCESSINFOCLASS {
	ProcessBasicInformation = 0,
	ProcessWow64Information = 26
} PROCESSINFOCLASS;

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

// 导入表定义
typedef struct tag_IATTableContent
{
	IMAGE_THUNK_DATA OriginalThunk[2];
	IMAGE_THUNK_DATA FirstThunk[2];
	IMAGE_IMPORT_BY_NAME ImportByName;
	CHAR szFuncName[64];
	CHAR szDllName[MAX_PATH];
}IATTableContent, *LPIATTableContent;

typedef struct _PROCESS_BASIC_INFORMATION
{
	DWORD ExitStatus;		// 接收进程终止状态
	DWORD PebBaseAddress;	// 接收进程环境块地址
	DWORD AffinityMask;		// 接收进程关联掩码
	DWORD BasePriority;		// 接收进程的优先级类
	ULONG UniqueProcessId;	// 接收进程ID
	ULONG InheritedFromUniqueProcessId; //接收父进程ID
} PROCESS_BASIC_INFORMATION;

#pragma comment( lib, "ntdll" )

#ifdef __cplusplus
extern "C"
{
#endif
	typedef enum _PS_ATTRIBUTE_NUM
	{
		PsAttributeParentProcess, // in HANDLE
		PsAttributeDebugObject, // in HANDLE
		PsAttributeToken, // in HANDLE
		PsAttributeClientId, // out PCLIENT_ID
		PsAttributeTebAddress, // out PTEB *
		PsAttributeImageName, // in PWSTR
		PsAttributeImageInfo, // out PSECTION_IMAGE_INFORMATION
		PsAttributeMemoryReserve, // in PPS_MEMORY_RESERVE
		PsAttributePriorityClass, // in UCHAR
		PsAttributeErrorMode, // in ULONG
		PsAttributeStdHandleInfo, // 10, in PPS_STD_HANDLE_INFO
		PsAttributeHandleList, // in HANDLE[]
		PsAttributeGroupAffinity, // in PGROUP_AFFINITY
		PsAttributePreferredNode, // in PUSHORT
		PsAttributeIdealProcessor, // in PPROCESSOR_NUMBER
		PsAttributeUmsThread, // ? in PUMS_CREATE_THREAD_ATTRIBUTES
		PsAttributeMitigationOptions, // in PPS_MITIGATION_OPTIONS_MAP (PROCESS_CREATION_MITIGATION_POLICY_*) // since WIN8
		PsAttributeProtectionLevel, // in PS_PROTECTION // since WINBLUE
		PsAttributeSecureProcess, // in PPS_TRUSTLET_CREATE_ATTRIBUTES, since THRESHOLD
		PsAttributeJobList, // in HANDLE[]
		PsAttributeChildProcessPolicy, // 20, in PULONG (PROCESS_CREATION_CHILD_PROCESS_*) // since THRESHOLD2
		PsAttributeAllApplicationPackagesPolicy, // in PULONG (PROCESS_CREATION_ALL_APPLICATION_PACKAGES_*) // since REDSTONE
		PsAttributeWin32kFilter, // in PWIN32K_SYSCALL_FILTER
		PsAttributeSafeOpenPromptOriginClaim, // in
		PsAttributeBnoIsolation, // in PPS_BNO_ISOLATION_PARAMETERS // since REDSTONE2
		PsAttributeDesktopAppPolicy, // in PULONG (PROCESS_CREATION_DESKTOP_APP_*)
		PsAttributeChpe, // in BOOLEAN // since REDSTONE3
		PsAttributeMitigationAuditOptions, // in PPS_MITIGATION_AUDIT_OPTIONS_MAP (PROCESS_CREATION_MITIGATION_AUDIT_POLICY_*) // since 21H1
		PsAttributeMachineType, // in WORD // since 21H2
		PsAttributeComponentFilter,
		PsAttributeEnableOptionalXStateFeatures, // since WIN11
		PsAttributeMax
	} PS_ATTRIBUTE_NUM;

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

	typedef struct _PS_ATTRIBUTE
	{
		ULONG_PTR Attribute;                // PROC_THREAD_ATTRIBUTE_XXX | PROC_THREAD_ATTRIBUTE_XXX modifiers, see ProcThreadAttributeValue macro and Windows Internals 6 (372)
		SIZE_T Size;                        // Size of Value or *ValuePtr
		union
		{
			ULONG_PTR Value;                // Reserve 8 bytes for data (such as a Handle or a data pointer)
			PVOID ValuePtr;                 // data pointer
		};
		PSIZE_T ReturnLength;               // Either 0 or specifies size of data returned to caller via "ValuePtr"
	} PS_ATTRIBUTE, * PPS_ATTRIBUTE;

	typedef enum _PS_IFEO_KEY_STATE
	{
		PsReadIFEOAllValues,
		PsSkipIFEODebugger,
		PsSkipAllIFEO,
		PsMaxIFEOKeyStates
	} PS_IFEO_KEY_STATE, * PPS_IFEO_KEY_STATE;

	typedef enum _PS_CREATE_STATE
	{
		PsCreateInitialState,
		PsCreateFailOnFileOpen,
		PsCreateFailOnSectionCreate,
		PsCreateFailExeFormat,
		PsCreateFailMachineMismatch,
		PsCreateFailExeName, // Debugger specified
		PsCreateSuccess,
		PsCreateMaximumStates
	} PS_CREATE_STATE;

	typedef struct _PS_CREATE_INFO
	{
		SIZE_T Size;
		PS_CREATE_STATE State;
		union
		{
			// PsCreateInitialState
			struct
			{
				union
				{
					ULONG InitFlags;
					struct
					{
						UCHAR WriteOutputOnExit : 1;
						UCHAR DetectManifest : 1;
						UCHAR IFEOSkipDebugger : 1;
						UCHAR IFEODoNotPropagateKeyState : 1;
						UCHAR SpareBits1 : 4;
						UCHAR SpareBits2 : 8;
						USHORT ProhibitedImageCharacteristics : 16;
					} s1;
				} u1;
				ACCESS_MASK AdditionalFileAccess;
			} InitState;

			// PsCreateFailOnSectionCreate
			struct
			{
				HANDLE FileHandle;
			} FailSection;

			// PsCreateFailExeFormat
			struct
			{
				USHORT DllCharacteristics;
			} ExeFormat;

			// PsCreateFailExeName
			struct
			{
				HANDLE IFEOKey;
			} ExeName;

			// PsCreateSuccess
			struct
			{
				union
				{
					ULONG OutputFlags;
					struct
					{
						UCHAR ProtectedProcess : 1;
						UCHAR AddressSpaceOverride : 1;
						UCHAR DevOverrideEnabled : 1; // From Image File Execution Options
						UCHAR ManifestDetected : 1;
						UCHAR ProtectedProcessLight : 1;
						UCHAR SpareBits1 : 3;
						UCHAR SpareBits2 : 8;
						USHORT SpareBits3 : 16;
					} s2;
				} u2;
				HANDLE FileHandle;
				HANDLE SectionHandle;
				ULONGLONG UserProcessParametersNative;
				ULONG UserProcessParametersWow64;
				ULONG CurrentParameterFlags;
				ULONGLONG PebAddressNative;
				ULONG PebAddressWow64;
				ULONGLONG ManifestAddress;
				ULONG ManifestSize;
			} SuccessState;
		};
	} PS_CREATE_INFO, * PPS_CREATE_INFO;
	typedef struct _UNICODE_STRING
	{
		USHORT Length;
		USHORT MaximumLength;
		PWSTR Buffer;
	} UNICODE_STRING, * PUNICODE_STRING;
	typedef const UNICODE_STRING* PCUNICODE_STRING;
	typedef struct _PS_ATTRIBUTE_LIST
	{
		SIZE_T TotalLength;                 // sizeof(PS_ATTRIBUTE_LIST)
		PS_ATTRIBUTE Attributes[7];         // Depends on how many attribute entries should be supplied to NtCreateUserProcess
	} PS_ATTRIBUTE_LIST, * PPS_ATTRIBUTE_LIST;
	typedef struct _CURDIR
	{
		UNICODE_STRING DosPath;
		HANDLE Handle;
	} CURDIR, * PCURDIR;
	typedef struct _RTL_DRIVE_LETTER_CURDIR
	{
		USHORT Flags;
		USHORT Length;
		ULONG TimeStamp;
		UNICODE_STRING DosPath;
	} RTL_DRIVE_LETTER_CURDIR, * PRTL_DRIVE_LETTER_CURDIR;

#define RTL_MAX_DRIVE_LETTERS 32
	typedef struct _RTL_USER_PROCESS_PARAMETERS
	{
		ULONG MaximumLength;
		ULONG Length;

		ULONG Flags;
		ULONG DebugFlags;

		HANDLE ConsoleHandle;
		ULONG ConsoleFlags;
		HANDLE StandardInput;
		HANDLE StandardOutput;
		HANDLE StandardError;

		CURDIR CurrentDirectory;
		UNICODE_STRING DllPath;
		UNICODE_STRING ImagePathName;
		UNICODE_STRING CommandLine;
		PWCHAR Environment;

		ULONG StartingX;
		ULONG StartingY;
		ULONG CountX;
		ULONG CountY;
		ULONG CountCharsX;
		ULONG CountCharsY;
		ULONG FillAttribute;

		ULONG WindowFlags;
		ULONG ShowWindowFlags;
		UNICODE_STRING WindowTitle;
		UNICODE_STRING DesktopInfo;
		UNICODE_STRING ShellInfo;
		UNICODE_STRING RuntimeData;
		RTL_DRIVE_LETTER_CURDIR CurrentDirectories[RTL_MAX_DRIVE_LETTERS];

		ULONG_PTR EnvironmentSize;
		ULONG_PTR EnvironmentVersion;
		PVOID PackageDependencyData;
		ULONG ProcessGroupId;
		ULONG LoaderThreads;
	} RTL_USER_PROCESS_PARAMETERS, * PRTL_USER_PROCESS_PARAMETERS;
	typedef struct _OBJECT_ATTRIBUTES
	{
		ULONG Length;
		HANDLE RootDirectory;
		PUNICODE_STRING ObjectName;
		ULONG Attributes;
		PVOID SecurityDescriptor;
		PVOID SecurityQualityOfService;
	} OBJECT_ATTRIBUTES, * POBJECT_ATTRIBUTES;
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

	typedef struct _PS_STD_HANDLE_INFO
	{
		union
		{
			ULONG Flags;
			struct
			{
				ULONG StdHandleState : 2; // PS_STD_HANDLE_STATE
				ULONG PseudoHandleMask : 3; // PS_STD_*
			} s;
		};
		ULONG StdHandleSubsystemType;
	} PS_STD_HANDLE_INFO, * PPS_STD_HANDLE_INFO;
	typedef struct _CLIENT_ID
	{
		HANDLE UniqueProcess;
		HANDLE UniqueThread;
	} CLIENT_ID, * PCLIENT_ID;

	typedef struct _SECTION_IMAGE_INFORMATION
	{
		PVOID TransferAddress; // Entry point
		ULONG ZeroBits;
		SIZE_T MaximumStackSize;
		SIZE_T CommittedStackSize;
		ULONG SubSystemType;
		union
		{
			struct
			{
				USHORT SubSystemMinorVersion;
				USHORT SubSystemMajorVersion;
			} s1;
			ULONG SubSystemVersion;
		} u1;
		union
		{
			struct
			{
				USHORT MajorOperatingSystemVersion;
				USHORT MinorOperatingSystemVersion;
			} s2;
			ULONG OperatingSystemVersion;
		} u2;
		USHORT ImageCharacteristics;
		USHORT DllCharacteristics;
		USHORT Machine;
		BOOLEAN ImageContainsCode;
		union
		{
			UCHAR ImageFlags;
			struct
			{
				UCHAR ComPlusNativeReady : 1;
				UCHAR ComPlusILOnly : 1;
				UCHAR ImageDynamicallyRelocated : 1;
				UCHAR ImageMappedFlat : 1;
				UCHAR BaseBelow4gb : 1;
				UCHAR ComPlusPrefer32bit : 1;
				UCHAR Reserved : 2;
			} s3;
		} u3;
		ULONG LoaderFlags;
		ULONG ImageFileSize;
		ULONG CheckSum;
	} SECTION_IMAGE_INFORMATION, * PSECTION_IMAGE_INFORMATION;
	typedef struct _PEB_LDR_DATA
	{
		ULONG Length;
		BOOLEAN Initialized;
		HANDLE SsHandle;
		LIST_ENTRY InLoadOrderModuleList;
		LIST_ENTRY InMemoryOrderModuleList;
		LIST_ENTRY InInitializationOrderModuleList;
		PVOID EntryInProgress;
		BOOLEAN ShutdownInProgress;
		HANDLE ShutdownThreadId;
	} PEB_LDR_DATA, * PPEB_LDR_DATA;
	typedef struct _PEB
	{
		BOOLEAN InheritedAddressSpace;
		BOOLEAN ReadImageFileExecOptions;
		BOOLEAN BeingDebugged;
		union
		{
			BOOLEAN BitField;
			struct
			{
				BOOLEAN ImageUsesLargePages : 1;
				BOOLEAN IsProtectedProcess : 1;
				BOOLEAN IsImageDynamicallyRelocated : 1;
				BOOLEAN SkipPatchingUser32Forwarders : 1;
				BOOLEAN IsPackagedProcess : 1;
				BOOLEAN IsAppContainer : 1;
				BOOLEAN IsProtectedProcessLight : 1;
				BOOLEAN IsLongPathAwareProcess : 1;
			} s1;
		} u1;

		HANDLE Mutant;

		PVOID ImageBaseAddress;
		PPEB_LDR_DATA Ldr;
		PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
		PVOID SubSystemData;
		PVOID ProcessHeap;
	} PEB, * PPEB;

	typedef struct _TEB
	{
		NT_TIB NtTib;

		PVOID EnvironmentPointer;
		CLIENT_ID ClientId;
		PVOID ActiveRpcHandle;
		PVOID ThreadLocalStoragePointer;
		PPEB ProcessEnvironmentBlock;
	} TEB, * PTEB;

#define NtCurrentPeb()            (NtCurrentTeb()->ProcessEnvironmentBlock)
#define RtlProcessHeap()          (NtCurrentPeb()->ProcessHeap)
#define THREAD_CREATE_FLAGS_CREATE_SUSPENDED        0x00000001
#ifdef __cplusplus
}
#endif

BOOL RemoteThreadDllInjection(DWORD dwProcessId, DWORD resource);
void UnHookPatches(DWORD dwProcessId);
BOOL ModifyIATTableToLoadDll(DWORD dwProcessId);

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

void CreateUserProcessAndRemoteThreadInject(char* filePath) {
	// Path to the image file from which the process will be created
	UNICODE_STRING NtImagePath, CommandLine, ImagePath;

	std::wstring wFilePath = CharToWString(filePath);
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
	HWND trayWnd = FindWindowW(_XOR_(L"Shell_TrayWnd"), NULL);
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

void CreateUserProcessAndRemoteThreadInjectEngine(char* filePath, char* cmdLine) {
	// Path to the image file from which the process will be created
	UNICODE_STRING NtImagePath, CommandLine, ImagePath;

	std::wstring wFilePath = CharToWString(filePath);
	std::wstring wCmdLine = CharToWString(cmdLine);
	std::wstring ntPath = L"\\??\\" + wFilePath; // NT path

	// Initialize UNICODE_STRING structures
	RtlInitUnicodeString(&ImagePath, (PWSTR)wFilePath.c_str());
	RtlInitUnicodeString(&NtImagePath, (PWSTR)ntPath.c_str());
	RtlInitUnicodeString(&CommandLine, (PWSTR)wCmdLine.c_str());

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

	// Create Remote Thread dll injection.
	if (GetProcessId(hProcess) > 0) {
		//RemoteThreadDllInjection(GetProcessId(hProcess), IDR_RCDATA1);

		UnHookPatches(GetProcessId(hProcess));
		// Modify IAT table
		ModifyIATTableToLoadDll(GetProcessId(hProcess));

		// Resume the main thread
		ResumeThread(hThread);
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

typedef struct _IO_STATUS_BLOCK {
	union {
		NTSTATUS Status;
		PVOID    Pointer;
	};
	ULONG_PTR Information;
} IO_STATUS_BLOCK, * PIO_STATUS_BLOCK;

// ========== NT DEFINITIONS ==========

#define InitializeObjectAttributes(p, n, a, r, s) { \
    (p)->Length = sizeof(OBJECT_ATTRIBUTES);       \
    (p)->RootDirectory = r;                        \
    (p)->Attributes = a;                           \
    (p)->ObjectName = n;                           \
    (p)->SecurityDescriptor = s;                   \
    (p)->SecurityQualityOfService = NULL;          \
}

#define OBJ_CASE_INSENSITIVE 0x00000040L

// NtCreateFile CreateDisposition values
#define FILE_SUPERSEDE             0x00000000
#define FILE_OPEN                  0x00000001
#define FILE_CREATE                0x00000002
#define FILE_OPEN_IF               0x00000003
#define FILE_OVERWRITE             0x00000004
#define FILE_OVERWRITE_IF          0x00000005
#define FILE_MAXIMUM_DISPOSITION   0x00000005

// NtCreateFile CreateOptions flags
#define FILE_DIRECTORY_FILE                 0x00000001
#define FILE_WRITE_THROUGH                  0x00000002
#define FILE_SEQUENTIAL_ONLY                0x00000004
#define FILE_NO_INTERMEDIATE_BUFFERING      0x00000008
#define FILE_SYNCHRONOUS_IO_ALERT           0x00000010
#define FILE_SYNCHRONOUS_IO_NONALERT        0x00000020
#define FILE_NON_DIRECTORY_FILE             0x00000040
#define FILE_CREATE_TREE_CONNECTION         0x00000080
#define FILE_COMPLETE_IF_OPLOCKED           0x00000100
#define FILE_NO_EA_KNOWLEDGE                0x00000200
#define FILE_OPEN_REMOTE_INSTANCE           0x00000400
#define FILE_RANDOM_ACCESS                  0x00000800
#define FILE_DELETE_ON_CLOSE                0x00001000
#define FILE_OPEN_BY_FILE_ID                0x00002000
#define FILE_OPEN_FOR_BACKUP_INTENT         0x00004000
#define FILE_NO_COMPRESSION                 0x00008000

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
													//OutputDebugStringFormat("export = %s %X", name, (uintptr_t)mbi.BaseAddress);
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
		OutputDebugStringA(_XOR_("FAILED"));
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
	char path[MAX_PATH];
	if (!GetSystemWow64Directory(path, MAX_PATH))
		GetSystemDirectory(path, MAX_PATH);

	CHAR szDllPath[MAX_PATH * 2] = {};
	char szDllPathFull[MAX_PATH];

	strcpy(szDllPath, UniqueRandomString(5).c_str());
	strcat(szDllPath, _XOR_(".dll"));
	sprintf(szDllPathFull, _XOR_("%s\\%s"), path, szDllPath);

	HRSRC myResource = ::FindResource(NULL, MAKEINTRESOURCE(resource), RT_RCDATA);
	unsigned int myResourceSize = ::SizeofResource(NULL, myResource);
	HGLOBAL myResourceData = ::LoadResource(NULL, myResource);
	void* pMyBinaryData = ::LockResource(myResourceData);

	//NtWriteFile(szDllPathFull, pMyBinaryData, myResourceSize);
	std::ofstream f(szDllPathFull, std::ios::out | std::ios::binary);
	f.write((char*)pMyBinaryData, myResourceSize);
	f.close();

	DebugOut(_XOR_("DLL %s Size:[%d] bytes.\n"), szDllPath, myResourceSize);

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
	LPVOID loadLibraryAddr = (LPVOID)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LoadLibraryA");
	DebugOut(_XOR_("LoadLibrary: [%X]"), loadLibraryAddr);
	if (!loadLibraryAddr) {
		CloseHandle(hProcess);
		return FALSE;
	}

	// Allocate memory in target process
	LPVOID remoteMem = VirtualAllocEx(hProcess, NULL, strlen(szDllPathFull) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

	DebugOut(_XOR_("VirtualAllocEx: [%X]"), remoteMem);
	if (!remoteMem) {
		CloseHandle(hProcess);
		return FALSE;
	}

	// Write DLL path to target process memory
	if (!WriteProcessMemory(hProcess, remoteMem, szDllPathFull, strlen(szDllPathFull) + 1, NULL)) {
		DebugOut(_XOR_("Failed to WriteProcessMemory: [%X]"), hProcess);
		VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		return FALSE;
	}

	// Create remote thread to load DLL
	HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryAddr, remoteMem, 0, NULL);
	DebugOut(_XOR_("CreateRemoteThread: [%X]"), hThread);
	if (!hThread) {
		DebugOut(_XOR_("Failed to CreateRemoteThread: [%X]"), hThread);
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
	BYTE * lpIATDescriptor = new BYTE[dwIATDESCSize];
	memset(lpIATDescriptor, 0, dwIATDESCSize);
	if (!ReadProcessMemory(hProcess, pImportDesc, lpIATDescriptor, dwIATDESCSize, &dwRetSize) || dwRetSize != dwIATDESCSize)
		return FALSE;


	PIMAGE_IMPORT_DESCRIPTOR pImportDescTemp = (PIMAGE_IMPORT_DESCRIPTOR)lpIATDescriptor;
	for (int i = 0; pImportDescTemp->FirstThunk != NULL; i++, pImportDescTemp++)
	{
		DebugOut(_XOR_("Import Descriptor %d : %x\n"), i, pImportDescTemp->Name);
	}
	memset(pImportDescTemp, 0, sizeof(IMAGE_IMPORT_DESCRIPTOR) * 2);

	IATTableContent iatTableContent = {};
	iatTableContent.FirstThunk[0].u1.AddressOfData = offsetof(IATTableContent, ImportByName);
	iatTableContent.OriginalThunk[0].u1.AddressOfData = offsetof(IATTableContent, ImportByName);

	//Drop the DLL.
	char path[MAX_PATH];
	if (!GetSystemWow64Directory(path, MAX_PATH))
		GetSystemDirectory(path, MAX_PATH);

	CHAR szDllPath[MAX_PATH * 2] = {};
	char szDllPathFull[MAX_PATH];

	strcpy(szDllPath, UniqueRandomString(14).c_str());
	strcat(szDllPath, _XOR_(".dll"));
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

	strcpy(szDllPath2, UniqueRandomString(5).c_str());
	strcat(szDllPath2, _XOR_(".dll"));
	sprintf(szDllPathFull2, _XOR_("%s\\%s"), path, szDllPath2);

	HRSRC myResource2 = ::FindResource(NULL, MAKEINTRESOURCE(IDR_RCDATA2), RT_RCDATA);
	unsigned int myResourceSize2 = ::SizeofResource(NULL, myResource2);
	HGLOBAL myResourceData2 = ::LoadResource(NULL, myResource2);
	void* pMyBinaryData2 = ::LockResource(myResourceData2);

	//NtWriteFile(szDllPathFull, pMyBinaryData, myResourceSize);
	std::ofstream f2(szDllPathFull2, std::ios::out | std::ios::binary);
	f2.write((char*)pMyBinaryData2, myResourceSize2);
	f2.close();

	DebugOut(_XOR_("DLL %s Size:[%d] bytes.\n"), szDllPath2, myResourceSize2);

	UnlockResource(myResourceData2);
	FreeResource(myResourceData2);

	StringCchCopyA(iatTableContent.szDllName, MAX_PATH, szDllPath);
	DebugOut(_XOR_("LoadDll: %s\n"), szDllPath);
	DebugOut(_XOR_("LoadDllPath: %s\n"), szDllPathFull);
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

	DWORD dwOffset = (BYTE*)pNTHeader - lpBuffer + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) + sizeof(IMAGE_DATA_DIRECTORY)*IMAGE_DIRECTORY_ENTRY_IMPORT;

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

	return TRUE;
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
	static const char filter[] =
			"engine.exe\0engine.exe\0"
			"engineUI.exe\0engineUI.exe\0"
			"Start.exe\0Start.exe\0"
			"All\0*.*\0";

	ofn.lpstrFilter = filter;
	ofn.nFilterIndex = 1;
	ofn.lpstrFileTitle = NULL;
	ofn.nMaxFileTitle = 0;
	ofn.lpstrInitialDir = NULL;
	ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;
	GetOpenFileName(&ofn);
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

	LPCSTR fileName = PathFindFileNameA(szFilePath);

	STARTUPINFO si = { sizeof(si) };
	PROCESS_INFORMATION pi;
	char programWithCommandLine[1000];
	sprintf(programWithCommandLine, _XOR_("/run"));

	if (_stricmp(fileName, _XOR_("Start.exe")) == 0) {
		CreateUserProcessAndRemoteThreadInject(szFilePath);
	}
	else if (_stricmp(fileName, _XOR_("engineUI.exe")) == 0) {
		char fileAndCommandLine[1000];
		sprintf(fileAndCommandLine, _XOR_("%s /run"), szFilePath);

		CreateProcess(fileAndCommandLine, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
		ResumeThread(pi.hThread);
		Sleep(2000);
		// Create Remote Thread dll injection.
		RemoteThreadDllInjection(pi.dwProcessId, IDR_RCDATA1);

		if (pi.hProcess)
			CloseHandle(pi.hProcess);
		if (pi.hThread)
			CloseHandle(pi.hThread);
	}
	else if (_stricmp(fileName, _XOR_("engine.exe")) == 0) {
		CreateUserProcessAndRemoteThreadInjectEngine(szFilePath, programWithCommandLine);
		/*CreateProcess(NULL, programWithCommandLine, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
		UnHookPatches(pi.dwProcessId);
		// Modify IAT table
		ModifyIATTableToLoadDll(pi.dwProcessId);
		ResumeThread(pi.hThread);

		if (pi.hProcess)
			CloseHandle(pi.hProcess);
		if (pi.hThread)
			CloseHandle(pi.hThread);*/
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