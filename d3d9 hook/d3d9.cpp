#define WIN32_LEAN_AND_MEAN
#define SION_DISABLE_SSL
//#define DEBUGMODE
#define OFFICAL
//#define OFFICAL_NOT
#include <windows.h>
#include <stdio.h>
#include <io.h>
#include <shlobj.h>    // For SHGetFolderPathA
#include <sstream>
#include <fstream>
#include <unordered_map> //test for color fix
#include <string>
#include <map>
#include <DbgHelp.h> //ImageNtHeader
#include <Psapi.h> //GetImport
#include <Shlwapi.h> //PathFindFileName
#include <mutex>
#include <strsafe.h> //StringCchCopyA
#include <unordered_set>
#include <shellapi.h> //ShellExecute's SHELLEXECUTEINFOW etc
#include <shlwapi.h> //ShellExecute
#include <TlHelp32.h> //Module32FirstA / Module32NextA and Module32FirstW / Module32NextW
#include <wchar.h> //wcsstr function.

#include "ntdll.h" //PEB
#include "d3d9.h"
#include "detours.h"
#include "Map.h"
#include "SimpleIni.h"
#include "sion.h"
#include "Log.h"
#include "XorString.h"
#include "x86_instruction_length.h" //count x86 instruction lengths not to fuck up IAT scanning.
#include "StackWalker.h" //Get StackTrace() for __try/catch Exceptions
#include "FakeDirect3D9.h" //d3d9 wrapper
#include "interception.h"

#pragma comment(lib,"dbghelp.lib")
#pragma comment(lib,"detours.lib")
#pragma comment(lib,"Shlwapi.lib")
#pragma comment(lib, "ws2_32.lib")

// global variables
#pragma data_seg (".d3d9_shared")
HINSTANCE           gl_hThisInstance;
HMODULE             gl_hOriginalDll;
#pragma data_seg ()

//InterceptionContext context;
//InterceptionDevice keyboardDevice = 0;

#define VK_0 0x30
#define VK_1 0x31
#define VK_2 0x32
#define VK_3 0x33
#define VK_4 0x34
#define VK_5 0x35
#define VK_6 0x36
#define VK_7 0x37
#define VK_8 0x38
#define VK_9 0x39
// Virtual-Key Codes (Uppercase letters)
#define VK_A 0x41 
#define VK_B 0x42
#define VK_C 0x43
#define VK_D 0x44
#define VK_E 0x45
#define VK_F 0x46 
#define VK_G 0x47
#define VK_H 0x48
#define VK_I 0x49
#define VK_J 0x4A
#define VK_K 0x4B
#define VK_L 0x4C 
#define VK_M 0x4D
#define VK_N 0x4E
#define VK_O 0x4F
#define VK_P 0x50
#define VK_Q 0x51
#define VK_R 0x52
#define VK_S 0x53
#define VK_T 0x54 
#define VK_U 0x55
#define VK_V 0x56
#define VK_W 0x57
#define VK_X 0x58
#define VK_Y 0x59
#define VK_Z 0x5A

// ASCII Codes (Lowercase letters)
#define VK_a 0x61
#define VK_b 0x62
#define VK_c 0x63
#define VK_d 0x64
#define VK_e 0x65
#define VK_f 0x66
#define VK_g 0x67
#define VK_h 0x68
#define VK_i 0x69
#define VK_j 0x6A
#define VK_k 0x6B
#define VK_l 0x6C
#define VK_m 0x6D
#define VK_n 0x6E
#define VK_o 0x6F
#define VK_p 0x70
#define VK_q 0x71
#define VK_r 0x72
#define VK_s 0x73
#define VK_t 0x74
#define VK_u 0x75
#define VK_v 0x76
#define VK_w 0x77
#define VK_x 0x78
#define VK_y 0x79
#define VK_z 0x7A

// Num pad keys
#define VK_NUMPAD0 0x60
#define VK_NUMPAD1 0x61
#define VK_NUMPAD2 0x62
#define VK_NUMPAD3 0x63
#define VK_NUMPAD4 0x64
#define VK_NUMPAD5 0x65
#define VK_NUMPAD6 0x66
#define VK_NUMPAD7 0x67
#define VK_NUMPAD8 0x68
#define VK_NUMPAD9 0x69
#define VK_MULTIPLY 0x6A
#define VK_ADD 0x6B
#define VK_SEPARATOR 0x6C
#define VK_SUBTRACT 0x6D
#define VK_DECIMAL 0x6E
#define VK_DIVIDE 0x6F

#define VK_F1 0x70
#define VK_F2 0x71
#define VK_F3 0x72
#define VK_F4 0x73
#define VK_F5 0x74
#define VK_F6 0x75
#define VK_F7 0x76
#define VK_F8 0x77
#define VK_F9 0x78
#define VK_F10 0x79
#define VK_F11 0x7A
#define VK_F12 0x7B
#define VK_F13 0x7C
#define VK_F14 0x7D
#define VK_F15 0x7E
#define VK_F16 0x7F
#define VK_F17 0x80
#define VK_F18 0x81
#define VK_F19 0x82
#define VK_F20 0x83
#define VK_F21 0x84
#define VK_F22 0x85
#define VK_F23 0x86
#define VK_F24 0x87

// regular functions
void InitInstance(HANDLE hModule);
void ExitInstance(void);
void LoadOriginalDll(void);

DWORD BaseAddressStart;
DWORD BaseAddressEnd;
DWORD KalBotModuleStart;
DWORD KalBotModuleEnd;
DWORD ShieldModuleStart;
DWORD ShieldModuleEnd;

void* DetourCreate(BYTE* src, const BYTE* dst, const int len);
DWORD DetourCreateSimple(BYTE* src, const BYTE* dst, const int len);
void ShowDebugConsole();

void RemoveCollisions(BOOL isCollisionsOff);
DWORD WINAPI AFKBypassThread(LPVOID lpThreadParameter);

bool hasSubscription = false;
long HW_RegisterTime = 0;
int HW_DaysTotal = 0;
std::string HardwareID;
DWORD WINAPI TimeLeftThread(LPVOID lpParam);
DWORD WINAPI CheckHardwareId(LPVOID lpParam);
void GetBaseAddresses();
void BypassXtrap();
DWORD WINAPI CheckHooks(LPVOID lpParam);
BOOL ModifyIATTableToLoadDll(DWORD dwProcessId);

unsigned long Get_Import_Address(const char* DLL, const char* Library, const char* Import, int ordinal = -1);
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
} IATTableContent, * LPIATTableContent;

typedef NTSTATUS(NTAPI* NtTerminateProcess_t)(
	HANDLE ProcessHandle,
	NTSTATUS ExitStatus
	);

NtTerminateProcess_t Real_NtTerminateProcess = nullptr;

// Define signature if your SDK lacks it. Adjust if you target NtCreateUserProcess etc.
typedef NTSTATUS(NTAPI* NtCreateProcess_t)(
	PHANDLE ProcessHandle,
	ACCESS_MASK DesiredAccess,
	POBJECT_ATTRIBUTES ObjectAttributes,
	HANDLE ParentProcess,
	BOOLEAN InheritObjectTable,
	HANDLE SectionHandle,
	HANDLE DebugPort,
	HANDLE ExceptionPort
	);

// Pointer to real function (trampoline)
static NtCreateProcess_t Real_NtCreateProcess = nullptr;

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

static HINSTANCE(WINAPI* Real_ShellExecuteA)(HWND hwnd, LPCSTR lpOperation, LPCSTR lpFile, LPCSTR lpParameters, LPCSTR lpDirectory, INT nShowCmd) = ShellExecuteA;
static HINSTANCE(WINAPI* Real_ShellExecuteW)(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile, LPCWSTR lpParameters, LPCWSTR lpDirectory, INT nShowCmd) = ShellExecuteW;
static BOOL(WINAPI* Real_ShellExecuteExA)(SHELLEXECUTEINFOA* pInfo) = ShellExecuteExA;
static BOOL(WINAPI* Real_ShellExecuteExW)(SHELLEXECUTEINFOW* pInfo) = ShellExecuteExW;

static BOOL(WINAPI* Real_IsWindowVisible)(HWND hWnd) = IsWindowVisible;

typedef int (WINAPI* Real_MessageBoxTimeout_t)(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType, WORD wLanguageId, DWORD dwMilliseconds);
static Real_MessageBoxTimeout_t Real_MessageBoxTimeoutA = nullptr;

static VOID(WINAPI* Real_GetSystemInfo)(LPSYSTEM_INFO systemInfo) = GetSystemInfo;
static UINT(WINAPI* Real_SetTimer)(HWND hWnd, UINT_PTR nIDEvent, UINT uElapse, TIMERPROC lpTimerFunc) = SetTimer;
static wchar_t* (_cdecl* Real_wcsstr)(const wchar_t* haystack, const wchar_t* needle);
static char* (_cdecl* Real_strstr)(const char* haystack, const char* needle);
static char* (_cdecl* Real_strrchr)(const char* str, int ch);

using wcsstr_t = wchar_t* (_cdecl*)(const wchar_t* haystack, const wchar_t* needle);
using strstr_t = char* (_cdecl*)(const char* haystack, const char* needle);
using strrchr_t = char* (_cdecl*)(const char* str, int ch);

static int(__cdecl* Real_stricmp)(const char* string1,const char* string2) = stricmp;

static VOID(WINAPI* Real_Sleep)(DWORD dwMilliseconds) = Sleep;

static SIZE_T(WINAPI* Real_VirtualQueryEx)(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T) = VirtualQueryEx;

static BOOL(WINAPI* Real_Module32FirstW)(HANDLE hSnapshot, LPMODULEENTRY32W lpme) = Module32FirstW;
static BOOL(WINAPI* Real_Module32NextW)(HANDLE hSnapshot, LPMODULEENTRY32W lpme) = Module32NextW;
static BOOL(WINAPI* Real_Module32First)(HANDLE hSnapshot, LPMODULEENTRY32 lpme) = Module32First;
static BOOL(WINAPI* Real_Module32Next)(HANDLE hSnapshot, LPMODULEENTRY32 lpme) = Module32Next;

static BOOL(WINAPI* Real_Thread32First)(HANDLE hSnapshot, LPTHREADENTRY32 lpte) = Thread32First;
static BOOL(WINAPI* Real_Thread32Next)(HANDLE hSnapshot, LPTHREADENTRY32 lpte) = Thread32Next;

typedef DWORD(WINAPI* GetModuleFileNameA_t)(HMODULE, LPSTR, DWORD);
typedef DWORD(WINAPI* GetModuleFileNameW_t)(HMODULE, LPWSTR, DWORD);
typedef DWORD(WINAPI* K32GetModuleFileNameExW_t)(HANDLE, HMODULE, LPWSTR, DWORD);
typedef DWORD(WINAPI* K32GetModuleFileNameExA_t)(HANDLE, HMODULE, LPSTR, DWORD);
typedef DWORD(WINAPI* K32GetModuleBaseNameW_t)(HANDLE, HMODULE, LPWSTR, DWORD);
typedef DWORD(WINAPI* K32GetModuleBaseNameA_t)(HANDLE, HMODULE, LPSTR, DWORD);

static GetModuleFileNameA_t      Real_GetModuleFileNameA = GetModuleFileNameA;
static GetModuleFileNameW_t      Real_GetModuleFileNameW = GetModuleFileNameW;
static K32GetModuleFileNameExA_t Real_K32GetModuleFileNameExA = K32GetModuleFileNameExA;
static K32GetModuleFileNameExW_t Real_K32GetModuleFileNameExW = K32GetModuleFileNameExW;
static K32GetModuleBaseNameA_t   Real_K32GetModuleBaseNameA = K32GetModuleBaseNameA;
static K32GetModuleBaseNameW_t   Real_K32GetModuleBaseNameW = K32GetModuleBaseNameW;

typedef SIZE_T(WINAPI* VirtualQuery_t)(LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength);
static VirtualQuery_t            Real_VirtualQuery = VirtualQuery;

typedef BOOL(WINAPI* ReadProcessMemory_t)(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T* lpNumberOfBytesRead);
static ReadProcessMemory_t       Real_ReadProcessMemory = ReadProcessMemory;

using EnumProcessModules_t = BOOL(WINAPI*)(HANDLE, HMODULE*, DWORD, LPDWORD);
static EnumProcessModules_t Real_EnumProcessModules = nullptr;
static EnumProcessModules_t Real_K32EnumProcessModules = nullptr;

using GetModuleInformation_t = BOOL(WINAPI*)(HANDLE, HMODULE, LPMODULEINFO, DWORD);
static GetModuleInformation_t Real_GetModuleInformation = nullptr;
static GetModuleInformation_t Real_K32GetModuleInformation = nullptr;

static HANDLE(WINAPI* Real_FindFirstFileA)(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData) = FindFirstFileA;
static BOOL(WINAPI* Real_FindNextFileA)(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData) = FindNextFileA;
static HANDLE(WINAPI* Real_FindFirstFileW)(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData) = FindFirstFileW;
static BOOL(WINAPI* Real_FindNextFileW)(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData) = FindNextFileW;
static DWORD(WINAPI* Real_GetFullPathNameA)(LPCSTR lpFileName, DWORD nBufferLength, LPSTR lpBuffer, LPSTR* lpFilePart) = GetFullPathNameA;
static DWORD(WINAPI* Real_GetFullPathNameW)(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart) = GetFullPathNameW;
static DWORD(WINAPI* Real_GetFileAttributesA)(LPCSTR lpFileName) = GetFileAttributesA;
static DWORD(WINAPI* Real_GetFileAttributesW)(LPCWSTR lpFileName) = GetFileAttributesW;

typedef NTSTATUS(NTAPI* NtQueryInformationThread_t)(
	HANDLE ThreadHandle,
	ULONG ThreadInformationClass,
	PVOID ThreadInformation,
	ULONG ThreadInformationLength,
	PULONG ReturnLength
	);

#pragma comment( lib, "ntdll" )

BOOLEAN isInitialized = FALSE;
BOOLEAN bTeleportBlock = FALSE;
BOOLEAN bHideObjects = FALSE;
BOOLEAN bMobCollisions = FALSE;
BOOLEAN bEnablePlayersAppear = FALSE;
BOOLEAN bIsWoodenBoxBot = FALSE;
BOOLEAN bAutoPimp = FALSE;

DWORD boneFunctionAddress = 0;
bool isGameInternational = false;
bool isGameTheHyperNetwork = false;
bool isGameCurel = false;
bool isGameOldEngine = false;
bool isGameTiMo = false;
bool isGameBango = false;

struct Vector3
{
	float x;
	float z;
	float y;
};

enum CHAR_KIND
{
	CK_PLAYER,
	CK_MONSTER,
	CK_NPC,
	CK_HORSE,
};

enum PLAYER_CLASS
{
	PC_KNIGHT,
	PC_MAGE,
	PC_ARCHER,
	PC_THIEF,
	PC_WARRIOR,
	PC_ASSASSIN,
	PC_TALISMAN,
	PC_SPIRITKNIGHT,
	PC_MONK,
};

// Item Class
enum ITEM_CLASS
{
	IC_WEAPON,
	IC_DEFENSE,
	IC_ORNAMENT,
	IC_GENERAL,
	IC_QUEST,
	IC_MONEY,
	IC_TRANSFORM,
	IC_DATELIMIT
};

enum ITEM_SUBCLASS
{
	ISC_SWORD,
	ISC_WAND,
	ISC_BOW,
	ISC_SHIELD,
	ISC_HELMET,
	ISC_UPPERARMOR,
	ISC_LOWERARMOR,
	ISC_GAUNTLET,
	ISC_BOOTS,
	ISC_RING,
	ISC_NECKLACE,
	ISC_TRINKET,
	ISC_REFRESH_BAD,
	ISC_REFRESH,
	ISC_CHARM,
	ISC_GEM,
	ISC_ETC,
	ISC_COIN,
	ISC_COMMON,
	ISC_REPAIR,
	ISC_COCOON,
	ISC_MASK,
	ISC_SWORD2HAND,
	ISC_STANDARD,
	ISC_BATTLE1,
	ISC_BATTLE2,
	ISC_BATTLE3,
	ISC_FISH,
	ISC_DAGGER,
	ISC_MONSTERSPAWN,
	ISC_THROWITEM,
	ISC_PLACEHOLDER,
	ISC_RESISTNECKLACE,
};

class TargetInfo
{
public:
	TargetInfo() : m_pTarget(nullptr) {}
	~TargetInfo() {} // no delete since we don't own or touch it
	void* m_pTarget; // opaque pointer to target
};

// Map type
typedef std2::map<int, TargetInfo> t_TargetInfoMapOld;
typedef std::map<int, TargetInfo> t_TargetInfoMapNew;

typedef int (__cdecl *KWindowCollector_CloseTop_t)(void);
KWindowCollector_CloseTop_t KWindowCollector_CloseTop = reinterpret_cast<KWindowCollector_CloseTop_t>(0x4802F0);

typedef int(__thiscall* CControlEx_CProgress_SetTip_t)(DWORD, DWORD);
CControlEx_CProgress_SetTip_t CControlEx_CProgress_SetTip = reinterpret_cast<CControlEx_CProgress_SetTip_t>(0x5C4FC0);

typedef int(__cdecl* XBaseModel_Create_t)(DWORD, DWORD);
XBaseModel_Create_t XBaseModel_Create = reinterpret_cast<XBaseModel_Create_t>(0x50ABA0);

typedef int(__cdecl* KGameSys_AddInfoMessage_t)(DWORD, DWORD, DWORD);
KGameSys_AddInfoMessage_t KGameSys_AddInfoMessage = reinterpret_cast<KGameSys_AddInfoMessage_t>(0x6CC8C0);

typedef int(__cdecl* HotKeysHook_t)(DWORD);
HotKeysHook_t HotKeysHook = reinterpret_cast<HotKeysHook_t>(0x6CB3D0);

typedef int(__thiscall* CEditor_Clear_t)(DWORD);
CEditor_Clear_t CEditor_Clear = reinterpret_cast<CEditor_Clear_t>(0x749470);

typedef int(__thiscall* CEditor_Load_t)(DWORD, DWORD);
CEditor_Load_t CEditor_Load = reinterpret_cast<CEditor_Load_t>(0x74A560);

typedef void(__cdecl* Control_CContext_SetFocus_t)(DWORD);
Control_CContext_SetFocus_t Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(0x747B10);

typedef void(__cdecl* KGameSys_AddChattingMessage_t)(DWORD, DWORD, DWORD);
KGameSys_AddChattingMessage_t KGameSys_AddChattingMessage = reinterpret_cast<KGameSys_AddChattingMessage_t>(0x6CC890);

static bool(__cdecl* KCommand_ProcessCommand)(const char* Text) = (bool(__cdecl*)(const char*))0x6E4620;

typedef int(__cdecl* ProcessSocketMsg_t)(DWORD, DWORD);
ProcessSocketMsg_t ProcessSocketMsg = reinterpret_cast<ProcessSocketMsg_t>(0x65C8A0);
typedef int(__cdecl* KMacro_FindSkill_t)(DWORD);
KMacro_FindSkill_t KMacro_FindSkill = reinterpret_cast<KMacro_FindSkill_t>(0x4D5950);
typedef int(__cdecl* CGame_Character_FindCharacter_t)(DWORD, DWORD);
CGame_Character_FindCharacter_t CGame_Character_FindCharacter = reinterpret_cast<CGame_Character_FindCharacter_t>(0x428430);
typedef double(__thiscall* KMacro_CSkill_GetDelayTime_t)(DWORD);
KMacro_CSkill_GetDelayTime_t KMacro_CSkill_GetDelayTime = reinterpret_cast<KMacro_CSkill_GetDelayTime_t>(0x4DA680);
typedef double(__thiscall* KMacro_CSkill_EvaluateParameter_t)(DWORD, DWORD);
KMacro_CSkill_EvaluateParameter_t KMacro_CSkill_EvaluateParameter = reinterpret_cast<KMacro_CSkill_EvaluateParameter_t>(0x4D5A90);
typedef double(__thiscall* KMacro_CSkill_GetDelayAmount_t)(DWORD);
KMacro_CSkill_GetDelayAmount_t KMacro_CSkill_GetDelayAmount = reinterpret_cast<KMacro_CSkill_GetDelayAmount_t>(0x4DA570);
typedef int (*KGameSys_InGamePlay_t)(void);
KGameSys_InGamePlay_t KGameSys_InGamePlay = reinterpret_cast<KGameSys_InGamePlay_t>(0x6D2390);
typedef void(__cdecl* KGameSys_SelUID_t)(DWORD, DWORD, DWORD);
KGameSys_SelUID_t KGameSys_SelUID = reinterpret_cast<KGameSys_SelUID_t>(0x6C95D0);
typedef int(__cdecl* KGameSys_GetTransformSkillNumber_t)(DWORD);
KGameSys_GetTransformSkillNumber_t KGameSys_GetTransformSkillNumber = reinterpret_cast<KGameSys_GetTransformSkillNumber_t>(0x6C45F0);
typedef int(__cdecl* KMainCharInfo_LearnSkillLevel_t)(DWORD);
KMainCharInfo_LearnSkillLevel_t KMainCharInfo_LearnSkillLevel = reinterpret_cast<KMainCharInfo_LearnSkillLevel_t>(0x69BB90);
typedef void(__cdecl* SetMonsterTargetId_t)(DWORD);
SetMonsterTargetId_t SetMonsterTargetId = reinterpret_cast<SetMonsterTargetId_t>(0x433850);
typedef int(__cdecl* CGame_Character_Reset_ComboSkill_t)(DWORD);
CGame_Character_Reset_ComboSkill_t CGame_Character_Reset_ComboSkill = reinterpret_cast<CGame_Character_Reset_ComboSkill_t>(0x42DCF0);
typedef int(__cdecl* CGame_Character_Reset_RangeSkill_t)();
CGame_Character_Reset_RangeSkill_t CGame_Character_Reset_RangeSkill = reinterpret_cast<CGame_Character_Reset_RangeSkill_t>(0x42DDD0);
typedef void(__cdecl* CGame_Character_Reset_PileSkill_t)();
CGame_Character_Reset_PileSkill_t CGame_Character_Reset_PileSkill = reinterpret_cast<CGame_Character_Reset_PileSkill_t>(0x42DDB0);
typedef void(__thiscall* KMacro_CSkill_SetPileCount_t)(DWORD, DWORD);
KMacro_CSkill_SetPileCount_t KMacro_CSkill_SetPileCount = reinterpret_cast<KMacro_CSkill_SetPileCount_t>(0x4DA8C0);
typedef void(__cdecl* TreeClear_t)();
TreeClear_t TreeClear = reinterpret_cast<TreeClear_t>(0x7E6910);
typedef int(__thiscall* IteratorInc_t)(void*);
IteratorInc_t IteratorInc = reinterpret_cast<IteratorInc_t>(0x797D40);
typedef int(__thiscall* IteratorDeref_t)(void*);
IteratorDeref_t IteratorDeref = reinterpret_cast<IteratorDeref_t>(0x4ED920);
typedef int(__cdecl* ToServer_t)(float, DWORD);
ToServer_t ToServer = reinterpret_cast<ToServer_t>(0x42AB40);
typedef int(__cdecl* CGame_Character_CheckKeyState_t)(DWORD);
CGame_Character_CheckKeyState_t CGame_Character_CheckKeyState = reinterpret_cast<CGame_Character_CheckKeyState_t>(0x6CBCD0);
typedef void (*KGameSys_SetTip_InGuildWar_t)(void);
KGameSys_SetTip_InGuildWar_t KGameSys_SetTip_InGuildWar = reinterpret_cast<KGameSys_SetTip_InGuildWar_t>(0x433730);
typedef int(__thiscall* KMacro_CSkill_SendSkill_t)(DWORD);
KMacro_CSkill_SendSkill_t KMacro_CSkill_SendSkill = reinterpret_cast<KMacro_CSkill_SendSkill_t>(0x4DA090);
typedef void(__cdecl* KGameSys_SetActionMacro_t)(DWORD, DWORD);
KGameSys_SetActionMacro_t KGameSys_SetActionMacro = reinterpret_cast<KGameSys_SetActionMacro_t>(0x6CA290);
typedef void(__thiscall* CGameTarget_CollideBox_t)(DWORD);
CGameTarget_CollideBox_t CGameTarget_CollideBox = reinterpret_cast<CGameTarget_CollideBox_t>(0x41C3F0);
typedef void (*UseTabKey_t)(void);
UseTabKey_t UseTabKey = reinterpret_cast<UseTabKey_t>(0x433480);
typedef int(__cdecl* KMacro_FindItem_t)(DWORD);
KMacro_FindItem_t KMacro_FindItem = reinterpret_cast<KMacro_FindItem_t>(0x4D5910);
typedef int(__cdecl* XEngine_CollidePoint_t)(const Vector3 &, const Vector3 &);
XEngine_CollidePoint_t XEngine_CollidePoint = reinterpret_cast<XEngine_CollidePoint_t>(0x497B30);
typedef int(__thiscall* KBattle_UI_DrawOnCharacter_t)(DWORD, DWORD, DWORD, DWORD);
KBattle_UI_DrawOnCharacter_t KBattle_UI_DrawOnCharacter = reinterpret_cast<KBattle_UI_DrawOnCharacter_t>(0x7850B0);
typedef int(__cdecl* KGameSysOnLButtonDown_t)(DWORD, Vector3, DWORD);
KGameSysOnLButtonDown_t KGameSysOnLButtonDown = reinterpret_cast<KGameSysOnLButtonDown_t>(0x6D1970);
typedef int(__cdecl* KGameSysOnRButtonDown_t)(DWORD, Vector3, DWORD);
KGameSysOnRButtonDown_t KGameSysOnRButtonDown = reinterpret_cast<KGameSysOnRButtonDown_t>(0x6C9FC0);
typedef int(__cdecl* KMainCharInfo_FindItemFromIID_t)(DWORD);
KMainCharInfo_FindItemFromIID_t KMainCharInfo_FindItemFromIID = reinterpret_cast<KMainCharInfo_FindItemFromIID_t>(0x696150);
typedef int(__cdecl* KMsg_Get_t)(DWORD);
KMsg_Get_t KMsg_Get = reinterpret_cast<KMsg_Get_t>(0x4B2550);
typedef int(__cdecl* KMsg_Get_Prefix_t)(DWORD, DWORD);
KMsg_Get_Prefix_t KMsg_Get_Prefix = reinterpret_cast<KMsg_Get_Prefix_t>(0x4B25C0);
typedef int(__thiscall* KMacro_CItem_IsUseable_t)(DWORD);
KMacro_CItem_IsUseable_t KMacro_CItem_IsUseable = reinterpret_cast<KMacro_CItem_IsUseable_t>(0x4B3C90);
typedef int(__cdecl* KMsg_SkillName_t)(DWORD);
KMsg_SkillName_t KMsg_SkillName = reinterpret_cast<KMsg_SkillName_t>(0x4B2B80);
typedef int(__cdecl* KWindowCollector_Load_t)(const char* name, int bScript, DWORD, DWORD, DWORD, DWORD);
KWindowCollector_Load_t KWindowCollector_Load = reinterpret_cast<KWindowCollector_Load_t>(0x6C0310);
typedef int(__cdecl* KWindowCollectorCurel_Load_t)(const char* name, int bScript, DWORD, DWORD, DWORD);
KWindowCollectorCurel_Load_t KWindowCollectorCurel_Load = reinterpret_cast<KWindowCollectorCurel_Load_t>(0x68C3A0); //fixed
typedef int(__thiscall* HellRelated_t)(DWORD, DWORD);
HellRelated_t HellRelated = reinterpret_cast<HellRelated_t>(0x656E60);
typedef int(__cdecl* KGameSys_SetHellTime_t)(int nTimeSec, bool bMSecView);
KGameSys_SetHellTime_t KGameSys_SetHellTime = reinterpret_cast<KGameSys_SetHellTime_t>(0x689D60);
typedef int(__thiscall* KGameSys_RefreshHellTime_t)(DWORD);
KGameSys_RefreshHellTime_t KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(0x689D20);

static int(__cdecl* KWindowCollector_Find)(const char* windowName); //find window
static bool(__cdecl* KWindowCollector_CloseReservation)(const char* windowName);
static int(__thiscall* KHyperView_FindElement)(int windowElement, const char* windowName); //find window element
static void(__thiscall* CHyperView_SetText)(int windowElement, const char* inputName, const char* setText);
bool(__cdecl* Send_Skill)(unsigned char bySkill, bool bGubun);
bool(__cdecl* Send_Item)(int fmax);

typedef int(__cdecl* SendPacket_t)(BYTE, const CHAR*, ...);
SendPacket_t AttackSendPacket;
SendPacket_t PreSkillSendPacket;
SendPacket_t PreSkillFocusShotSendPacket;
SendPacket_t SkillSendPacket;
SendPacket_t SkillBuffPacket;
SendPacket_t SkillAOESendPacket;
SendPacket_t SkillAOE2SendPacket;
SendPacket_t UseOnItemSendPacket;
SendPacket_t PickUpSendPacket;
SendPacket_t SendStopMove;

void AddInfoMessage(int a1, const char* Format, ...);
void AddChattingMessage(unsigned __int8 a1, int a2, const char* Format, ...);
void __cdecl ClearTarget();
void __cdecl LoadConfig();
void __cdecl LoadAllSkillsAndBuffs();
const std::vector<int>& GetSkills(int job, int grade);
const std::vector<int>& GetBuffs(int job, int grade);

void __cdecl RecordMovementPath();
void __cdecl FollowMovementPath();
void __cdecl PathSave();
void __cdecl PathLoad();
void __cdecl AddNewMovement(float x, float y, float z);
void __cdecl SpamNormalAttacks();
void __cdecl AttackWithSkill();
void __cdecl AutoRebuff();
void __cdecl AutoUseItems();
void __cdecl AutoPimpItem();
void AutoChargeSpinSlash();
int __cdecl DoSpinSlashSkill(int skillId, int targetId);
int __fastcall AutoChargeSpinRangeSpinSlash(DWORD* skillPtr, int target);
BOOL __cdecl IsSkillReady(void* thisPtr);
int __cdecl SetMove(float x, float y, float z);
int __cdecl FindClosestTargetInArea(int entityType, bool repeat);
int __cdecl FindClosestTargetOfType(int entityType);
int __cdecl doActionToClosestTarget();
void __cdecl monsterHitOrDead(int monsterId);
double __cdecl DistanceBetweenEntity(int player, int target);
int __cdecl Distance(int x1, int x2, int y1, int y2);
float __stdcall DistanceFloat(float a1, float a2, float a3, float a4);
bool __cdecl IsDeltaGreaterThanScaledMax(float a1, float a2, float scale);
bool __cdecl IsDeltaGreaterThanScaledMax2(float a1, float a2, float scale);
DWORD __cdecl GetBangoTargetPointer(int targetIndex);
int __cdecl GetId(int a1);
int __cdecl GetMyPlayerId();
int __cdecl GetSpeed(int a1);
void __cdecl SetSpeed(int a1, int newSpeed);
int __cdecl GetMinHP(int a1);
int __cdecl GetMaxHP(int a1);
int __cdecl m_iDie(int a1);
int __cdecl m_JobNo(int a1);
int __cdecl getKMacroCode(int a1);
int __cdecl GetEntityType(int a1);
int __cdecl GetName(int a1);
int __cdecl getXServer(int a1);
int __cdecl getYServer(int a1);
int __cdecl getZServer(int a1);
int __cdecl m_n64MState(int a1);
int __cdecl m_n64MState2(int a1);
float __cdecl getCharCurrentXPosition(int a1);
float __cdecl getCharCurrentYPosition(int a1);
float __cdecl getCharCurrentZPosition(int a1);
float __cdecl getServerZPosition(int a1);
void GotoPosition(int x, int y, int z);
float __cdecl SkillCompare0(int thisPtr);
float __cdecl SkillCompare1(int thisPtr);
float __cdecl SkillCompare2(int thisPtr);
float __cdecl SkillCompare3(int thisPtr);
float __cdecl SkillCompare5(int thisPtr);
BYTE PreSkill();
BYTE Skill();

int __cdecl GetLevel(int a1);
BOOL __cdecl isValidEntity(int a1);
BOOL __cdecl isValidEntityPlayer(int a1);
int __cdecl ProcessMovement();
void __cdecl GetInformationAboutEntities(int type);

void AFKCheckPressed();

bool IsTargetFileA(LPCSTR filename);
bool IsTargetFileW(LPCWSTR filename);
bool IsHackFolderA(LPCSTR filename);
bool IsHackFolderW(LPCWSTR filename);

HWND KalOnlineHWND;
DWORD KGameSys_m_pChattingControl = 0x9C961C;
DWORD CMyD3DApplication_g_pMyD3DApp = 0x9E9AD0;
DWORD KMainCharInfo_m_byJob = 0x9C948D;
DWORD KMainCharInfo_m_byGrade = 0x8CE1E8; //job change class
DWORD KGameSys_m_byMortal = 0x9C94C2;
DWORD KGameSys_m_nMP = 0x9C9668;
DWORD CGame_Character_m_Master = 0x8E05E4;
DWORD CGame_Character_m_Target_Clicked = 0x8E0610;
DWORD EntityIDs = 0x8E0614;
DWORD EntityIDsEnd = 0x8E0618;
DWORD XSystem_m_originPatchX = 0x8B42F8;
DWORD XSystem_m_originPatchY = 0x8B42FC;
DWORD CGame_Character_m_byUseComboSkill = 0x8E05FC;
DWORD KGameSys_m_nSelUID = 0x8CE1FC;
DWORD CGame_Character_m_bSkillCast = 0x8E05EE;
DWORD CGame_Character_m_bComboSkill = 0x8E05F8;
DWORD KGameSys_m_bGamePlay = 0x9C96A0;
DWORD TabKeyRange = 0x8E066C;
DWORD ZoomAddress = 0x880B6C;
float ZoomValue = 179.625;
DWORD KSetting_op_m_nParty_Refusal = 0x8CE1D9;
DWORD KSetting_op_m_nTrade_Refusal = 0x8CE1D8;
DWORD KSetting_op_m_nPVP_Refusal = 0x8CE1DA;
DWORD KGameSys_m_bTarget = 0x9C95FC;
DWORD XEngine_m_nAction = 0x8ED0B8;
DWORD BattleIndicator = 0x9C9990;

DWORD bSetFrame = 0x9CB5A4;
DWORD AttackPacketId = 0x6C55B9;
DWORD PreSkillPacketId = 0x430EC2;
DWORD PreSkillFocusShotPacketId = 0x431BCA;
DWORD SkillPacketId = 0x4314C5;
DWORD SkillAOEPacketId = 0x4315EE;
DWORD SkillAOE2PacketId = 0x43157C;
DWORD SkillBuffPacketId = 0x431CC7;
DWORD MovePacketId = 0x42D150;
DWORD StopMovePacketId = 0x42D153;
DWORD useOnItemPacketId = 0x5992DB;
DWORD itemPickupPacketId = 0x6C82BA;
DWORD itemPickUpPacketAppender = 0x6C82A0;

DWORD InventoryItemsArray;
DWORD myPlayerCurrentHealthXorKey1;
DWORD myPlayerCurrentHealthXorKey2;
DWORD myPlayerCurrentHealthMax;
DWORD myPlayerCurrentManaMin;
DWORD myPlayerCurrentManaMax;
DWORD C2S_USE_ITEM_PACKETTYPE = 0;
void(__cdecl* UseItemPacket)(char packetType, const char* packetSelectors, ...);

std::mutex behead_mtx;
std::mutex second_mtx;

static DWORD g_AfkDetectedAt = 0;
static bool  g_AfkPending = false;


char playerName[512] = {};

char afkCommand[512];
double dblHealthHealPercentage = 0.80;
double dblManaHealPercentage = 0.50;
DWORD dword_1002D468 = 0;
DWORD StartBotX = 0;
DWORD StartBotY = 0;
float StartBotScreenCoordsX = 0.0f;
float StartBotScreenCoordsY = 0.0f;
float StartBotScreenCoordsZ = 0.0f;
bool bGetMyPlayerName = true;
DWORD dwAutoChargeRange = 0;
DWORD ShutdownKalTimer = 0;
DWORD BeheadDelayTimer = 0;
DWORD bPvpBattleUI = 0;
DWORD bEnableConsole = 0;
DWORD bAttackOnlyFullHp = 0;
DWORD bIgnoreMonstersBehindObjects = 0;
DWORD bDropNoticeOff = 0;
DWORD bStopTimeOnLastPoint = 0;
DWORD bAutoTarget = 0;
DWORD bAutoNormalAttackSpam = 0;
bool bAttackHackToggle = 0;
DWORD bAttackHack = 0;
DWORD bSpinSlashMode = 0;
DWORD bSpinSlashRun = 0;
DWORD bEnableTab = 0;
DWORD cooldownsForSkills[256] = { };
DWORD dwGlobalSkillsDelay = 700;
bool isStopMovementSkill = false;
DWORD dwNoChargeFocusShot = 3300;
BYTE KnightUpwardSlash[2] = { 3, 7 };
BYTE KnightFlashingSlash[2] = { 5, 9 };
BYTE KnightSkillWideningWound[3] = { 3, 7, 13 };
BYTE KnightSkillPowerfulWideningWound[3] = { 3, 7, 41 };
int CurrentKnightMultiSkillUpwardSlashRotation = 0;
int CurrentKnightMultiSkillFlashingSlashRotation = 0;
int CurrentKnightMultiSkillWideningWoundRotation = 0;
int CurrentKnightMultiSkillPowerfulWideningWoundRotation = 0;

DWORD pimpItemItemId = 0;
DWORD pimpItemIID = 0;
bool donePolish = false;
bool donePolish2 = false;
bool donePimping = false;
DWORD dwAutoPimpDelay = 2000;

bool isUsingPreSkillAnimation = false;
DWORD globalSkillCooldown = 0;
DWORD LastSkillIndexAttackWithSkill = 0;
DWORD LastSkillIndexAutoChargeSpinSlash = 0;
DWORD LastSkillIndexAutoReBuff = 0;
DWORD skillAnimationsForSkills[256] = { };
bool bItemPick = false;
bool bBehead = false;
std::vector<std::pair<DWORD, DWORD>> beheadMonsters;

DWORD bPickupAllItems = 1;
DWORD bPickupAllItemsWithPacket = 1;
DWORD bBeheadWithPacket = 1;
BOOL bBeheadOnlyMyTarget = FALSE;

bool bShowTalismanDrops = 0;
char DropPrefix[256] = { 0 };

std::vector<std::tuple<int, int, int>> useInventoryItems(10);
std::vector<std::string> dropNames(5);
DWORD dwSpinSlashMaxCharge = 0;
DWORD dwDivinePunishment = 0;
DWORD bUseHalfSwingToCharge = 0;
DWORD bPowerfulWideningWoundLastHitOnly = 0;
DWORD dwDropMsgWeaponGrade = 0;
DWORD dwDropMsgArmorGrade = 0;

DWORD myOldSpeed = 0;
BOOL speedHackOn = FALSE;

BYTE isFollowingPath = 0;
BYTE isRecordingPath = 0;
DWORD MovementPathCount = 0;
DWORD StopTimeOnLastPointTimer = 0;
DWORD DelayUseOnLastPointTimer = 0;
DWORD SpinSlashMaxChargeTimer = 0;
DWORD LeftClickTimer = 0;
DWORD AttackMonsterTimer = 0;
DWORD dword_1004E748 = 0;
DWORD AFKCheckPressTimer = 0;
DWORD SpinSlashCooldownTimer = 0;
DWORD dword_1004E710 = 0;
DWORD dword_1004E718 = 0;
DWORD IdleeTimeAfterTargetsDeathTimer = 0;
DWORD IdleeTimeAfterTargetKneeTimer = 0;
DWORD AttackHackTimer = 0;
DWORD AttackSpamTimer = 0;
DWORD UseItemsTimer = 0;
static DWORD UseTeleportSystemTimer = GetTickCount() + 300000;
DWORD AutoPimpTimer = 0;
DWORD RebirthTimer = 0;
DWORD dword_1002D470;
DWORD dword_1002D478;
DWORD AFKAnswerTimer = 0;
DWORD MainLoopTimer = 0;
DWORD HealingTimer = 0;
DWORD ManaTimer = 0;
DWORD ManaUseEveryThree = 0;

DWORD dwShutdownTime = 0;
DWORD dwShutdownOnDeath = 0;
BOOL bUseRebirthOnDeath = 0;
DWORD dwActionAfterFindingNewTarget = 0;
DWORD dwBeheadKey = 0;
DWORD dwTargetSearchRange = 0;
DWORD dwSpotRadius = 0;
DWORD dwAfkCheckType = 0;
DWORD dwAfkSecondsLeft = 0;
DWORD dwIdleeTimeAfterTargetsDeath = 0;
DWORD dwIdleetimeAfterTargetKnee = 0;
DWORD dwStopTimeOnLastPoint = 0;
BOOL bAttackWhileLuring = 0;
DWORD dwDelayUseOnLastPoint = 0;
DWORD dword_1004E0D4 = 0;
DWORD dword_1004E0CC = 0;
DWORD dwLeftClickTime = 0;
DWORD dwTargetSearchRangeTab = 0;
DWORD dwBeheadDelay = 500;
DWORD dwItemPickupDistance = 500;
DWORD dwBeheadDistance = 500;
DWORD dwReadyBeheadDelay = 500;
DWORD dwAttackHackDelay = 100;
DWORD dwAttackSpamDelay = 100;
DWORD dwAttackSpamProtection = 0;
DWORD dwResetTargetIfNoDamageFor = 0;
DWORD ResetTargetIfNoDamageForStartTimer = 0;
DWORD dword_1004ED98[4] = { 0x41600000, 100, 0 };
char TeleportPosition[256] = { 0 };
DWORD dwTeleportAutoTimer = 300000;
BOOL bTeleportSystemOn = FALSE;

struct MovementStruct
{
	float currentX;
	float currentY;
	float x;
	float y;
	float z;
	DWORD elapsed;
};

MovementStruct lastMovement;
std::vector<MovementStruct> movements;
float lastX = 0.0f;
float lastY = 0.0f;
float lastZ = 0.0f;

// Global arrays
std::vector<int> g_Skills;
std::vector<int> g_Buffs;
static std::unordered_map<int, std::unordered_map<int, std::vector<int>>> g_AllSkills;
static std::unordered_map<int, std::unordered_map<int, std::vector<int>>> g_AllBuffs;
static std::unordered_map<int, std::unordered_map<int, int>> g_SkillCooldowns;
static std::unordered_map<int, std::unordered_map<int, int>> g_SkillAnimations;

// ---------------- Hardcoded reference data ---------------- //

// Job+Grade -> Skill List
static std::unordered_map<PLAYER_CLASS, std::unordered_map<int, std::vector<int>>> JobSkillTable = {
	{ PC_KNIGHT, {
		{1,  { 3, 15 }},                       // Wandering Knight
		{3,  { 3, 15, 5, 7, 9 }},                 // Apprentice Knight
		{7,  { 3, 15, 5, 7, 9, 16, 25, 17, 13 }},           // Vagabond Swordsman
		{11, { 3, 15, 5, 7, 9, 13, 15, 22, 41}},     // Commander
		{23, { 3, 15, 5, 7, 9, 16, 25, 17, 13, 38, 43 }}, // God of Sword
		{43, { 3, 15, 5, 7, 9, 13, 15, 22, 41, 42, 93 }}  // General
	}},
	{ PC_MAGE, {
		{1,  { 2, 3, 4, 23 }},                // Scholar
		{3,  { 2, 3, 4, 23, 9, 24, 25, 27 }}, // Literary Man
		{7,  { 2, 3, 4, 23, 9, 24, 25, 27, 31, 32, 33, 37, 41, 42, 43, 44, 45, 46, 47, 48 }}, // Hermit
		{11, { 2, 3, 4, 23, 9, 24, 25, 27, 36, 40 }}, // Chairperson of Joong-Bang
		{23, { 2, 3, 4, 23, 9, 24, 25, 27, 31, 32, 33, 37, 41, 42, 43, 44, 45, 46, 47, 48, 65, 66, 67, 73, 74, 75, 90 }}, // Ascetic
		{43, { 2, 3, 4, 23, 9, 24, 25, 27, 36, 40, 91, 93 }} // Military Adviser
	}},
	{ PC_ARCHER, {
		{1,  { 3, 4, 9 }},                    // Wandering Archer
		{3,  { 3, 4, 9, 6, 13, 14 }},         // Apprentice Archer
		{7,  { 3, 4, 9, 6, 13, 14, 16, 21 }}, // Expert Archer
		{11, { 3, 4, 9, 6, 13, 14, 18, 19, 22, 23, 36, 37, 38, 39, 40, 41, 42, 43 }}, // Imperial Commander
		{23, { 3, 4, 9, 6, 13, 14, 16, 21, 47, 51, 90, 92 }}, // God of Bow
		{43, { 3, 4, 9, 6, 13, 14, 18, 19, 22, 23, 36, 37, 38, 39, 40, 41, 42, 43, 49, 50, 91, 93 }} // Imperial General
	}},
	{ PC_THIEF, {
		{1,  {}},                             // Wandering Thief
		{3,  { 12 }},                         // Thief Guild member
		{7,  { 12, 14, 16, 17, 18 }},         // Hitman
		{11, { 12, 19, 22, 23 }},                 // I. Swordman
		{23, { 12, 14, 16, 17, 18, 19, 22, 23, 36, 90 }}, // Dark Shadow
		{43, { 12, 19, 22, 23, 28, 32, 91, 93 }}          // Unearthly Ghost
	}}
};

// Job+Grade -> Buff List
static std::unordered_map<PLAYER_CLASS, std::unordered_map<int, std::vector<int>>> JobBuffTable = {
	{ PC_KNIGHT, {
		{1,  { 10 }},                 // Wandering Knight
		{3,  { 10 }},                 // Apprentice Knight
		{7,  { 10, 24 }},             // Vagabond Swordsman
		{11, { 18, 19, 10 }},         // Commander
		{23, { 10, 24, 90, 92 }},     // God of Sword
		{43, { 10, 18, 19, 40, 91 }}  // General
	}},
	{ PC_MAGE, {
		{1,  { }},                    // Scholar
		{3,  { 15, 26, 17, 18, 19, 20, 21 }},             // Literary Man
		{7,  { 15, 26, 17, 18, 19, 20, 21, 38}},          // Hermit
		{11, { 15, 26, 17, 18, 19, 20, 21, 39, 49, 50, 51, 52, 53, 76 }}, // Chairperson of Joong-Bang
		{23, { 15, 26, 17, 18, 19, 20, 21, 38, 64, 92 }},                    // Ascetic
		{43, { 15, 26, 17, 18, 19, 20, 21, 39, 49, 50, 51, 52, 53, 76, 69, 72 }}  // Military Adviser
	}},
	{ PC_THIEF, {
		{1,  {}},                     // Wandering Thief
		{3,  {}},                     // Thief Guild member
		{7,  {}},                     // Hitman
		{11, { 13, 20, 63 }},         // I. Swordman
		{23, { 92 }},                 // Dark Shadow
		{43, { 13, 20, 63 }}          // Unearthly Ghost
	}},
	{ PC_ARCHER, {
		{1,  {}},
		{3,  { 10 }},                 // Apprentice Archer
		{7,  { 10, 24, 25, 26, 28, 29 }}, // Expert Archer
		{11, { 10 }},                 // Imperial Commander
		{23, { 10, 24, 25, 26, 28, 29 }}, // God of Bow
		{43, { 10 }}                  // Imperial General
	}}
};

// Maps SkillID -> INI key name
std::unordered_multimap<int, std::string> SkillNameTable = {
	// ================= KNIGHT =================
	{3,  _XOR_("Knight_LightningSlash")},
	{5,  _XOR_("Knight_TranscendentalBlow")},
	{7,  _XOR_("Knight_UpwardSlash")},
	{9,  _XOR_("Knight_FlashingSlash")},
	{13, _XOR_("Knight_WideningWound")},
	{15, _XOR_("Knight_ShieldAttack")},
	{16, _XOR_("Knight_PowerfulUpwardSlash")},
	{17, _XOR_("Knight_BrutalAttack")},
	{22, _XOR_("Knight_ShieldOffense")},
	{25, _XOR_("Knight_HalfSwing")},
	{38, _XOR_("Knight_SpinSlash")},
	{41, _XOR_("Knight_PowerfulWideningWound")},
	{42, _XOR_("Knight_ProvocationOfBlow")},
	{43, _XOR_("Knight_SwordDance")},

	//4th Knight Attack Skills
	{93, _XOR_("Knight_TheWaveOfEarth")},

	// Knight Buffs
	{10, _XOR_("Knight_IncreasingConcentration")},
	{18, _XOR_("Knight_ForceOfDefense")},
	{19, _XOR_("Knight_CallOfDefense")},
	{24, _XOR_("Knight_Berserk")},
	{40, _XOR_("Knight_PerfectDefense")},

	//4th Knight Buffs.
	{90, _XOR_("Knight_ShoutOfDefense")},
	{92, _XOR_("Knight_ShoutOfFightingSpirit")},
	{91, _XOR_("Knight_TheBoomOfEarth")},

	// =============== MAGICIAN ================
	{2, _XOR_("Magician_FireMagic")},
	{3, _XOR_("Magician_IceMagic")},
	{4, _XOR_("Magician_LightningMagic")},
	{9, _XOR_("Magician_ShockWave")},
	{23, _XOR_("Magician_LightningBlow")},
	{24, _XOR_("Magician_SplashyIce")},
	{25, _XOR_("Magician_FireBlow")},
	{27, _XOR_("Magician_Frost")},
	{31, _XOR_("Magician_LightningSummons")},
	{32, _XOR_("Magician_Hail")},
	{33, _XOR_("Magician_FlameBomb")},
	{36, _XOR_("Magician_Hypnotism")},
	{37, _XOR_("Magician_ColdBinding")},
	{40, _XOR_("Magician_SoulDestruction")},
	{41, _XOR_("Magician_ChainLightning")},
	{42, _XOR_("Magician_Thunder")},
	{43, _XOR_("Magician_ThunderStorm")},
	{44, _XOR_("Magician_IceRestriction")},
	{45, _XOR_("Magician_IceStorm")},
	{46, _XOR_("Magician_Explosion")},
	{47, _XOR_("Magician_ExplosiveBurst")},
	{48, _XOR_("Magician_FireStorm")},
	{65, _XOR_("Magician_FlameInjection")},
	{66, _XOR_("Magician_Icicle")},
	{67, _XOR_("Magician_LightningArrow")},
	{73, _XOR_("Magician_Fireball")},
	{74, _XOR_("Magician_IceArrow")},
	{75, _XOR_("Magician_Thunderbolt")},

	//4th Skills Maigician Attacks
	{90, _XOR_("Magician_Punishment")},
	{91, _XOR_("Magician_Incapacition")},
	{93, _XOR_("Magician_Bombing")},

	// Magician Buffs
	{15, _XOR_("Magician_Meditation")},
	{17, _XOR_("Magician_DefensiveIncantation1")},
	{18, _XOR_("Magician_DefensiveIncantation2")},
	{19, _XOR_("Magician_DefensiveIncantation3")},
	{20, _XOR_("Magician_DefensiveIncantation4")},
	{21, _XOR_("Magician_DefensiveIncantation5")},
	{26, _XOR_("Magician_SpeedUp")},
	{38, _XOR_("Magician_RefiningWeapon")},
	{39, _XOR_("Magician_DefenseImprovement")},
	{49, _XOR_("Magician_BlessingOfStrength")},
	{50, _XOR_("Magician_BlessingOfHealth")},
	{51, _XOR_("Magician_BlessingOfAgility")},
	{52, _XOR_("Magician_BlessingOfIntelligence")},
	{53, _XOR_("Magician_IncreaseOfCriticalHit")},
	{63, _XOR_("Magician_DefensiveIncantation6")},
	{64, _XOR_("Magician_magicIntensification")},
	{69, _XOR_("Magician_Blessing")},
	{72, _XOR_("Magician_TherapeuticTouch")},
	{76, _XOR_("Magician_CounterDamage")},

	//4th Skills Magician Buffs
	{92, _XOR_("Magician_ReleasingTheEnergy")},

	// ================= THIEF =================
	{12, _XOR_("Thief_DualShadow")},
	{14, _XOR_("Thief_FatalWound")},
	{16, _XOR_("Thief_VitalStrike")},
	{17, _XOR_("Thief_Rupture")},
	{18, _XOR_("Thief_FinalBlow")},
	{19, _XOR_("Thief_SpinAttack")},
	{22, _XOR_("Thief_ArmorBreaker")},
	{23, _XOR_("Thief_TwinBladeStrike")},
	{28, _XOR_("Thief_LightningSlash")},
	{32, _XOR_("Thief_ShadowSlash")},
	{36, _XOR_("Thief_SpinBlade")},

	//4th Thief Attacks
	{91, _XOR_("Thief_StrikeOfGod") },
	{93, _XOR_("Thief_DestroyingArmor") },
	{90, _XOR_("Thief_CriticalStrike") },

	// Thief Buffs
	{13, _XOR_("Thief_DanceOfKilling")},
	{20, _XOR_("Thief_CounterAttack")},
	{63, _XOR_("Thief_CounterOffensive")},

	//4th Thief Buffs
	{92, _XOR_("Thief_CirticalDiffusion") },

	// ================= ARCHER =================
	{3,  _XOR_("Archer_StaggeringBlow")},
	{4,  _XOR_("Archer_PassiveAttack")},
	{6,  _XOR_("Archer_FlamyArrow")},
	{9,  _XOR_("Archer_HeartBreaker")},
	{13, _XOR_("Archer_PoisonArrow")},
	{14, _XOR_("Archer_BlowUpArrow")},
	{16, _XOR_("Archer_FocusShot")},
	{18, _XOR_("Archer_LifeAbsorption")},
	{19, _XOR_("Archer_Pain")},
	{21, _XOR_("Archer_MysteriousArrow")},
	{22, _XOR_("Archer_SpeedOfAttackReducer")},
	{23, _XOR_("Archer_SightInterruption")},
	{36, _XOR_("Archer_CurseOfStrength")},
	{37, _XOR_("Archer_CurseOfHealth")},
	{38, _XOR_("Archer_CurseOfAgility")},
	{39, _XOR_("Archer_CurseOfIntelligence")},
	{40, _XOR_("Archer_CurseOfWisdom")},
	{41, _XOR_("Archer_CurseOfDefense")},
	{42, _XOR_("Archer_PoisonCloud")},
	{43, _XOR_("Archer_LossOfConfidence")},
	{47, _XOR_("Archer_ArrowRain")},
	{49, _XOR_("Archer_ArrowExplosion")},
	{50, _XOR_("Archer_VirulentArrow")},
	{51, _XOR_("Archer_CombativeSpirit")},

	//4th Archer Attacks
	{90, _XOR_("Archer_OneHitStrike") },
	{92, _XOR_("Archer_ArrowsOfTheMaster") },
	{91, _XOR_("Archer_MassiveFire") },
	{93, _XOR_("Archer_SpiritOfTheArrows") },

	// Archer Buffs
	{10, _XOR_("Archer_MuscleSolidation")},
	{24, _XOR_("Archer_LightningResistance")},
	{25, _XOR_("Archer_IceResistance")},
	{26, _XOR_("Archer_FireResistance")},
	{28, _XOR_("Archer_CurseResistance")},
	{29, _XOR_("Archer_NonAttributionResistance")}
};

std::string hackDirectory;

void __cdecl GetHackDirectoryPath()
{
	char tempPath[512];
	DWORD len = GetTempPathA(512, tempPath);

	if (len == 0 || len > 512) {
		OutputDebugStringFormat(_XOR_("Failed to get temp directory"));
		return;
	}

	// Build full path to HackPath.txt
	std::string filePath = std::string(tempPath) + _XOR_("HackPath.txt");

	// Open and read file
	std::ifstream in(filePath);
	if (!in) {
		OutputDebugStringFormat(_XOR_("Failed to open file: %s"), filePath);

		HMODULE hModule = NULL;

		GetModuleHandleExA(
			GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
			(LPCSTR)&GetHackDirectoryPath,
			&hModule
		);

		char path[MAX_PATH] = {};
		GetModuleFileNameA(hModule, path, MAX_PATH);
		
		PathRemoveFileSpecA(path);

		OutputDebugStringFormat(_XOR_("Path: %s"), path);
		hackDirectory = std::string(path);

		return;
	}

	std::getline(in, hackDirectory, '\0'); // read whole file
	OutputDebugString(hackDirectory.c_str());
	in.close();
}

std::string GetProcessExePath()
{
	char path[MAX_PATH];
	DWORD len = GetModuleFileNameA(NULL, path, MAX_PATH);
	if (len == 0 || len == MAX_PATH) // buffer too small or error
		return "";
	return std::string(path, len);
}

// Extract only the filename (e.g., "notepad.exe")
std::string GetProcessExeName()
{
	std::string fullPath = GetProcessExePath();
	if (fullPath.empty())
		return "";

	// Find the last backslash
	size_t pos = fullPath.find_last_of("\\");
	if (pos == std::wstring::npos)
		return fullPath; // no path separators, return as is
	return fullPath.substr(pos + 1);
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

// Function to get current PEB (x64 specific; for x86 use inline asm or other methods)
PPEB GetPEB() {
#ifdef _WIN64
	return (PPEB)__readgsqword(0x60);
#else
	return (PPEB)__readfsdword(0x30);
#endif
}

// VERY simplified / dangerous example — needs proper LIST_ENTRY walking + locking
void UnlinkFromPEB(HMODULE hMod) {
	PPEB peb = GetPEB();  // your function to get current PEB
	PPEB_LDR_DATA ldr = peb->Ldr;
	if (!ldr) return;

	PLIST_ENTRY head = &ldr->InLoadOrderModuleList;
	PLIST_ENTRY entry = head->Flink;

	while (entry != head) {
		PLDR_DATA_TABLE_ENTRY module = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
		if (module->DllBase == hMod) {
			// Unlink from all 3 lists
			module->InLoadOrderLinks.Blink->Flink = module->InLoadOrderLinks.Flink;
			module->InLoadOrderLinks.Flink->Blink = module->InLoadOrderLinks.Blink;

			module->InMemoryOrderLinks.Blink->Flink = module->InMemoryOrderLinks.Flink;
			module->InMemoryOrderLinks.Flink->Blink = module->InMemoryOrderLinks.Blink;

			module->InInitializationOrderLinks.Blink->Flink = module->InInitializationOrderLinks.Flink;
			module->InInitializationOrderLinks.Flink->Blink = module->InInitializationOrderLinks.Blink;

			// Optional: zero some fields to look less suspicious
			module->FullDllName.Length = 0;
			module->BaseDllName.Length = 0;
			break;
		}
		entry = entry->Flink;
	}
}

PPEB GetCurrentPeb() {
#ifdef _M_X64
	return (PPEB)__readgsqword(0x60);
#else
	return (PPEB)__readfsdword(0x30);
#endif
}

BOOL RenameDllInPeb(HMODULE hMod, LPCWSTR newName) {
	if (!hMod || !newName || !*newName) return FALSE;

	PPEB peb = GetCurrentPeb();
	if (!peb) return FALSE;

	PPEB_LDR_DATA ldr = peb->Ldr;
	if (!ldr) return FALSE;

	PLIST_ENTRY head = &ldr->InLoadOrderModuleList;
	PLIST_ENTRY entry = head->Flink;

	// ---- Walk the load order list ----
	while (entry != head) {
		PLDR_DATA_TABLE_ENTRY module = CONTAINING_RECORD(entry, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
		if (module->DllBase == hMod) {
			// ---- Allocate new UNICODE_STRING for the new name ----
			USHORT newLen = (USHORT)(wcslen(newName) * sizeof(WCHAR));
			USHORT newMaxLen = newLen + sizeof(WCHAR); // + null terminator

			// Allocate from process heap (RtlAllocateHeap is stable across versions)
			PVOID newBuffer = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, newMaxLen);
			if (!newBuffer) return FALSE;

			// Copy the new name
			wcscpy_s((WCHAR*)newBuffer, newMaxLen / sizeof(WCHAR), newName);

			// ---- Replace FullDllName ----
			// Free old buffer if it was allocated? (optional – but might cause issues if the old name was static)
			// We'll just leak the old buffer (it's usually part of the module's PE, not heap).
			module->FullDllName.Buffer = (PWSTR)newBuffer;
			module->FullDllName.Length = newLen;
			module->FullDllName.MaximumLength = newMaxLen;

			// ---- Replace BaseDllName (filename only) ----
			// You might want to extract the filename from newName, or just reuse the same buffer.
			// For simplicity, we set BaseDllName to the same full path (or you can set to just the file part).
			// Let's set it to the file part only (after last backslash)
			const WCHAR* pFileName = wcsrchr(newName, L'\\');
			if (pFileName) pFileName++; else pFileName = newName;

			USHORT baseLen = (USHORT)(wcslen(pFileName) * sizeof(WCHAR));
			USHORT baseMax = baseLen + sizeof(WCHAR);
			PVOID baseBuffer = RtlAllocateHeap(GetProcessHeap(), HEAP_ZERO_MEMORY, baseMax);
			if (!baseBuffer) {
				// If allocation fails, we still have the FullDllName set, but we can fallback.
				// We'll just set BaseDllName to the same as FullDllName.
				module->BaseDllName = module->FullDllName;
			}
			else {
				wcscpy_s((WCHAR*)baseBuffer, baseMax / sizeof(WCHAR), pFileName);
				module->BaseDllName.Buffer = (PWSTR)baseBuffer;
				module->BaseDllName.Length = baseLen;
				module->BaseDllName.MaximumLength = baseMax;
			}

			return TRUE;
		}
		entry = entry->Flink;
	}
	return FALSE; // module not found
}

DWORD getVolumeHash()
{
	DWORD serialNum = 0;

	// Determine if this volume uses an NTFS file system.      
	GetVolumeInformation(_XOR_("c:\\"), NULL, 0, &serialNum, NULL, NULL, NULL, 0);
	return serialNum;
}

std::string UniqueRandomString(int len)
{
	// Use current time as seed for random generator 
	srand((DWORD)getVolumeHash());
	std::string str = _XOR_("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
	std::string newstr;
	int pos;
	while (newstr.size() != len) {
		pos = ((rand() % (str.size() - 1)));
		newstr += str.substr(pos, 1);
	}
	return newstr;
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

DWORD WINAPI CheckHardwareId(LPVOID lpParam) {
	char szGuid[255] = { 0 };
	HKEY hKey = 0;
	DWORD dwType = 0;
	DWORD dwBufSize = 255;

	//Registry HWID
	if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, _XOR_("Software\\Microsoft\\Cryptography"), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS)
	{
		dwType = REG_SZ;
		if (RegQueryValueEx(hKey, _XOR_("MachineGuid"), 0, &dwType, (BYTE*)&szGuid, &dwBufSize) != ERROR_SUCCESS)
			Log(true, _XOR_("Couldn't Retieve HardwareId!\n"));
		RegCloseKey(hKey);
	}

	std::string GUID(szGuid);
	GUID.erase(std::remove(GUID.begin(), GUID.end(), '-'), GUID.end());

	HardwareID.clear();

	std::string szTmp1 = GUID.substr(8 - 1, 12);
	std::string szTmp2 = GUID.substr(12 - 1, 12);

	char tempHex[100];
	for (int i = 0; i < 12; i++) {
		sprintf(tempHex, _XOR_("%X"), (BYTE)szTmp1.substr(i, 1).c_str()[0] + (BYTE)szTmp2.substr(i, 1).c_str()[0]);
		HardwareID.append(tempHex);
	}

	//C:/ Drive HardwareId
	CHAR volumeName[MAX_PATH + 1] = { 0 };
	CHAR fileSystemName[MAX_PATH + 1] = { 0 };
	DWORD serialNumber = 0;
	DWORD maxComponentLen = 0;
	DWORD fileSystemFlags = 0;

	if (!GetVolumeInformation(_XOR_("C:\\"), volumeName, sizeof(volumeName), &serialNumber, &maxComponentLen, &fileSystemFlags, fileSystemName, sizeof(fileSystemName)) == TRUE)
	{
		Log(true, _XOR_("Failed to get Hardware Id, error %u\n"), GetLastError());
	}

	signed int harddriveSerial = (signed int)serialNumber;
	harddriveSerial = abs(harddriveSerial);

	char temp[255] = { 0 };
	sprintf(temp, _XOR_("%d"), harddriveSerial);
	//pad temp with zeros until 10 in size.
	int padLen = 11 - strlen(temp); // Calc Padding length
	if (padLen < 0) padLen = 0;    // Avoid negative length
	sprintf(temp, _XOR_("%s%*.*s"), temp, padLen, padLen, _XOR_("00000000000"));
	HardwareID.append(temp);

	DWORD CheckSum = 0;
	DWORD Check_CheckSum = 0;
	for (int i = 24; i <= 34; i++) {
		CheckSum = CheckSum + std::stoi(HardwareID.substr(i, 1), nullptr, 10) * i;
	}

	char finalSerial[512] = { 0 };
	sprintf(finalSerial, _XOR_("http://highgamer.com/kalonline/HID3.php?id=%s"), HardwareID.c_str());
	Log(true, _XOR_("Your Hardware ID: %s\n"), HardwareID.c_str());

	char buffer[300];
	int BytesToRead = 99;

	const sion::String url = finalSerial;

	HMODULE ws2_32Handle = GetModuleHandleA(_XOR_("ws2_32.dll"));
	if (ws2_32Handle) {
		FARPROC WSAConnectFunctionAddress = GetProcAddress(ws2_32Handle, _XOR_("WSAConnect"));

		if (WSAConnectFunctionAddress) {
			DWORD oldProtect;
			VirtualProtect((LPVOID)WSAConnectFunctionAddress, 5, PAGE_EXECUTE_READWRITE, &oldProtect);
			memcpy((void*)WSAConnectFunctionAddress, _XOR_("\x8B\xFF\x55\x8B\xEC"), 5); // Replace hook back.
			VirtualProtect((LPVOID)WSAConnectFunctionAddress, 5, oldProtect, &oldProtect);
		}
	}

	auto resp = sion::Fetch(url);

	if (resp.StrBody().empty()) {
		Log(true, _XOR_("The program can't connect to internet, Hardware ID is disabled\n"));
		HW_RegisterTime = 0;
		HW_DaysTotal = 0;
		hasSubscription = false;
	}
	else {
		memcpy(buffer, resp.StrBody().c_str(), (resp.StrBody().length() > 299) ? 299 : resp.StrBody().length());
	}

	char* token;
	/* get the first token */
	token = strtok(buffer, "|");
	int count = 0;
	bool OK = false;
	std::string subscriberName;
	/* walk through other tokens */
	while (token != NULL) {
		if (count == 0 && strcmp(token, _XOR_("OK")) == 0)
			OK = true;
		if (count == 1 && OK)
			subscriberName = token;
		if (count == 2 && OK)
			Check_CheckSum = atoi(token);
		if (count == 3 && OK)
			HW_RegisterTime = atoi(token);
		if (count == 4 && OK)
			HW_DaysTotal = atoi(token);

		token = strtok(NULL, "|");
		count++;
	}

	time_t registerTime = HW_RegisterTime;
	struct tm* tm = gmtime(&registerTime);
	tm->tm_mday += HW_DaysTotal;
	time_t end_date = mktime(tm); //when time will end

	char outstr[200];
	const char* fmt = _XOR_("%a, %b %d, %Y %T %z");
	strftime(outstr, sizeof(outstr), fmt, tm);

	if (subscriberName.length() > 0)
		Log(true, _XOR_("Welcome %s\n"), subscriberName.c_str());

	if (CheckSum != Check_CheckSum)
	{
		Log(true, _XOR_("Subscription Hack attempt, Bot Disabled\n"));
		hasSubscription = false;
	}

	if (HW_RegisterTime == 0 || HW_DaysTotal == 0) {
		Log(true, _XOR_("Your out of days to use the bot, please refill your days with HighGamer.com\nDiscord: HighGamer.com#8990\n"));
		hasSubscription = false;
	}
	else {
		Log(true, _XOR_("Stop working on %s\n"), outstr);
	}

	if (HW_DaysTotal == 10000) {
		Log(true, _XOR_("You have a lifetime subscription to the old legacy bot,\nif you want to use this new bot please contact\nSkype: HighGamer.com or Discord: HighGamer.com#8990\nTo have your lifetime subscription converted to 4 months\n"));
	}

	hasSubscription = true;
	exit:

	std::thread([=]() {
		TimeLeftThread(NULL);
	}).detach();
	//CreateThread(0, 0, (LPTHREAD_START_ROUTINE)TimeLeftThread, 0, 0, 0); //not needed
	return 1;
}

DWORD WINAPI TimeLeftThread(LPVOID lpParam) {
	while (1) {
		//Get Future time
		time_t registerTime = HW_RegisterTime;
		struct tm* tm = gmtime(&registerTime);
		tm->tm_mday += HW_DaysTotal;
		time_t end_date = mktime(tm); //when time will end

		//Get UTC current time
		time_t now;
		struct tm* tmp;
		now = time(NULL);
		tmp = gmtime(&now);

		double secondsLeft = difftime(end_date, mktime(tmp));
		long total = (long)secondsLeft;
		int seconds, hours, minutes;
		minutes = total / 60;
		seconds = total % 60;
		hours = minutes / 60;
		minutes = minutes % 60;

		//Terminate the bot.
		if (total <= 0 || HW_RegisterTime == 0 || HW_DaysTotal == 0) {
#ifdef OFFICAL
			AddChattingMessage(0x26u, 255, _XOR_("Ran out of time, Refill your subscription to be able to bot again."));
			AddChattingMessage(0x26u, 255, _XOR_("Discord: @Private_Bot   Discord Channel : discord.gg/PrivateBot"));
			AddChattingMessage(0x26u, 255, _XOR_("Discord: HighGamer.com#8990      Skype: HighGamer.com"));
			AddChattingMessage(0x26u, 255, _XOR_("Just send money 25$/month or $100/lifetime"));
			AddChattingMessage(0x26u, 255, _XOR_("PayPal : sales@highgamer.com"));
			AddChattingMessage(0x26u, 255, _XOR_("With a note of your hardware id."));
			AddChattingMessage(0x26u, 255, _XOR_("Hardware id = %s"), HardwareID.c_str());
#endif
#ifdef OFFICAL_NOT
			AddChattingMessage(0x26u, 255, _XOR_("Ran out of time, Refill your subscription to be able to bot again."));
			AddChattingMessage(0x26u, 255, _XOR_("Discord: @Private_Bot   Discord Channel : discord.gg/PrivateBot"));
			AddChattingMessage(0x26u, 255, _XOR_("Just send money to PayPal below."));
			AddChattingMessage(0x26u, 255, _XOR_("PayPal : sales@highgamer.com"));
			AddChattingMessage(0x26u, 255, _XOR_("With a note of your hardware id."));
			AddChattingMessage(0x26u, 255, _XOR_("Hardware id = %s"), HardwareID.c_str());
#endif
			hasSubscription = false;
		}
		else {
			AddInfoMessage(255, _XOR_("Subscription: %d:%02d:%02d time left.\n"), hours, minutes, seconds);
			Log(false, _XOR_("Subscription: %d:%02d:%02d time left.\n"), hours, minutes, seconds);
			hasSubscription = true;
		}
		Sleep(60000);
	}
	return 1;
}

BOOL APIENTRY DllMain( HANDLE hModule, DWORD  ul_reason_for_call, LPVOID lpReserved)
{
	// to avoid compiler lvl4 warnings 
    LPVOID lpDummy = lpReserved;
    lpDummy = NULL;
    
    switch (ul_reason_for_call)
	{
	    case DLL_PROCESS_ATTACH: InitInstance(hModule); break;
	    case DLL_PROCESS_DETACH: ExitInstance(); break;
        case DLL_THREAD_ATTACH:  break;
	    case DLL_THREAD_DETACH:  break;
	}
    return TRUE;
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

		Log(false, _XOR_("  Section %3d: %p...%p %-10s (%u bytes)\n"),
			scn,
			imageBase + pSectionHdr->VirtualAddress,
			imageBase + pSectionHdr->VirtualAddress + pSectionHdr->Misc.VirtualSize - 1,
			scnName,
			pSectionHdr->Misc.VirtualSize);
		++pSectionHdr;
	}
}

void PressKey(HWND hwnd, int keycode) {
	DWORD gameThreadId = GetWindowThreadProcessId(hwnd, NULL);
	DWORD foregroundThreadId = GetWindowThreadProcessId(GetForegroundWindow(), NULL);
	DWORD currentThreadId = GetCurrentThreadId();

	// Show and restore window
	ShowWindow(hwnd, SW_RESTORE);
	SetWindowPos(hwnd, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);

	// Attach input queues
	AttachThreadInput(currentThreadId, foregroundThreadId, TRUE);
	AttachThreadInput(currentThreadId, gameThreadId, TRUE);
	SetForegroundWindow(hwnd);
	SetFocus(hwnd);
	SetActiveWindow(hwnd);

	PostMessage(hwnd, WM_KEYDOWN, VK_MENU, 0);
	Sleep(10);
	PostMessage(hwnd, WM_KEYUP, VK_MENU, 0);

	SendMessage(hwnd, WM_KEYDOWN, VK_MENU, 0);
	Sleep(10);
	SendMessage(hwnd, WM_KEYUP, VK_MENU, 0);

	SendMessageA(hwnd, WM_MOUSEWHEEL, 0, 0x1F401F4);
	Sleep(10);
	SendMessageA(hwnd, WM_KEYDOWN, keycode, MapVirtualKeyW((unsigned int)keycode, 0u) << 16);
	Sleep(10);
	SendMessageA(hwnd, WM_CHAR, keycode, 0);
	Sleep(10);
	SendMessageA(hwnd, WM_KEYUP, keycode, MapVirtualKeyW((unsigned int)keycode, 0u) << 16);

	SwitchToThisWindow(hwnd, TRUE);
	AttachThreadInput(currentThreadId, foregroundThreadId, FALSE);
	AttachThreadInput(currentThreadId, gameThreadId, FALSE);

	/*if (!keyboardDevice) {
		AddInfoMessage(255, _XOR_("Interception keyboard device not found, cannot send afk key input."));
		return;
	}

	InterceptionKeyStroke k{};
	ScanResult scanCode = KeyScanConverter(KeyToString(keycode));

	// Scan code for 'G' key (0x22 in set 1)
	k.code = scanCode.scanCode;
	k.state = INTERCEPTION_KEY_DOWN | (scanCode.extended ? INTERCEPTION_KEY_E0 : 0);

	interception_send(context, keyboardDevice, reinterpret_cast<InterceptionStroke*>(&k), 1);

	Sleep(1); // equivalent to KeyPressDelay = 1
	k.state = INTERCEPTION_KEY_UP | (scanCode.extended ? INTERCEPTION_KEY_E0 : 0);
	interception_send(context, keyboardDevice, reinterpret_cast<InterceptionStroke*>(&k), 1);
	*/
	
}

static void SendMapKey(int key)
{
	PostMessageW(KalOnlineHWND, WM_KEYDOWN, (unsigned int)key, MapVirtualKeyW((unsigned int)key, 0u) << 16);
	Sleep(5);
	PostMessageW(KalOnlineHWND, WM_KEYUP, (unsigned int)key, MapVirtualKeyW((unsigned int)key, 0u) << 16);
}

static void SendMapKeyWait(int key, int wait)
{
	PostMessageW(KalOnlineHWND, WM_KEYDOWN, (unsigned int)key, MapVirtualKeyW((unsigned int)key, 0u) << 16);
	Sleep(wait);
	PostMessageW(KalOnlineHWND, WM_KEYUP, (unsigned int)key, MapVirtualKeyW((unsigned int)key, 0u) << 16);
}

static void SendLetter(int key)
{
	PostMessageW(KalOnlineHWND, WM_CHAR, (unsigned int)key, 0);
}


static void SendMapKeyNoFlags(int key)
{
	PostMessageW(KalOnlineHWND, WM_KEYDOWN, (unsigned int)key, 0);
	PostMessageW(KalOnlineHWND, WM_KEYUP, (unsigned int)key, 0);
}

static void SendReturn()
{
	PostMessageW(KalOnlineHWND, WM_KEYDOWN, (unsigned int)VK_RETURN, 0x001C0001);
	PostMessageW(KalOnlineHWND, WM_CHAR, (unsigned int)VK_RETURN, 0);
	PostMessageW(KalOnlineHWND, WM_KEYUP, (unsigned int)VK_RETURN, 0xC01C0001);
}

static void MouseMove(unsigned short x, unsigned short y)
{
	SendMessageW(KalOnlineHWND, WM_MOUSEMOVE, 0, (((WORD)y) << 0x10) | ((WORD)x));
	Sleep(5);
}

static void SendLeftClick(int x, int y)
{
	int num = (int)((WORD)y) << 16 | (int)((WORD)x);
	PostMessageW(KalOnlineHWND, WM_LBUTTONDOWN, 1u, num);
	Sleep(5);
	PostMessageW(KalOnlineHWND, WM_LBUTTONUP, 0u, num);
}

static void SendRightClick(int x, int y)
{
	int num = (int)((WORD)y) << 16 | (int)((WORD)x);
	PostMessageW(KalOnlineHWND, WM_RBUTTONDOWN, 1u, num);
	Sleep(5);
	PostMessageW(KalOnlineHWND, WM_RBUTTONUP, 0u, num);
}

static void SendLeftDoubleClick(int x, int y)
{
	int num = (int)((WORD)y) << 16 | (int)((WORD)x);
	// Send double-click message
	PostMessageW(KalOnlineHWND, WM_LBUTTONDOWN, MK_LBUTTON, num);
	PostMessageW(KalOnlineHWND, WM_LBUTTONUP, 0, num);
	PostMessageW(KalOnlineHWND, WM_LBUTTONDBLCLK, MK_LBUTTON, num);
	PostMessageW(KalOnlineHWND, WM_LBUTTONUP, 0, num);
}

static void SendRightDoubleClick(int x, int y)
{
	int num = (int)((WORD)y) << 16 | (int)((WORD)x);
	// Send double-click message
	PostMessageW(KalOnlineHWND, WM_RBUTTONDOWN, MK_LBUTTON, num);
	PostMessageW(KalOnlineHWND, WM_RBUTTONUP, 0, num);
	PostMessageW(KalOnlineHWND, WM_RBUTTONDBLCLK, MK_LBUTTON, num);
	PostMessageW(KalOnlineHWND, WM_RBUTTONUP, 0, num);
}

int KeyConverter(char *key) {

	int i = 0;
	while (key[i])
	{
		key[i] = tolower(key[i]);
		i++;
	}

	if (strcmp(key, _XOR_("left")) == 0)
		return VK_LEFT;
	if (strcmp(key, _XOR_("right")) == 0)
		return VK_RIGHT;
	if (strcmp(key, _XOR_("up")) == 0)
		return VK_UP;
	if (strcmp(key, _XOR_("down")) == 0)
		return VK_DOWN;
	if (strcmp(key, _XOR_("enter")) == 0)
		return VK_RETURN;
	if (strcmp(key, _XOR_("spacebar")) == 0)
		return VK_SPACE;
	if (strcmp(key, _XOR_("tab")) == 0)
		return VK_TAB;
	if (strcmp(key, _XOR_("0")) == 0)
		return VK_0;
	if (strcmp(key, _XOR_("1")) == 0)
		return VK_1;
	if (strcmp(key, _XOR_("2")) == 0)
		return VK_2;
	if (strcmp(key, _XOR_("3")) == 0)
		return VK_3;
	if (strcmp(key, _XOR_("4")) == 0)
		return VK_4;
	if (strcmp(key, _XOR_("5")) == 0)
		return VK_5;
	if (strcmp(key, _XOR_("6")) == 0)
		return VK_6;
	if (strcmp(key, _XOR_("7")) == 0)
		return VK_7;
	if (strcmp(key, _XOR_("8")) == 0)
		return VK_8;
	if (strcmp(key, _XOR_("9")) == 0)
		return VK_9;
	if (strcmp(key, _XOR_("a")) == 0)
		return VK_A;
	if (strcmp(key, _XOR_("b")) == 0)
		return VK_B;
	if (strcmp(key, _XOR_("c")) == 0)
		return VK_C;
	if (strcmp(key, _XOR_("d")) == 0)
		return VK_D;
	if (strcmp(key, _XOR_("e")) == 0)
		return VK_E;
	if (strcmp(key, _XOR_("f")) == 0)
		return VK_F;
	if (strcmp(key, _XOR_("g")) == 0)
		return VK_G;
	if (strcmp(key, _XOR_("h")) == 0)
		return VK_H;
	if (strcmp(key, _XOR_("i")) == 0)
		return VK_I;
	if (strcmp(key, _XOR_("j")) == 0)
		return VK_J;
	if (strcmp(key, _XOR_("k")) == 0)
		return VK_K;
	if (strcmp(key, _XOR_("l")) == 0)
		return VK_L;
	if (strcmp(key, _XOR_("m")) == 0)
		return VK_M;
	if (strcmp(key, _XOR_("n")) == 0)
		return VK_N;
	if (strcmp(key, _XOR_("o")) == 0)
		return VK_O;
	if (strcmp(key, _XOR_("p")) == 0)
		return VK_P;
	if (strcmp(key, _XOR_("q")) == 0)
		return VK_Q;
	if (strcmp(key, _XOR_("r")) == 0)
		return VK_R;
	if (strcmp(key, _XOR_("s")) == 0)
		return VK_S;
	if (strcmp(key, _XOR_("t")) == 0)
		return VK_T;
	if (strcmp(key, _XOR_("u")) == 0)
		return VK_U;
	if (strcmp(key, _XOR_("v")) == 0)
		return VK_V;
	if (strcmp(key, _XOR_("w")) == 0)
		return VK_W;
	if (strcmp(key, _XOR_("x")) == 0)
		return VK_X;
	if (strcmp(key, _XOR_("y")) == 0)
		return VK_Y;
	if (strcmp(key, _XOR_("z")) == 0)
		return VK_Z;

}

HWND FindProcessWindow()
{
	char szBuffer[200];
	TCHAR szBuffer2[200];
	DWORD dwTemp;

	for (HWND hWnd = GetTopWindow(NULL); hWnd != NULL; hWnd = GetNextWindow(hWnd, GW_HWNDNEXT))
	{
		GetWindowThreadProcessId(hWnd, &dwTemp);

		if (dwTemp != GetCurrentProcessId()) continue;
		if (!GetClassName(hWnd, szBuffer, sizeof(szBuffer) / sizeof(char))) continue;
		if (Real_strstr(szBuffer, _XOR_("KalOnline")) || Real_strstr(szBuffer, _XOR_("D3D Window")))
			return hWnd;
		if (!GetClassName(hWnd, szBuffer2, _countof(szBuffer2))) continue;
		if (Real_strstr(szBuffer2, _XOR_("KalOnline")) || Real_strstr(szBuffer2, _XOR_("D3D Window")))
			return hWnd;

	}
	return NULL;
}

char ** stringTokenizer(char * theData, char * theDelims) {

	static char *Token[5];   /* ARRAY TO STORE POINTERS TO TOKENS */
	int cnt = 0;              /* TOKEN COUNTER */

							  /* LOOP THROUGH INPUT STRING UNTIL END OF STRING CHAR IS FOUND */
	while (*theData != '\0') {
		/* IS THE CURRENT CHAR A DELIMETER CHAR? */
		while (*theData != '\0' && strchr(theDelims, *theData)) {
			*theData = '\0';   /* REPLACE DELIMETER CHAR WITH STRING TERMINATION CHAR */
			theData++;       /* POINT THE THE FIRST CHAR OF THE NEXT TOKEN */
		}
		Token[cnt++] = theData;  /* RECORD THE POSITION OF THE NEXT TOKEN */
								 /* EAT UP ALL NON-DELIM CHARS IN CURRENT TOKEN */
		while (*theData != '\0' && !strchr(theDelims, *theData)) {
			theData++; /* MOVE TO NEXT CHAR IN STRING */
		}
	}
	Token[cnt] = 0;
	return Token;   /* RETURN THE ARRAY OF TOKENS */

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

DWORD PointerFindPattern(DWORD dwStartAddress, DWORD dwSize, BYTE* bMask, const char* szMask, int codeOffset, BOOL extract)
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

std::vector<uintptr_t> FindFunctionXRefs(uintptr_t functionAddress, uintptr_t searchStart, uintptr_t searchEnd) {
	std::vector<uintptr_t> xrefs;

	const unsigned char callOpcode = 0xE8;

	// Ensure we have valid memory boundaries
	if (searchEnd <= searchStart || searchEnd - searchStart < 5) {
		return xrefs;
	}

	// Iterate through the search range
	for (uintptr_t address = searchStart; address < searchEnd - 4; address++) {
		try {
			// Check if this is a CALL instruction
			if (*(unsigned char*)address == callOpcode) {
				// Read the relative offset
				int32_t relativeOffset = *(int32_t*)(address + 1);

				// Calculate the target address
				uintptr_t callTarget = address + 5 + relativeOffset;

				// Check if this call targets our function
				if (callTarget == functionAddress) {
					xrefs.push_back(address);
				}
			}
		}
		catch (...) {
			// Handle memory access violations
			continue;
		}
	}

	return xrefs;
}

// Trim from the left
std::string ltrim(const std::string& str, const std::string& chars = " \t\n\r\f\v") {
	size_t start = str.find_first_not_of(chars);
	return (start == std::string::npos) ? "" : str.substr(start);
}

// Trim from the right
std::string rtrim(const std::string& str, const std::string& chars = " \t\n\r\f\v") {
	size_t end = str.find_last_not_of(chars);
	return (end == std::string::npos) ? "" : str.substr(0, end + 1);
}

// Trim from both sides
std::string trim(const std::string& str, const std::string& chars = " \t\n\r\f\v") {
	return ltrim(rtrim(str, chars), chars);
}

bool contains(const std::string& str, const std::string& substr) {
	return str.find(substr) != std::string::npos;
}

void replaceFirst(std::string& str, const std::string& from, const std::string& to) {
	size_t pos = str.find(from);
	if (pos != std::string::npos) {
		str.replace(pos, from.length(), to);
	}
}

bool startsWith(const char* str, const char* prefix) {
	// Compare the first 'n' characters of str with the prefix
	return strncmp(str, prefix, strlen(prefix)) == 0;
}

bool contains(const char* str, const char* substring) {
	size_t strLen = strlen(str);
	size_t subLen = strlen(substring);

	// Iterate through each character of str
	for (size_t i = 0; i <= strLen - subLen; ++i) {
		if (strLen < subLen) return false;
		// Check if substring matches starting at str[i]
		if (strncmp(&str[i], substring, subLen) == 0) {
			return true;
		}
	}
	return false;
}

// Function to split the string by a given delimiter
std::vector<std::string> split(const std::string& str, char delimiter) {
	std::vector<std::string> tokens;
	std::string token;

	for (size_t i = 0; i < str.length(); ++i) {
		if (str[i] == delimiter) {
			if (!token.empty()) {
				tokens.push_back(token);
				token.clear();
			}
		}
		else {
			token += str[i];
		}
	}

	// Push the last token if it exists
	if (!token.empty()) {
		tokens.push_back(token);
	}

	return tokens;
}

bool isFileExists(char* filename) {
	std::ifstream file(filename);
	return file.good();
}

void replaceAll(std::string& str, const std::string& from, const std::string& to) {
	if (from.empty()) return;  // Avoid infinite loops

	size_t pos = 0;
	while ((pos = str.find(from, pos)) != std::string::npos) {
		str.replace(pos, from.length(), to);
		pos += to.length(); // Move past the replaced portion
	}
}

bool isAFKDrawMsgToScreenFunctionHooked = false;
char* afkMessage = new char[256];
char* targetInputBox = new char[256];

char* afkMessage2 = new char[256];
char* targetInputBox2 = new char[256];

char* afkMessage3 = new char[256];
char* targetInputBox3 = new char[256];

char* afkMessage4 = new char[256];
char* targetInputBox4 = new char[256];

DWORD dwOriginalDrawMsgToScreenFunctionHook = 0;

void __declspec(naked) DrawMsgToScreenFunctionHook(void) {
	__asm
	{
		push    ebp
		mov     ebp, esp
		sub     esp, 10h
	}

	__asm
	{
		PUSHAD
		PUSHFD
	}


	__asm
	{
		mov esi, [ebp + 0Ch]
		mov edi, [afkMessage]
		//mov edi, OFFSET afkMessage
		mov ecx, 0xFF

		cld
		rep movsb
	}

	__asm {
		POPFD
		POPAD

	}

	_asm JMP dwOriginalDrawMsgToScreenFunctionHook;//jump back to normal PK Password area.
}

bool isAFKDrawMsgBoxToScreenFunctionHooked = false;
DWORD dwOriginalDrawMsgBoxToScreenFunctionHook = 0;

void __declspec(naked) DrawMsgBoxToScreenFunctionHook(void) {
	__asm
	{
		push    ebp
		mov     ebp, esp
		sub     esp, 1Ch
	}

	__asm
	{
		PUSHAD
		PUSHFD
	}


	__asm
	{
		mov esi, [ebp + 08h]
		mov edi, [afkMessage]
		//mov edi, OFFSET afkMessage
		mov ecx, 0xFF

		cld
		rep movsb
	}

	__asm {
		POPFD
		POPAD

	}

	_asm JMP dwOriginalDrawMsgBoxToScreenFunctionHook;//jump back to normal PK Password area.
}


bool isCHyperViewSetTextFunctionHooked = false;
DWORD dwOriginalCHyperViewSetTextFunctionHook = 0;

void __declspec(naked) CHyperViewSetTextFunctionHook(void) {
	__asm
	{
		push    ebp
		mov     ebp, esp
		sub     esp, 8h
	}

	__asm
	{
		PUSHAD
		PUSHFD
	}


	__asm
	{
		mov esi, [ebp + 08h]
		mov edi, [targetInputBox]
		//mov edi, OFFSET targetInputBox
		mov ecx, 0xFF
		cld
		rep movsb

		mov esi, [ebp + 0Ch]
		mov edi, [afkMessage]
		//mov edi, OFFSET afkMessage
		mov ecx, 0xFF
		cld
		rep movsb
	}

	__asm {
		POPFD
		POPAD

	}

	_asm JMP dwOriginalCHyperViewSetTextFunctionHook;//jump back to normal PK Password area.
}

bool isCHyperViewSetTextFunctionHooked2 = false;
DWORD dwOriginalCHyperViewSetTextFunctionHook2 = 0;

void __declspec(naked) CHyperViewSetTextFunctionHook2(void) {
	__asm
	{
		push    ebp
		mov     ebp, esp
		sub     esp, 8h
	}

	__asm
	{
		PUSHAD
		PUSHFD
	}


	__asm
	{
		mov esi, [ebp + 08h]
		mov edi, [targetInputBox2]
		//mov edi, OFFSET targetInputBox2
		mov ecx, 0xFF
		cld
		rep movsb

		mov esi, [ebp + 0Ch]
		mov edi, [afkMessage2]
		//mov edi, OFFSET afkMessage2
		mov ecx, 0xFF
		cld
		rep movsb
	}

	__asm {
		POPFD
		POPAD

	}

	_asm JMP dwOriginalCHyperViewSetTextFunctionHook2;//jump back to normal PK Password area.
}

bool isCHyperViewSetTextFunctionHooked3 = false;
DWORD dwOriginalCHyperViewSetTextFunctionHook3 = 0;

void __declspec(naked) CHyperViewSetTextFunctionHook3(void) {
	__asm
	{
		push    ebp
		mov     ebp, esp
		sub     esp, 8h
	}

	__asm
	{
		PUSHAD
		PUSHFD
	}


	__asm
	{
		mov esi, [ebp + 08h]
		mov edi, [targetInputBox3]
		//mov edi, OFFSET targetInputBox3
		mov ecx, 0xFF
		cld
		rep movsb

		mov esi, [ebp + 0Ch]
		mov edi, [afkMessage3]
		//mov edi, OFFSET afkMessage3
		mov ecx, 0xFF
		cld
		rep movsb
	}

	__asm {
		POPFD
		POPAD

	}

	_asm JMP dwOriginalCHyperViewSetTextFunctionHook3;//jump back to normal PK Password area.
}

bool isCHyperViewSetTextFunctionHooked4 = false;
DWORD dwOriginalCHyperViewSetTextFunctionHook4 = 0;

void __declspec(naked) CHyperViewSetTextFunctionHook4(void) {
	__asm
	{
		push    ebp
		mov     ebp, esp
		sub     esp, 8h
	}

	__asm
	{
		PUSHAD
		PUSHFD
	}


	__asm
	{
		mov esi, [ebp + 08h]
		mov edi, [targetInputBox4]
		//mov edi, OFFSET targetInputBox4
		mov ecx, 0xFF
		cld
		rep movsb

		mov esi, [ebp + 0Ch]
		mov edi, [afkMessage4]
		//mov edi, OFFSET afkMessage4
		mov ecx, 0xFF
		cld
		rep movsb
	}

	__asm {
		POPFD
		POPAD

	}

	_asm JMP dwOriginalCHyperViewSetTextFunctionHook4;//jump back to normal PK Password area.
}

void afkBypass() {
	PEB* peb;
	peb = (PEB*)__readfsdword(0x30);
	print_PE_section_info((HMODULE)peb->ImageBaseAddress);

	if (!isAFKDrawMsgToScreenFunctionHooked) {
		DWORD drawMsgToScreenAddress = FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 10 83 3D ?? ?? ?? ?? 00 75 05 E9 8E 00 00 00 A1 ?? ?? ?? ?? 89 45 FC 8A 4D 10 88 4D F0 80 7D F0 00 74 08 80 7D F0 01 74 42 EB 6A"),
			0,
			FALSE
		);

		if (drawMsgToScreenAddress) {
			dwOriginalDrawMsgToScreenFunctionHook = DetourCreateSimple((PBYTE)drawMsgToScreenAddress, (PBYTE)DrawMsgToScreenFunctionHook, 6);
			isAFKDrawMsgToScreenFunctionHooked = true;
		}
#ifdef DEBUGMODE
		Log(false, _XOR_("DrawMsgToScreenFunction = %X\n"), drawMsgToScreenAddress);
#endif
	}

	if (!isAFKDrawMsgBoxToScreenFunctionHooked) {
		DWORD drawMsgBoxToScreenAddress = FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 1C C7 45 F8 00 00 00 00 8B 45 0C 83 E0 0F 89 45 E8 83 7D E8 09 77 35 8B 4D E8 0F B6 91 ?? ?? ?? ?? FF 24 95 ?? ?? ?? ?? C7 45"),
			0,
			FALSE
		);

		if (drawMsgBoxToScreenAddress) {
			dwOriginalDrawMsgBoxToScreenFunctionHook = DetourCreateSimple((PBYTE)drawMsgBoxToScreenAddress, (PBYTE)DrawMsgBoxToScreenFunctionHook, 6);
			isAFKDrawMsgBoxToScreenFunctionHooked = true;
		}
#ifdef DEBUGMODE
		Log(false, _XOR_("DrawMsgBoxToScreenFunction = %X\n"), drawMsgBoxToScreenAddress);
#endif
	}

	if (!isCHyperViewSetTextFunctionHooked) {
		DWORD CHyperViewSetTextAddress = BaseAddressStart;
		DWORD AddressCounter = 0;
		while (true) {
			//Need to search relative addresses
			CHyperViewSetTextAddress = FindPattern(
				(DWORD)CHyperViewSetTextAddress + 1,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 08 89 4D F8 8B 45 08 50 8B 4D F8 8B 51 74 8B 45 F8 8B 48 74 8B 12 8B 42 44 FF D0"),
				0,
				FALSE
			);

			if (CHyperViewSetTextAddress) {
				switch (AddressCounter) {
				case 0:
					if (CHyperViewSetTextAddress) {
						dwOriginalCHyperViewSetTextFunctionHook2 = DetourCreateSimple((PBYTE)CHyperViewSetTextAddress, (PBYTE)CHyperViewSetTextFunctionHook2, 6);
						isCHyperViewSetTextFunctionHooked2 = true;
					}
					break;
				case 1:
					if (CHyperViewSetTextAddress) {
						dwOriginalCHyperViewSetTextFunctionHook = DetourCreateSimple((PBYTE)CHyperViewSetTextAddress, (PBYTE)CHyperViewSetTextFunctionHook, 6);
						isCHyperViewSetTextFunctionHooked = true;
					}

					if (!CHyperView_SetText && CHyperViewSetTextAddress)
					{
						CHyperView_SetText = (void(__thiscall*)(int, const char*, const char*))CHyperViewSetTextAddress;
#ifdef DEBUGMODE
						Log(false, _XOR_("CHyperView_SetText = %x\n"), CHyperView_SetText);
#endif
					}
					break;
				case 2:
					if (CHyperViewSetTextAddress) {
						dwOriginalCHyperViewSetTextFunctionHook3 = DetourCreateSimple((PBYTE)CHyperViewSetTextAddress, (PBYTE)CHyperViewSetTextFunctionHook3, 6);
						isCHyperViewSetTextFunctionHooked3 = true;
					}
					break;
				case 3:
					if (CHyperViewSetTextAddress) {
						dwOriginalCHyperViewSetTextFunctionHook4 = DetourCreateSimple((PBYTE)CHyperViewSetTextAddress, (PBYTE)CHyperViewSetTextFunctionHook4, 6);
						isCHyperViewSetTextFunctionHooked4 = true;
					}
					break;
				}
				if (CHyperViewSetTextAddress >= BaseAddressEnd) break;
				AddressCounter++;
			}
			else {
				break;
			}
		}
	}

	if (!KWindowCollector_Find)
	{
		KWindowCollector_Find = (int(__cdecl*)(const char*))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC 88 00 00 00 A1 ?? ?? ?? ?? 89 45 C4 68 ?? ?? ?? ?? 8B 4D C4 51 8D 4D F8 E8 ?? ?? ?? ?? EB 08 8D 4D F8"),
			0,
			FALSE); 
#ifdef DEBUGMODE
		Log(false, _XOR_("KWindowCollector_Find: [%X]\n"), KWindowCollector_Find);
#endif
	}

	if (!KWindowCollector_CloseReservation)
	{
		KWindowCollector_CloseReservation = (bool(__cdecl*)(const char*))FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 28 8D 45 F8 50 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? EB 08 8D 4D F8 E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 89 4D E4 C7 45 EC 00 00 00 00 BA ?? ?? ?? ?? 85 D2 74 15"),
			0,
			FALSE
		); 
#ifdef DEBUGMODE
		Log(false, _XOR_("KWindowCollector_CloseReservation: [%X]\n"), KWindowCollector_CloseReservation);
#endif
	}

	if (!KHyperView_FindElement)
	{
		KHyperView_FindElement = (int(__thiscall*)(int, const char*))FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 51 89 4D FC 8B 45 FC 83 78 74 00 74 19 8B 4D 08 51 8B 55 FC 8B 42 74 8B 4D FC 8B 49 74 8B 10 8B 42 44 FF D0 EB 02 33 C0 8B E5 5D C2 04 00"),
			0,
			FALSE
		);
#ifdef DEBUGMODE
		Log(false, _XOR_("KHyperView_FindElement: [%X]\n"), KHyperView_FindElement);
#endif
	}

	std::thread([=]() {
		AFKBypassThread(NULL);
	}).detach();
	//CreateThread(0, 0, (LPTHREAD_START_ROUTINE)AFKBypassThread, 0, 0, 0); //not needed
	/*
	static void(__cdecl * SetScreenInfo)(char Type, void* msg, char value) = (void(__cdecl*)(char, void*, char))0x006D4D40;

	std::string c;
	c = char(rand() % 26 + 'a');
	std::string msg = "[AFK Check] Press [" + c + "] within [50] second(s) to continue...";
	SetScreenInfo(5, (void*)msg.c_str(), 0);
	*/
	OutputDebugString(_XOR_("PROXYDLL: afkBypass On.\r\n"));
}

DWORD WINAPI AFKBypassThread(LPVOID lpThreadParameter) {
	while (!KalOnlineHWND) {
		KalOnlineHWND = FindProcessWindow();
		Sleep(1000);
	}

	while (true) {
		//OutputDebugStringA(_XOR_("AFK Message:"));
		//OutputDebugStringA(_XOR_(afkMessage));

		/*
		if (contains((const char*)afkMessage, _XOR_("AFK Check"))) {
			// Split the string by '[' and then ']'
			std::vector<std::string> parts = split((const char*)afkMessage, '(');

			// Optionally, split the second part by ']'
			if (parts.size() > 1) {
				std::vector<std::string> subparts = split(parts[1], ')');

				//OutputDebugStringA(_XOR_(subparts[0].c_str()));

				SendMapKey(KeyConverter((char*)trim(subparts[0]).c_str()));
				ZeroMemory(afkMessage, 255);
				// Print the results
				/*for (const auto& part : subparts) {
					OutputDebugStringA(_XOR_(part.c_str()));
				}*/
		/*	}
		}*/

		/*
		if (startsWith((const char*)afkMessage, _XOR_("[AFK Check] Press ["))) {
			// Split the string by '[' and then ']'
			std::vector<std::string> parts = split((const char*)afkMessage, '[');

			// Optionally, split the second part by ']'
			if (parts.size() > 1) {
				std::vector<std::string> subparts = split(parts[1], ']');

				//OutputDebugStringA(_XOR_(subparts[0].c_str()));

				SendMapKey(KeyConverter((char*)subparts[0].c_str()));
				ZeroMemory(afkMessage, 255);
				// Print the results
				/*for (const auto& part : subparts) {
					OutputDebugStringA(_XOR_(part.c_str()));
				}*/
		/*	}
		}*/

		if (startsWith((const char*)targetInputBox, _XOR_("name")) && afkMessage != nullptr && afkMessage[0] != '\0') {
			if (KWindowCollector_Find && KHyperView_FindElement && CHyperView_SetText)
			{
				int windowPointer = KWindowCollector_Find(_XOR_("antiafk"));
				if (windowPointer) {
					int inputPointer = KHyperView_FindElement(windowPointer, _XOR_("captcha"));
					int attempts = 10;
					while (attempts-- > 0) {
						inputPointer = KHyperView_FindElement(windowPointer, _XOR_("captcha"));
						if (inputPointer) {
							CHyperView_SetText(windowPointer, _XOR_("captcha"), afkMessage);
							SendLeftClick(446, 116); //Click Confirm button.
						}
						if (!inputPointer) {
							ZeroMemory(targetInputBox, 255);
							ZeroMemory(afkMessage, 255);
							break;
						}
						Sleep(2000);
					}
				}
			}
		}
		Sleep(1000);
	}
	return 1;
}

void* DetourCreate(BYTE* src, const BYTE* dst, const int len)
{
	// Allocate memory for the jump instruction and the code that needs to be preserved.
	BYTE* jmp;
	DWORD dwBack;
	DWORD originalBytesLen = 5;  // Size of the original code (before detour)
	DWORD jumpTo, newJump;

	// VirtualProtect to allow write access to the target function.
	VirtualProtect(src, len, PAGE_READWRITE, &dwBack);

	// Prepare the jump to the destination (detour function)
	if (src[0] == 0xE9)  // Check if the function is already hooked
	{
		jmp = (BYTE*)malloc(10);
		jumpTo = (*(DWORD*)(src + 1)) + ((DWORD)src) + 5;
		newJump = (jumpTo - (DWORD)(jmp + 5));

		jmp[0] = 0xE9;  // Jump opcode
		*(DWORD*)(jmp + 1) = newJump;  // Write the jump to the original target

		jmp += 5;
		jmp[0] = 0xE9;  // Create a jump back to the source code after detour
		*(DWORD*)(jmp + 1) = (DWORD)(src - jmp);
	}
	else  // Not already hooked
	{
		// Allocate memory for the jump + the original code
		jmp = (BYTE*)malloc(5 + len);

		// Copy original bytes (the original function) into the allocated memory
		memcpy(jmp, src, len);

		// Write the jump at the end of the copied function
		jmp += len;
		jmp[0] = 0xE9;  // Jump opcode
		*(DWORD*)(jmp + 1) = (DWORD)(src + len - jmp) - 5;
	}

	// Modify the original function (src) to jump to the detour function (dst)
	src[0] = 0xE9;  // Jump opcode
	*(DWORD*)(src + 1) = (DWORD)(dst - src) - 5;

	// Fill the rest of the original function with NOPs (no operation instructions)
	for (int i = 5; i < len; i++)
	{
		src[i] = 0x90;  // NOP instruction
	}

	// Restore the original memory protection
	VirtualProtect(src, len, dwBack, &dwBack);

	return (jmp - len);  // Return the allocated space for the original code + jump
}

DWORD DetourCreateSimple(BYTE* src, const BYTE* dst, const int len)
{
	DWORD dwBack;

	// VirtualProtect to allow write access to the target function.
	VirtualProtect(src, len, PAGE_READWRITE, &dwBack);

	// Now apply the detour, making the original function jump to the detour function (`dst`)
	src[0] = 0xE9;  // Jump opcode
	*(DWORD*)(src + 1) = (DWORD)(dst - src) - 5;  // Jump to detour function

	// Fill the rest of the original function with NOPs (no operation instructions)
	for (int i = 5; i < len; i++)
	{
		src[i] = 0x90;  // NOP instruction (filling up remaining space)
	}

	// Restore the original memory protection
	VirtualProtect(src, len, dwBack, &dwBack);

	// Return the allocated space for the original function's code and the jump back
	return (DWORD)(src + len);
}

void __cdecl MemMove(LPVOID lpAddress, const void* Src, SIZE_T dwSize)
{
	DWORD flOldProtect; // [esp+0h] [ebp-4h] BYREF

	flOldProtect = 0;
	VirtualProtect(lpAddress, dwSize, 0x40u, &flOldProtect);
	memmove(lpAddress, Src, dwSize);
	VirtualProtect(lpAddress, dwSize, flOldProtect, &flOldProtect);
}

void sub_10012CE0(LPVOID lpAddress, ...)
{
	va_list Src; // [esp+Ch] [ebp+Ch] BYREF

	va_start(Src, lpAddress);
	MemMove(lpAddress, Src, 4u);
}

void __cdecl OverwriteMemory(LPVOID lpAddress, int a2)
{
	MemMove(lpAddress, &a2, 4u);
}

void __cdecl OverwriteJump(int a1, LPVOID lpAddress, int a3, int Size)
{
	char* v5;
	BYTE* Src;

	Src = new BYTE[Size]; // FIXED: Use [] not ()
	memset(Src, 0x90, Size);

	BYTE* lpBytes = reinterpret_cast<BYTE*>(lpAddress); // cast once

	if (a1 != 0x90 && Size >= 5)
	{
		Src[Size - 5] = a1;
		v5 = reinterpret_cast<char*>(&lpBytes[*(DWORD*)(lpBytes + 1) + 5]);
		*(DWORD*)&Src[Size - 4] = a3 - reinterpret_cast<DWORD>(&lpBytes[Size]);
	}

	if (a1 == 0x74)
	{
		*Src = 0x74;
		Src[1] = static_cast<BYTE>(a3);
	}

	if (!a1)
		*Src = static_cast<BYTE>(a3);

	MemMove(lpAddress, Src, Size);  // Assuming this is a wrapper around memcpy or WriteProcessMemory
	delete[] Src;
}

bool IsBadReadPtr(void* p)
{
	MEMORY_BASIC_INFORMATION mbi = { 0 };
	if (Real_VirtualQuery(p, &mbi, sizeof(mbi)))
	{
		DWORD mask = (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
		bool b = !(mbi.Protect & mask);
		// check the page is not a guard page
		if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) b = true;

		return b;
	}
	return true;
}

bool ReadStringFromMemory(uintptr_t baseAddress, const std::vector<uintptr_t>& offsets, char* buffer, size_t bufferSize) {
	if (IsBadReadPtr((void*)baseAddress)) return false;

	uintptr_t address = baseAddress;

	// Apply the offsets
	for (auto offset : offsets) {
		uintptr_t* nextAddress = reinterpret_cast<uintptr_t*>(address);
		if (IsBadReadPtr((void*)nextAddress)) {
			return false; // The address is invalid, exit early
		}
		address = *nextAddress + offset;
	}

	// Assuming the memory at the final address contains a null-terminated string, read it
	std::strncpy(buffer, reinterpret_cast<const char*>(address), bufferSize - 1);
	buffer[bufferSize - 1] = '\0';  // Ensure null-termination

	return true;
}

int extractNumericValue(const std::string& str) {
	std::string numericString;

	// Loop through the string and collect digits only
	for (char c : str) {
		if (isdigit(c)) {
			numericString += c;  // Append the digit to the numeric string
		}
	}

	// Convert the numeric string to an integer, ensuring it is within the 0-100 range
	int value = 0;
	if (!numericString.empty()) {
		value = std::stoi(numericString); // Convert string to int
	}

	// Ensure the value is within the valid range of 0 to 100
	if (value < 0) {
		value = 0;
	}
	else if (value > 100) {
		value = 100;
	}

	return value;
}

struct OriginalLibrary
{
	HMODULE hDll;
	PVOID D3DPERF_BeginEvent;
	PVOID D3DPERF_EndEvent;
	PVOID D3DPERF_GetStatus;
	PVOID D3DPERF_QueryRepeatFrame;
	PVOID D3DPERF_SetMarker;
	PVOID D3DPERF_SetOptions;
	PVOID D3DPERF_SetRegion;
	PVOID DebugSetLevel;
	PVOID DebugSetMute;
	PVOID Direct3D9EnableMaximizedWindowedModeShim;
	PVOID Direct3DCreate9;
	PVOID Direct3DCreate9Ex;
	PVOID Direct3DShaderValidatorCreate9;
	PVOID PSGPError;
	PVOID PSGPSampleTexture;
} d3d9dll;

extern "C" __declspec(naked) void Fake_D3DPERF_BeginEvent() { _asm { jmp[d3d9dll.D3DPERF_BeginEvent] } }
extern "C" __declspec(naked) void Fake_D3DPERF_EndEvent() { _asm { jmp[d3d9dll.D3DPERF_EndEvent] } }
extern "C" __declspec(naked) void Fake_D3DPERF_GetStatus() { _asm { jmp[d3d9dll.D3DPERF_GetStatus] } }
extern "C" __declspec(naked) void Fake_D3DPERF_QueryRepeatFrame() { _asm { jmp[d3d9dll.D3DPERF_QueryRepeatFrame] } }
extern "C" __declspec(naked) void Fake_D3DPERF_SetMarker() { _asm { jmp[d3d9dll.D3DPERF_SetMarker] } }
extern "C" __declspec(naked) void Fake_D3DPERF_SetOptions() { _asm { jmp[d3d9dll.D3DPERF_SetOptions] } }
extern "C" __declspec(naked) void Fake_D3DPERF_SetRegion() { _asm { jmp[d3d9dll.D3DPERF_SetRegion] } }
extern "C" __declspec(naked) void Fake_DebugSetLevel() { _asm { jmp[d3d9dll.DebugSetLevel] } }
extern "C" __declspec(naked) void Fake_DebugSetMute() { _asm { jmp[d3d9dll.DebugSetMute] } }
extern "C" __declspec(naked) void Fake_Direct3D9EnableMaximizedWindowedModeShim() { _asm { jmp[d3d9dll.Direct3D9EnableMaximizedWindowedModeShim] } }
// extern "C" __declspec(naked) void Fake_Direct3DCreate9()			{ _asm { jmp[d3d9dll.Direct3DCreate9] } }
extern "C" __declspec(naked) void Fake_Direct3DCreate9Ex() { _asm { jmp[d3d9dll.Direct3DCreate9Ex] } }
extern "C" __declspec(naked) void Fake_Direct3DShaderValidatorCreate9() { _asm { jmp[d3d9dll.Direct3DShaderValidatorCreate9] } }
extern "C" __declspec(naked) void Fake_PSGPError() { _asm { jmp[d3d9dll.PSGPError] } }
extern "C" __declspec(naked) void Fake_PSGPSampleTexture() { _asm { jmp[d3d9dll.PSGPSampleTexture] } }

extern "C" IDirect3D9* WINAPI Fake_Direct3DCreate9(UINT SDKVersion)
{
	typedef IDirect3D9* (WINAPI* DIRECT3DCREATEPROC)(UINT SDKVersion);
	DIRECT3DCREATEPROC Direct3DCreate9Proc = (DIRECT3DCREATEPROC)d3d9dll.Direct3DCreate9;
	IDirect3D9* pRealDirect3D9 = Direct3DCreate9Proc(SDKVersion);
	return new FakeDirect3D9(pRealDirect3D9);
}

extern "C" const char* WINAPI f_BugTrapBitch(UINT SDKVersion)
{
	return _XOR_("Fuck off bitch");
}

struct winmm_dll {
	HMODULE dll;
	FARPROC OrignalCloseDriver;
	FARPROC OrignalDefDriverProc;
	FARPROC OrignalDriverCallback;
	FARPROC OrignalDrvGetModuleHandle;
	FARPROC OrignalGetDriverModuleHandle;
	FARPROC OrignalNotifyCallbackData;
	FARPROC OrignalOpenDriver;
	FARPROC OrignalPlaySound;
	FARPROC OrignalPlaySoundA;
	FARPROC OrignalPlaySoundW;
	FARPROC OrignalSendDriverMessage;
	FARPROC OrignalWOW32DriverCallback;
	FARPROC OrignalWOW32ResolveMultiMediaHandle;
	FARPROC OrignalWOWAppExit;
	FARPROC Orignalaux32Message;
	FARPROC OrignalauxGetDevCapsA;
	FARPROC OrignalauxGetDevCapsW;
	FARPROC OrignalauxGetNumDevs;
	FARPROC OrignalauxGetVolume;
	FARPROC OrignalauxOutMessage;
	FARPROC OrignalauxSetVolume;
	FARPROC Orignaljoy32Message;
	FARPROC OrignaljoyConfigChanged;
	FARPROC OrignaljoyGetDevCapsA;
	FARPROC OrignaljoyGetDevCapsW;
	FARPROC OrignaljoyGetNumDevs;
	FARPROC OrignaljoyGetPos;
	FARPROC OrignaljoyGetPosEx;
	FARPROC OrignaljoyGetThreshold;
	FARPROC OrignaljoyReleaseCapture;
	FARPROC OrignaljoySetCapture;
	FARPROC OrignaljoySetThreshold;
	FARPROC Orignalmci32Message;
	FARPROC OrignalmciDriverNotify;
	FARPROC OrignalmciDriverYield;
	FARPROC OrignalmciExecute;
	FARPROC OrignalmciFreeCommandResource;
	FARPROC OrignalmciGetCreatorTask;
	FARPROC OrignalmciGetDeviceIDA;
	FARPROC OrignalmciGetDeviceIDFromElementIDA;
	FARPROC OrignalmciGetDeviceIDFromElementIDW;
	FARPROC OrignalmciGetDeviceIDW;
	FARPROC OrignalmciGetDriverData;
	FARPROC OrignalmciGetErrorStringA;
	FARPROC OrignalmciGetErrorStringW;
	FARPROC OrignalmciGetYieldProc;
	FARPROC OrignalmciLoadCommandResource;
	FARPROC OrignalmciSendCommandA;
	FARPROC OrignalmciSendCommandW;
	FARPROC OrignalmciSendStringA;
	FARPROC OrignalmciSendStringW;
	FARPROC OrignalmciSetDriverData;
	FARPROC OrignalmciSetYieldProc;
	FARPROC Orignalmid32Message;
	FARPROC OrignalmidiConnect;
	FARPROC OrignalmidiDisconnect;
	FARPROC OrignalmidiInAddBuffer;
	FARPROC OrignalmidiInClose;
	FARPROC OrignalmidiInGetDevCapsA;
	FARPROC OrignalmidiInGetDevCapsW;
	FARPROC OrignalmidiInGetErrorTextA;
	FARPROC OrignalmidiInGetErrorTextW;
	FARPROC OrignalmidiInGetID;
	FARPROC OrignalmidiInGetNumDevs;
	FARPROC OrignalmidiInMessage;
	FARPROC OrignalmidiInOpen;
	FARPROC OrignalmidiInPrepareHeader;
	FARPROC OrignalmidiInReset;
	FARPROC OrignalmidiInStart;
	FARPROC OrignalmidiInStop;
	FARPROC OrignalmidiInUnprepareHeader;
	FARPROC OrignalmidiOutCacheDrumPatches;
	FARPROC OrignalmidiOutCachePatches;
	FARPROC OrignalmidiOutClose;
	FARPROC OrignalmidiOutGetDevCapsA;
	FARPROC OrignalmidiOutGetDevCapsW;
	FARPROC OrignalmidiOutGetErrorTextA;
	FARPROC OrignalmidiOutGetErrorTextW;
	FARPROC OrignalmidiOutGetID;
	FARPROC OrignalmidiOutGetNumDevs;
	FARPROC OrignalmidiOutGetVolume;
	FARPROC OrignalmidiOutLongMsg;
	FARPROC OrignalmidiOutMessage;
	FARPROC OrignalmidiOutOpen;
	FARPROC OrignalmidiOutPrepareHeader;
	FARPROC OrignalmidiOutReset;
	FARPROC OrignalmidiOutSetVolume;
	FARPROC OrignalmidiOutShortMsg;
	FARPROC OrignalmidiOutUnprepareHeader;
	FARPROC OrignalmidiStreamClose;
	FARPROC OrignalmidiStreamOpen;
	FARPROC OrignalmidiStreamOut;
	FARPROC OrignalmidiStreamPause;
	FARPROC OrignalmidiStreamPosition;
	FARPROC OrignalmidiStreamProperty;
	FARPROC OrignalmidiStreamRestart;
	FARPROC OrignalmidiStreamStop;
	FARPROC OrignalmixerClose;
	FARPROC OrignalmixerGetControlDetailsA;
	FARPROC OrignalmixerGetControlDetailsW;
	FARPROC OrignalmixerGetDevCapsA;
	FARPROC OrignalmixerGetDevCapsW;
	FARPROC OrignalmixerGetID;
	FARPROC OrignalmixerGetLineControlsA;
	FARPROC OrignalmixerGetLineControlsW;
	FARPROC OrignalmixerGetLineInfoA;
	FARPROC OrignalmixerGetLineInfoW;
	FARPROC OrignalmixerGetNumDevs;
	FARPROC OrignalmixerMessage;
	FARPROC OrignalmixerOpen;
	FARPROC OrignalmixerSetControlDetails;
	FARPROC OrignalmmDrvInstall;
	FARPROC OrignalmmGetCurrentTask;
	FARPROC OrignalmmTaskBlock;
	FARPROC OrignalmmTaskCreate;
	FARPROC OrignalmmTaskSignal;
	FARPROC OrignalmmTaskYield;
	FARPROC OrignalmmioAdvance;
	FARPROC OrignalmmioAscend;
	FARPROC OrignalmmioClose;
	FARPROC OrignalmmioCreateChunk;
	FARPROC OrignalmmioDescend;
	FARPROC OrignalmmioFlush;
	FARPROC OrignalmmioGetInfo;
	FARPROC OrignalmmioInstallIOProcA;
	FARPROC OrignalmmioInstallIOProcW;
	FARPROC OrignalmmioOpenA;
	FARPROC OrignalmmioOpenW;
	FARPROC OrignalmmioRead;
	FARPROC OrignalmmioRenameA;
	FARPROC OrignalmmioRenameW;
	FARPROC OrignalmmioSeek;
	FARPROC OrignalmmioSendMessage;
	FARPROC OrignalmmioSetBuffer;
	FARPROC OrignalmmioSetInfo;
	FARPROC OrignalmmioStringToFOURCCA;
	FARPROC OrignalmmioStringToFOURCCW;
	FARPROC OrignalmmioWrite;
	FARPROC OrignalmmsystemGetVersion;
	FARPROC Orignalmod32Message;
	FARPROC Orignalmxd32Message;
	FARPROC OrignalsndPlaySoundA;
	FARPROC OrignalsndPlaySoundW;
	FARPROC Orignaltid32Message;
	FARPROC OrignaltimeBeginPeriod;
	FARPROC OrignaltimeEndPeriod;
	FARPROC OrignaltimeGetDevCaps;
	FARPROC OrignaltimeGetSystemTime;
	FARPROC OrignaltimeGetTime;
	FARPROC OrignaltimeKillEvent;
	FARPROC OrignaltimeSetEvent;
	FARPROC OrignalwaveInAddBuffer;
	FARPROC OrignalwaveInClose;
	FARPROC OrignalwaveInGetDevCapsA;
	FARPROC OrignalwaveInGetDevCapsW;
	FARPROC OrignalwaveInGetErrorTextA;
	FARPROC OrignalwaveInGetErrorTextW;
	FARPROC OrignalwaveInGetID;
	FARPROC OrignalwaveInGetNumDevs;
	FARPROC OrignalwaveInGetPosition;
	FARPROC OrignalwaveInMessage;
	FARPROC OrignalwaveInOpen;
	FARPROC OrignalwaveInPrepareHeader;
	FARPROC OrignalwaveInReset;
	FARPROC OrignalwaveInStart;
	FARPROC OrignalwaveInStop;
	FARPROC OrignalwaveInUnprepareHeader;
	FARPROC OrignalwaveOutBreakLoop;
	FARPROC OrignalwaveOutClose;
	FARPROC OrignalwaveOutGetDevCapsA;
	FARPROC OrignalwaveOutGetDevCapsW;
	FARPROC OrignalwaveOutGetErrorTextA;
	FARPROC OrignalwaveOutGetErrorTextW;
	FARPROC OrignalwaveOutGetID;
	FARPROC OrignalwaveOutGetNumDevs;
	FARPROC OrignalwaveOutGetPitch;
	FARPROC OrignalwaveOutGetPlaybackRate;
	FARPROC OrignalwaveOutGetPosition;
	FARPROC OrignalwaveOutGetVolume;
	FARPROC OrignalwaveOutMessage;
	FARPROC OrignalwaveOutOpen;
	FARPROC OrignalwaveOutPause;
	FARPROC OrignalwaveOutPrepareHeader;
	FARPROC OrignalwaveOutReset;
	FARPROC OrignalwaveOutRestart;
	FARPROC OrignalwaveOutSetPitch;
	FARPROC OrignalwaveOutSetPlaybackRate;
	FARPROC OrignalwaveOutSetVolume;
	FARPROC OrignalwaveOutUnprepareHeader;
	FARPROC OrignalwaveOutWrite;
	FARPROC Orignalwid32Message;
	FARPROC Orignalwod32Message;
} winmm;

__declspec(naked) void FakeCloseDriver() { _asm { jmp[winmm.OrignalCloseDriver] } }
__declspec(naked) void FakeDefDriverProc() { _asm { jmp[winmm.OrignalDefDriverProc] } }
__declspec(naked) void FakeDriverCallback() { _asm { jmp[winmm.OrignalDriverCallback] } }
__declspec(naked) void FakeDrvGetModuleHandle() { _asm { jmp[winmm.OrignalDrvGetModuleHandle] } }
__declspec(naked) void FakeGetDriverModuleHandle() { _asm { jmp[winmm.OrignalGetDriverModuleHandle] } }
__declspec(naked) void FakeNotifyCallbackData() { _asm { jmp[winmm.OrignalNotifyCallbackData] } }
__declspec(naked) void FakeOpenDriver() { _asm { jmp[winmm.OrignalOpenDriver] } }
__declspec(naked) void FakePlaySound() { _asm { jmp[winmm.OrignalPlaySound] } }
__declspec(naked) void FakePlaySoundA() { _asm { jmp[winmm.OrignalPlaySoundA] } }
__declspec(naked) void FakePlaySoundW() { _asm { jmp[winmm.OrignalPlaySoundW] } }
__declspec(naked) void FakeSendDriverMessage() { _asm { jmp[winmm.OrignalSendDriverMessage] } }
__declspec(naked) void FakeWOW32DriverCallback() { _asm { jmp[winmm.OrignalWOW32DriverCallback] } }
__declspec(naked) void FakeWOW32ResolveMultiMediaHandle() { _asm { jmp[winmm.OrignalWOW32ResolveMultiMediaHandle] } }
__declspec(naked) void FakeWOWAppExit() { _asm { jmp[winmm.OrignalWOWAppExit] } }
__declspec(naked) void Fakeaux32Message() { _asm { jmp[winmm.Orignalaux32Message] } }
__declspec(naked) void FakeauxGetDevCapsA() { _asm { jmp[winmm.OrignalauxGetDevCapsA] } }
__declspec(naked) void FakeauxGetDevCapsW() { _asm { jmp[winmm.OrignalauxGetDevCapsW] } }
__declspec(naked) void FakeauxGetNumDevs() { _asm { jmp[winmm.OrignalauxGetNumDevs] } }
__declspec(naked) void FakeauxGetVolume() { _asm { jmp[winmm.OrignalauxGetVolume] } }
__declspec(naked) void FakeauxOutMessage() { _asm { jmp[winmm.OrignalauxOutMessage] } }
__declspec(naked) void FakeauxSetVolume() { _asm { jmp[winmm.OrignalauxSetVolume] } }
__declspec(naked) void Fakejoy32Message() { _asm { jmp[winmm.Orignaljoy32Message] } }
__declspec(naked) void FakejoyConfigChanged() { _asm { jmp[winmm.OrignaljoyConfigChanged] } }
__declspec(naked) void FakejoyGetDevCapsA() { _asm { jmp[winmm.OrignaljoyGetDevCapsA] } }
__declspec(naked) void FakejoyGetDevCapsW() { _asm { jmp[winmm.OrignaljoyGetDevCapsW] } }
__declspec(naked) void FakejoyGetNumDevs() { _asm { jmp[winmm.OrignaljoyGetNumDevs] } }
__declspec(naked) void FakejoyGetPos() { _asm { jmp[winmm.OrignaljoyGetPos] } }
__declspec(naked) void FakejoyGetPosEx() { _asm { jmp[winmm.OrignaljoyGetPosEx] } }
__declspec(naked) void FakejoyGetThreshold() { _asm { jmp[winmm.OrignaljoyGetThreshold] } }
__declspec(naked) void FakejoyReleaseCapture() { _asm { jmp[winmm.OrignaljoyReleaseCapture] } }
__declspec(naked) void FakejoySetCapture() { _asm { jmp[winmm.OrignaljoySetCapture] } }
__declspec(naked) void FakejoySetThreshold() { _asm { jmp[winmm.OrignaljoySetThreshold] } }
__declspec(naked) void Fakemci32Message() { _asm { jmp[winmm.Orignalmci32Message] } }
__declspec(naked) void FakemciDriverNotify() { _asm { jmp[winmm.OrignalmciDriverNotify] } }
__declspec(naked) void FakemciDriverYield() { _asm { jmp[winmm.OrignalmciDriverYield] } }
__declspec(naked) void FakemciExecute() { _asm { jmp[winmm.OrignalmciExecute] } }
__declspec(naked) void FakemciFreeCommandResource() { _asm { jmp[winmm.OrignalmciFreeCommandResource] } }
__declspec(naked) void FakemciGetCreatorTask() { _asm { jmp[winmm.OrignalmciGetCreatorTask] } }
__declspec(naked) void FakemciGetDeviceIDA() { _asm { jmp[winmm.OrignalmciGetDeviceIDA] } }
__declspec(naked) void FakemciGetDeviceIDFromElementIDA() { _asm { jmp[winmm.OrignalmciGetDeviceIDFromElementIDA] } }
__declspec(naked) void FakemciGetDeviceIDFromElementIDW() { _asm { jmp[winmm.OrignalmciGetDeviceIDFromElementIDW] } }
__declspec(naked) void FakemciGetDeviceIDW() { _asm { jmp[winmm.OrignalmciGetDeviceIDW] } }
__declspec(naked) void FakemciGetDriverData() { _asm { jmp[winmm.OrignalmciGetDriverData] } }
__declspec(naked) void FakemciGetErrorStringA() { _asm { jmp[winmm.OrignalmciGetErrorStringA] } }
__declspec(naked) void FakemciGetErrorStringW() { _asm { jmp[winmm.OrignalmciGetErrorStringW] } }
__declspec(naked) void FakemciGetYieldProc() { _asm { jmp[winmm.OrignalmciGetYieldProc] } }
__declspec(naked) void FakemciLoadCommandResource() { _asm { jmp[winmm.OrignalmciLoadCommandResource] } }
__declspec(naked) void FakemciSendCommandA() { _asm { jmp[winmm.OrignalmciSendCommandA] } }
__declspec(naked) void FakemciSendCommandW() { _asm { jmp[winmm.OrignalmciSendCommandW] } }
__declspec(naked) void FakemciSendStringA() { _asm { jmp[winmm.OrignalmciSendStringA] } }
__declspec(naked) void FakemciSendStringW() { _asm { jmp[winmm.OrignalmciSendStringW] } }
__declspec(naked) void FakemciSetDriverData() { _asm { jmp[winmm.OrignalmciSetDriverData] } }
__declspec(naked) void FakemciSetYieldProc() { _asm { jmp[winmm.OrignalmciSetYieldProc] } }
__declspec(naked) void Fakemid32Message() { _asm { jmp[winmm.Orignalmid32Message] } }
__declspec(naked) void FakemidiConnect() { _asm { jmp[winmm.OrignalmidiConnect] } }
__declspec(naked) void FakemidiDisconnect() { _asm { jmp[winmm.OrignalmidiDisconnect] } }
__declspec(naked) void FakemidiInAddBuffer() { _asm { jmp[winmm.OrignalmidiInAddBuffer] } }
__declspec(naked) void FakemidiInClose() { _asm { jmp[winmm.OrignalmidiInClose] } }
__declspec(naked) void FakemidiInGetDevCapsA() { _asm { jmp[winmm.OrignalmidiInGetDevCapsA] } }
__declspec(naked) void FakemidiInGetDevCapsW() { _asm { jmp[winmm.OrignalmidiInGetDevCapsW] } }
__declspec(naked) void FakemidiInGetErrorTextA() { _asm { jmp[winmm.OrignalmidiInGetErrorTextA] } }
__declspec(naked) void FakemidiInGetErrorTextW() { _asm { jmp[winmm.OrignalmidiInGetErrorTextW] } }
__declspec(naked) void FakemidiInGetID() { _asm { jmp[winmm.OrignalmidiInGetID] } }
__declspec(naked) void FakemidiInGetNumDevs() { _asm { jmp[winmm.OrignalmidiInGetNumDevs] } }
__declspec(naked) void FakemidiInMessage() { _asm { jmp[winmm.OrignalmidiInMessage] } }
__declspec(naked) void FakemidiInOpen() { _asm { jmp[winmm.OrignalmidiInOpen] } }
__declspec(naked) void FakemidiInPrepareHeader() { _asm { jmp[winmm.OrignalmidiInPrepareHeader] } }
__declspec(naked) void FakemidiInReset() { _asm { jmp[winmm.OrignalmidiInReset] } }
__declspec(naked) void FakemidiInStart() { _asm { jmp[winmm.OrignalmidiInStart] } }
__declspec(naked) void FakemidiInStop() { _asm { jmp[winmm.OrignalmidiInStop] } }
__declspec(naked) void FakemidiInUnprepareHeader() { _asm { jmp[winmm.OrignalmidiInUnprepareHeader] } }
__declspec(naked) void FakemidiOutCacheDrumPatches() { _asm { jmp[winmm.OrignalmidiOutCacheDrumPatches] } }
__declspec(naked) void FakemidiOutCachePatches() { _asm { jmp[winmm.OrignalmidiOutCachePatches] } }
__declspec(naked) void FakemidiOutClose() { _asm { jmp[winmm.OrignalmidiOutClose] } }
__declspec(naked) void FakemidiOutGetDevCapsA() { _asm { jmp[winmm.OrignalmidiOutGetDevCapsA] } }
__declspec(naked) void FakemidiOutGetDevCapsW() { _asm { jmp[winmm.OrignalmidiOutGetDevCapsW] } }
__declspec(naked) void FakemidiOutGetErrorTextA() { _asm { jmp[winmm.OrignalmidiOutGetErrorTextA] } }
__declspec(naked) void FakemidiOutGetErrorTextW() { _asm { jmp[winmm.OrignalmidiOutGetErrorTextW] } }
__declspec(naked) void FakemidiOutGetID() { _asm { jmp[winmm.OrignalmidiOutGetID] } }
__declspec(naked) void FakemidiOutGetNumDevs() { _asm { jmp[winmm.OrignalmidiOutGetNumDevs] } }
__declspec(naked) void FakemidiOutGetVolume() { _asm { jmp[winmm.OrignalmidiOutGetVolume] } }
__declspec(naked) void FakemidiOutLongMsg() { _asm { jmp[winmm.OrignalmidiOutLongMsg] } }
__declspec(naked) void FakemidiOutMessage() { _asm { jmp[winmm.OrignalmidiOutMessage] } }
__declspec(naked) void FakemidiOutOpen() { _asm { jmp[winmm.OrignalmidiOutOpen] } }
__declspec(naked) void FakemidiOutPrepareHeader() { _asm { jmp[winmm.OrignalmidiOutPrepareHeader] } }
__declspec(naked) void FakemidiOutReset() { _asm { jmp[winmm.OrignalmidiOutReset] } }
__declspec(naked) void FakemidiOutSetVolume() { _asm { jmp[winmm.OrignalmidiOutSetVolume] } }
__declspec(naked) void FakemidiOutShortMsg() { _asm { jmp[winmm.OrignalmidiOutShortMsg] } }
__declspec(naked) void FakemidiOutUnprepareHeader() { _asm { jmp[winmm.OrignalmidiOutUnprepareHeader] } }
__declspec(naked) void FakemidiStreamClose() { _asm { jmp[winmm.OrignalmidiStreamClose] } }
__declspec(naked) void FakemidiStreamOpen() { _asm { jmp[winmm.OrignalmidiStreamOpen] } }
__declspec(naked) void FakemidiStreamOut() { _asm { jmp[winmm.OrignalmidiStreamOut] } }
__declspec(naked) void FakemidiStreamPause() { _asm { jmp[winmm.OrignalmidiStreamPause] } }
__declspec(naked) void FakemidiStreamPosition() { _asm { jmp[winmm.OrignalmidiStreamPosition] } }
__declspec(naked) void FakemidiStreamProperty() { _asm { jmp[winmm.OrignalmidiStreamProperty] } }
__declspec(naked) void FakemidiStreamRestart() { _asm { jmp[winmm.OrignalmidiStreamRestart] } }
__declspec(naked) void FakemidiStreamStop() { _asm { jmp[winmm.OrignalmidiStreamStop] } }
__declspec(naked) void FakemixerClose() { _asm { jmp[winmm.OrignalmixerClose] } }
__declspec(naked) void FakemixerGetControlDetailsA() { _asm { jmp[winmm.OrignalmixerGetControlDetailsA] } }
__declspec(naked) void FakemixerGetControlDetailsW() { _asm { jmp[winmm.OrignalmixerGetControlDetailsW] } }
__declspec(naked) void FakemixerGetDevCapsA() { _asm { jmp[winmm.OrignalmixerGetDevCapsA] } }
__declspec(naked) void FakemixerGetDevCapsW() { _asm { jmp[winmm.OrignalmixerGetDevCapsW] } }
__declspec(naked) void FakemixerGetID() { _asm { jmp[winmm.OrignalmixerGetID] } }
__declspec(naked) void FakemixerGetLineControlsA() { _asm { jmp[winmm.OrignalmixerGetLineControlsA] } }
__declspec(naked) void FakemixerGetLineControlsW() { _asm { jmp[winmm.OrignalmixerGetLineControlsW] } }
__declspec(naked) void FakemixerGetLineInfoA() { _asm { jmp[winmm.OrignalmixerGetLineInfoA] } }
__declspec(naked) void FakemixerGetLineInfoW() { _asm { jmp[winmm.OrignalmixerGetLineInfoW] } }
__declspec(naked) void FakemixerGetNumDevs() { _asm { jmp[winmm.OrignalmixerGetNumDevs] } }
__declspec(naked) void FakemixerMessage() { _asm { jmp[winmm.OrignalmixerMessage] } }
__declspec(naked) void FakemixerOpen() { _asm { jmp[winmm.OrignalmixerOpen] } }
__declspec(naked) void FakemixerSetControlDetails() { _asm { jmp[winmm.OrignalmixerSetControlDetails] } }
__declspec(naked) void FakemmDrvInstall() { _asm { jmp[winmm.OrignalmmDrvInstall] } }
__declspec(naked) void FakemmGetCurrentTask() { _asm { jmp[winmm.OrignalmmGetCurrentTask] } }
__declspec(naked) void FakemmTaskBlock() { _asm { jmp[winmm.OrignalmmTaskBlock] } }
__declspec(naked) void FakemmTaskCreate() { _asm { jmp[winmm.OrignalmmTaskCreate] } }
__declspec(naked) void FakemmTaskSignal() { _asm { jmp[winmm.OrignalmmTaskSignal] } }
__declspec(naked) void FakemmTaskYield() { _asm { jmp[winmm.OrignalmmTaskYield] } }
__declspec(naked) void FakemmioAdvance() { _asm { jmp[winmm.OrignalmmioAdvance] } }
__declspec(naked) void FakemmioAscend() { _asm { jmp[winmm.OrignalmmioAscend] } }
__declspec(naked) void FakemmioClose() { _asm { jmp[winmm.OrignalmmioClose] } }
__declspec(naked) void FakemmioCreateChunk() { _asm { jmp[winmm.OrignalmmioCreateChunk] } }
__declspec(naked) void FakemmioDescend() { _asm { jmp[winmm.OrignalmmioDescend] } }
__declspec(naked) void FakemmioFlush() { _asm { jmp[winmm.OrignalmmioFlush] } }
__declspec(naked) void FakemmioGetInfo() { _asm { jmp[winmm.OrignalmmioGetInfo] } }
__declspec(naked) void FakemmioInstallIOProcA() { _asm { jmp[winmm.OrignalmmioInstallIOProcA] } }
__declspec(naked) void FakemmioInstallIOProcW() { _asm { jmp[winmm.OrignalmmioInstallIOProcW] } }
__declspec(naked) void FakemmioOpenA() { _asm { jmp[winmm.OrignalmmioOpenA] } }
__declspec(naked) void FakemmioOpenW() { _asm { jmp[winmm.OrignalmmioOpenW] } }
__declspec(naked) void FakemmioRead() { _asm { jmp[winmm.OrignalmmioRead] } }
__declspec(naked) void FakemmioRenameA() { _asm { jmp[winmm.OrignalmmioRenameA] } }
__declspec(naked) void FakemmioRenameW() { _asm { jmp[winmm.OrignalmmioRenameW] } }
__declspec(naked) void FakemmioSeek() { _asm { jmp[winmm.OrignalmmioSeek] } }
__declspec(naked) void FakemmioSendMessage() { _asm { jmp[winmm.OrignalmmioSendMessage] } }
__declspec(naked) void FakemmioSetBuffer() { _asm { jmp[winmm.OrignalmmioSetBuffer] } }
__declspec(naked) void FakemmioSetInfo() { _asm { jmp[winmm.OrignalmmioSetInfo] } }
__declspec(naked) void FakemmioStringToFOURCCA() { _asm { jmp[winmm.OrignalmmioStringToFOURCCA] } }
__declspec(naked) void FakemmioStringToFOURCCW() { _asm { jmp[winmm.OrignalmmioStringToFOURCCW] } }
__declspec(naked) void FakemmioWrite() { _asm { jmp[winmm.OrignalmmioWrite] } }
__declspec(naked) void FakemmsystemGetVersion() { _asm { jmp[winmm.OrignalmmsystemGetVersion] } }
__declspec(naked) void Fakemod32Message() { _asm { jmp[winmm.Orignalmod32Message] } }
__declspec(naked) void Fakemxd32Message() { _asm { jmp[winmm.Orignalmxd32Message] } }
__declspec(naked) void FakesndPlaySoundA() { _asm { jmp[winmm.OrignalsndPlaySoundA] } }
__declspec(naked) void FakesndPlaySoundW() { _asm { jmp[winmm.OrignalsndPlaySoundW] } }
__declspec(naked) void Faketid32Message() { _asm { jmp[winmm.Orignaltid32Message] } }
__declspec(naked) void FaketimeBeginPeriod() { _asm { jmp[winmm.OrignaltimeBeginPeriod] } }
__declspec(naked) void FaketimeEndPeriod() { _asm { jmp[winmm.OrignaltimeEndPeriod] } }
__declspec(naked) void FaketimeGetDevCaps() { _asm { jmp[winmm.OrignaltimeGetDevCaps] } }
__declspec(naked) void FaketimeGetSystemTime() { _asm { jmp[winmm.OrignaltimeGetSystemTime] } }
__declspec(naked) void FaketimeGetTime() { _asm { jmp[winmm.OrignaltimeGetTime] } }
__declspec(naked) void FaketimeKillEvent() { _asm { jmp[winmm.OrignaltimeKillEvent] } }
__declspec(naked) void FaketimeSetEvent() { _asm { jmp[winmm.OrignaltimeSetEvent] } }
__declspec(naked) void FakewaveInAddBuffer() { _asm { jmp[winmm.OrignalwaveInAddBuffer] } }
__declspec(naked) void FakewaveInClose() { _asm { jmp[winmm.OrignalwaveInClose] } }
__declspec(naked) void FakewaveInGetDevCapsA() { _asm { jmp[winmm.OrignalwaveInGetDevCapsA] } }
__declspec(naked) void FakewaveInGetDevCapsW() { _asm { jmp[winmm.OrignalwaveInGetDevCapsW] } }
__declspec(naked) void FakewaveInGetErrorTextA() { _asm { jmp[winmm.OrignalwaveInGetErrorTextA] } }
__declspec(naked) void FakewaveInGetErrorTextW() { _asm { jmp[winmm.OrignalwaveInGetErrorTextW] } }
__declspec(naked) void FakewaveInGetID() { _asm { jmp[winmm.OrignalwaveInGetID] } }
__declspec(naked) void FakewaveInGetNumDevs() { _asm { jmp[winmm.OrignalwaveInGetNumDevs] } }
__declspec(naked) void FakewaveInGetPosition() { _asm { jmp[winmm.OrignalwaveInGetPosition] } }
__declspec(naked) void FakewaveInMessage() { _asm { jmp[winmm.OrignalwaveInMessage] } }
__declspec(naked) void FakewaveInOpen() { _asm { jmp[winmm.OrignalwaveInOpen] } }
__declspec(naked) void FakewaveInPrepareHeader() { _asm { jmp[winmm.OrignalwaveInPrepareHeader] } }
__declspec(naked) void FakewaveInReset() { _asm { jmp[winmm.OrignalwaveInReset] } }
__declspec(naked) void FakewaveInStart() { _asm { jmp[winmm.OrignalwaveInStart] } }
__declspec(naked) void FakewaveInStop() { _asm { jmp[winmm.OrignalwaveInStop] } }
__declspec(naked) void FakewaveInUnprepareHeader() { _asm { jmp[winmm.OrignalwaveInUnprepareHeader] } }
__declspec(naked) void FakewaveOutBreakLoop() { _asm { jmp[winmm.OrignalwaveOutBreakLoop] } }
__declspec(naked) void FakewaveOutClose() { _asm { jmp[winmm.OrignalwaveOutClose] } }
__declspec(naked) void FakewaveOutGetDevCapsA() { _asm { jmp[winmm.OrignalwaveOutGetDevCapsA] } }
__declspec(naked) void FakewaveOutGetDevCapsW() { _asm { jmp[winmm.OrignalwaveOutGetDevCapsW] } }
__declspec(naked) void FakewaveOutGetErrorTextA() { _asm { jmp[winmm.OrignalwaveOutGetErrorTextA] } }
__declspec(naked) void FakewaveOutGetErrorTextW() { _asm { jmp[winmm.OrignalwaveOutGetErrorTextW] } }
__declspec(naked) void FakewaveOutGetID() { _asm { jmp[winmm.OrignalwaveOutGetID] } }
__declspec(naked) void FakewaveOutGetNumDevs() { _asm { jmp[winmm.OrignalwaveOutGetNumDevs] } }
__declspec(naked) void FakewaveOutGetPitch() { _asm { jmp[winmm.OrignalwaveOutGetPitch] } }
__declspec(naked) void FakewaveOutGetPlaybackRate() { _asm { jmp[winmm.OrignalwaveOutGetPlaybackRate] } }
__declspec(naked) void FakewaveOutGetPosition() { _asm { jmp[winmm.OrignalwaveOutGetPosition] } }
__declspec(naked) void FakewaveOutGetVolume() { _asm { jmp[winmm.OrignalwaveOutGetVolume] } }
__declspec(naked) void FakewaveOutMessage() { _asm { jmp[winmm.OrignalwaveOutMessage] } }
__declspec(naked) void FakewaveOutOpen() { _asm { jmp[winmm.OrignalwaveOutOpen] } }
__declspec(naked) void FakewaveOutPause() { _asm { jmp[winmm.OrignalwaveOutPause] } }
__declspec(naked) void FakewaveOutPrepareHeader() { _asm { jmp[winmm.OrignalwaveOutPrepareHeader] } }
__declspec(naked) void FakewaveOutReset() { _asm { jmp[winmm.OrignalwaveOutReset] } }
__declspec(naked) void FakewaveOutRestart() { _asm { jmp[winmm.OrignalwaveOutRestart] } }
__declspec(naked) void FakewaveOutSetPitch() { _asm { jmp[winmm.OrignalwaveOutSetPitch] } }
__declspec(naked) void FakewaveOutSetPlaybackRate() { _asm { jmp[winmm.OrignalwaveOutSetPlaybackRate] } }
__declspec(naked) void FakewaveOutSetVolume() { _asm { jmp[winmm.OrignalwaveOutSetVolume] } }
__declspec(naked) void FakewaveOutUnprepareHeader() { _asm { jmp[winmm.OrignalwaveOutUnprepareHeader] } }
__declspec(naked) void FakewaveOutWrite() { _asm { jmp[winmm.OrignalwaveOutWrite] } }
__declspec(naked) void Fakewid32Message() { _asm { jmp[winmm.Orignalwid32Message] } }
__declspec(naked) void Fakewod32Message() { _asm { jmp[winmm.Orignalwod32Message] } }

// Add this so std::cout << TargetInfo works
inline std::ostream& operator<<(std::ostream& os, const TargetInfo& info)
{
	// Print as hex pointer value
	return os << "0x" << std::uppercase << std::hex
		<< reinterpret_cast<uintptr_t>(info.m_pTarget)
		<< std::dec;
}

void AddInfoMessage(int a1, const char* Format, ...)
{
	char Buffer[1024]; // [esp+4h] [ebp-404h] BYREF
	va_list va; // [esp+418h] [ebp+10h] BYREF

	va_start(va, Format);
	memset(Buffer, 0, sizeof(Buffer));
	_vsnprintf_l(Buffer, sizeof(Buffer), Format, 0, va);
	if (Format)
	{
		if (KGameSys_InGamePlay())
			KGameSys_AddInfoMessage((DWORD)Buffer, a1, -1);
	}
}

void AddChattingMessage(unsigned __int8 a1, int a2, const char* Format, ...)
{
	char Buffer[1024]; // [esp+4h] [ebp-404h] BYREF
	va_list va; // [esp+41Ch] [ebp+14h] BYREF

	va_start(va, Format);
	if (Format)
	{
		memset(Buffer, 0, sizeof(Buffer));
		_vsnprintf_l(Buffer, sizeof(Buffer), Format, 0, va);

		if (KGameSys_InGamePlay())
			KGameSys_AddChattingMessage(a1, (DWORD)Buffer, a2);
	}
}

void __cdecl KCommand_ProcessCommand_Detour(const char* command)
{
	if (!KGameSys_InGamePlay())
		return;

	char Buffer[128]; // [esp+2Ch] [ebp-84h] BYREF
	int v11;

	if (command)
	{
		std::string msg = command;

		// Convert to lowercase for case-insensitive matching
		std::transform(msg.begin(), msg.end(), msg.begin(),
			[](unsigned char c) { return std::tolower(c); });

		if (!hasSubscription) {
			memset(Buffer, 0, sizeof(Buffer));
#ifdef OFFICAL
			sprintf_s(Buffer, _XOR_("Bot disabled, Please Pay 25$ to PayPal: Sales@HighGamer.com"));
#endif
#ifdef OFFICAL_NOT
			sprintf_s(Buffer, _XOR_("Bot disabled — A new ultra-private launch is live. To regain access, DM @Private_Bot on Discord immediately."));
#endif
			if (strlen(Buffer) > 0) {
				AddInfoMessage(0xE5FF0A, Buffer);
				if (KCommand_ProcessCommand)
					KCommand_ProcessCommand(command);
				return;
			}
		}
		if (msg == _XOR_("/bot on"))
		{
			bAutoTarget = 1;
			*(BYTE*)KSetting_op_m_nParty_Refusal = bAutoTarget == 0;
			*(BYTE*)KSetting_op_m_nTrade_Refusal = bAutoTarget == 0;
			*(BYTE*)KSetting_op_m_nPVP_Refusal = bAutoTarget == 0;

			if (bAutoTarget)
			{
				ClearTarget();
				KWindowCollector_CloseReservation(_XOR_("hell_time"));
				if (isGameCurel)
					v11 = KWindowCollectorCurel_Load(_XOR_("hell_time"), 0, 0, 0, 0);
				else
					v11 = KWindowCollector_Load(_XOR_("hell_time"), 0, 0, 0, 0, 0);
				if (v11)
				{
					if (HellRelated) HellRelated(v11, 1);
					KGameSys_SetHellTime(dwShutdownTime, 0);
					KGameSys_RefreshHellTime(v11);
				}

				ShutdownKalTimer = (1000 * dwShutdownTime) + GetTickCount();
				AddInfoMessage(15073034, _XOR_("Client will be closed in %d seconds."), dwShutdownTime);

				StartBotX = getXServer(*(DWORD*)CGame_Character_m_Master);
				StartBotY = getYServer(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsX = getCharCurrentXPosition(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsY = getCharCurrentYPosition(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsZ = getCharCurrentZPosition(*(DWORD*)CGame_Character_m_Master);
			}
			else
			{
				if (ShutdownKalTimer)
					KWindowCollector_CloseReservation(_XOR_("hell_time"));
				ShutdownKalTimer = 0;

				StartBotScreenCoordsX = 0.0f;
				StartBotScreenCoordsY = 0.0f;
				StartBotScreenCoordsZ = 0.0f;
			}

			sprintf_s(Buffer, _XOR_("[AutoTarget] %s "), _XOR_("On"));
		}
		else if (msg == _XOR_("/bot off"))
		{
			bAutoTarget = 0;
			*(BYTE*)KSetting_op_m_nParty_Refusal = bAutoTarget == 0;
			*(BYTE*)KSetting_op_m_nTrade_Refusal = bAutoTarget == 0;
			*(BYTE*)KSetting_op_m_nPVP_Refusal = bAutoTarget == 0;

			if (bAutoTarget)
			{
				ClearTarget();
				KWindowCollector_CloseReservation(_XOR_("hell_time"));
				if (isGameCurel)
					v11 = KWindowCollectorCurel_Load(_XOR_("hell_time"), 0, 0, 0, 0);
				else
					v11 = KWindowCollector_Load(_XOR_("hell_time"), 0, 0, 0, 0, 0);
				if (v11)
				{
					if (HellRelated) HellRelated(v11, 1);
					KGameSys_SetHellTime(dwShutdownTime, 0);
					KGameSys_RefreshHellTime(v11);
				}

				ShutdownKalTimer = (1000 * dwShutdownTime) + GetTickCount();
				AddInfoMessage(15073034, _XOR_("Client will be closed in %d seconds."), dwShutdownTime);

				StartBotX = getXServer(*(DWORD*)CGame_Character_m_Master);
				StartBotY = getYServer(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsX = getCharCurrentXPosition(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsY = getCharCurrentYPosition(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsZ = getCharCurrentZPosition(*(DWORD*)CGame_Character_m_Master);
			}
			else
			{
				if (ShutdownKalTimer)
					KWindowCollector_CloseReservation(_XOR_("hell_time"));
				ShutdownKalTimer = 0;

				StartBotScreenCoordsX = 0.0f;
				StartBotScreenCoordsY = 0.0f;
				StartBotScreenCoordsZ = 0.0f;
			}

			sprintf_s(Buffer, _XOR_("[AutoTarget] %s "), _XOR_("Off"));
		}
		else if (msg == _XOR_("/bot"))
		{
			bAutoTarget = bAutoTarget == 0;
			*(BYTE*)KSetting_op_m_nParty_Refusal = bAutoTarget == 0;
			*(BYTE*)KSetting_op_m_nTrade_Refusal = bAutoTarget == 0;
			*(BYTE*)KSetting_op_m_nPVP_Refusal = bAutoTarget == 0;

			if (bAutoTarget)
			{
				ClearTarget();
				KWindowCollector_CloseReservation(_XOR_("hell_time"));
				if (isGameCurel)
					v11 = KWindowCollectorCurel_Load(_XOR_("hell_time"), 0, 0, 0, 0);
				else
					v11 = KWindowCollector_Load(_XOR_("hell_time"), 0, 0, 0, 0, 0);
				if (v11)
				{
					if (HellRelated) HellRelated(v11, 1);
					KGameSys_SetHellTime(dwShutdownTime, 0);
					KGameSys_RefreshHellTime(v11);
				}

				ShutdownKalTimer = (1000 * dwShutdownTime) + GetTickCount();
				AddInfoMessage(15073034, _XOR_("Client will be closed in %d seconds."), dwShutdownTime);

				StartBotX = getXServer(*(DWORD*)CGame_Character_m_Master);
				StartBotY = getYServer(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsX = getCharCurrentXPosition(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsY = getCharCurrentYPosition(*(DWORD*)CGame_Character_m_Master);
				StartBotScreenCoordsZ = getCharCurrentZPosition(*(DWORD*)CGame_Character_m_Master);
			}
			else
			{
				if (ShutdownKalTimer)
					KWindowCollector_CloseReservation(_XOR_("hell_time"));
				ShutdownKalTimer = 0;

				StartBotScreenCoordsX = 0.0f;
				StartBotScreenCoordsY = 0.0f;
				StartBotScreenCoordsZ = 0.0f;
			}
			if (bAutoTarget)
				sprintf_s(Buffer, _XOR_("[AutoTarget] %s "), _XOR_("On"));
			else
				sprintf_s(Buffer, _XOR_("[AutoTarget] %s "), _XOR_("Off"));
		}
		else if (msg == _XOR_("/ug"))
		{
			if (SendStopMove) {
				SendStopMove(*(BYTE*)StopMovePacketId, _XOR_("bbb"), 0x0, 0x0, 0x88);
				SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 0x0, 0x0, 0x0);
			}
			
			sprintf_s(Buffer, _XOR_("[Underground] %s "), _XOR_("moved once."));

		}
		else if (msg == _XOR_("/og"))
		{
			if (SendStopMove) {
				SendStopMove(*(BYTE*)StopMovePacketId, _XOR_("bbb"), 0x0, 0x0, 0x78);
				SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 0x0, 0x0, 0x0);
			}

			sprintf_s(Buffer, _XOR_("[Overground] %s "), _XOR_("moved once."));
		}
		else if (msg.rfind(_XOR_("/tp "), 0) == 0)
		{
			int x, y, z;

			if (sscanf(msg.c_str(), _XOR_("/tp %d,%d,%d"), &x, &y, &z) != 3)
			{
				sprintf_s(Buffer, _XOR_("[Teleport] %s "), _XOR_("Invalid coordinates. Use /tp x,y,z   [Press F9 to see coordinates.]"));
			} else {
				GotoPosition(x, y, z);
				sprintf_s(Buffer, _XOR_("[Teleported to area]: %s"), _XOR_("Done"));
			}
		}

		else if (msg == _XOR_("/autopimp") || msg == _XOR_("/ap"))
		{
			bAutoPimp = bAutoPimp == 0;
			if (bAutoPimp) {
				donePolish = false;
				donePimping = false;
				sprintf_s(Buffer, _XOR_("[Auto Pimp] %s"), _XOR_("On"));
				AddInfoMessage(255, _XOR_("Please drop your weapon or armor to use auto pimp. While this is spamming."));
			}
			else {
				sprintf_s(Buffer, _XOR_("[Auto Pimp] %s"), _XOR_("Off"));
			}
		}
		else if (msg.rfind(_XOR_("/speed "), 0) == 0)
		{
			int newSpeed;

			if (sscanf(msg.c_str(), _XOR_("/speed %d"), &newSpeed) != 1)
			{
				sprintf_s(Buffer, _XOR_("[Speed changer] %s "), _XOR_("Invalid speed value. Use example /speed 40"));
			}
			else {
				DWORD master = *(DWORD*)CGame_Character_m_Master;
				SetSpeed(master, newSpeed);
				sprintf_s(Buffer, _XOR_("[Changed speed to]: %d"), newSpeed);
			}
		}
		else if (msg.rfind(_XOR_("/open "), 0) == 0) // starts with "open "
		{
			std::string windowName = msg.substr(6); // everything after "open "

			if (!windowName.empty())
			{
				if (isGameCurel)
					v11 = KWindowCollectorCurel_Load(windowName.c_str(), 0, 0, 0, 0);
				else
					v11 = KWindowCollector_Load(windowName.c_str(), 0, 0, 0, 0, 0);

				if (v11)
				{
					// success
					sprintf_s(Buffer, _XOR_("[Window Opened]: %s"), windowName.c_str());
				}
				else {
					// success
					sprintf_s(Buffer, _XOR_("[Window Not found]: %s"), windowName.c_str());
				}
			}
		}


		if (strlen(Buffer) > 0)
			AddInfoMessage(0xE5FF0A, Buffer);
	}

	// Always pass message through
	if(KCommand_ProcessCommand)
		KCommand_ProcessCommand(command);
}

void sub_10003BA0(const char* a2)
{
	int result; // eax
	int v4; // [esp+4h] [ebp-10Ch]
	int v5; // [esp+8h] [ebp-108h]
	char Buffer[256]; // [esp+Ch] [ebp-104h] BYREF

	//Found @ KGameSys::OnChattingFocus()  and  KGameSys::OnWisperCandidate()

	if (isGameTheHyperNetwork || isGameTiMo || isGameCurel) {
		if (KGameSys_m_pChattingControl && *(DWORD*)KGameSys_m_pChattingControl)
		{
			v4 = *(DWORD*)KGameSys_m_pChattingControl;
			result = snprintf(Buffer, 0x100, "%s", a2);
			v5 = v4 + 2712; //good for timo and xea checked.
			if (v4 != -2712)
			{
				(*(void(__thiscall**)(int, void*))(*(DWORD*)v5 + 12))(v5, (void*)a2);
				(*(void(__thiscall**)(int))(*(DWORD*)(v4 + 2712) + 12))(v4 + 2712);
				CEditor_Clear(v5);
				CEditor_Load(v5, (DWORD)Buffer);
				(*(void(__thiscall**)(int, int))(*(DWORD*)v5 + 112))(v5, 35); //CEditor_OnKeyDown VK_END
				(*(void(__thiscall**)(int, int))(*(DWORD*)v5 + 112))(v5, 13); //CEditor_OnKeyDown VK_RETURN
				Control_CContext_SetFocus(0);
			}
		}
	}
	else if (isGameOldEngine) {
		if (KGameSys_m_pChattingControl && *(DWORD*)KGameSys_m_pChattingControl)
		{
			v4 = *(DWORD*)KGameSys_m_pChattingControl;
			result = snprintf(Buffer, 0x100, "%s", a2);
			v5 = v4 + 2708; //good for timo and xea checked.
			if (v4 != -2708)
			{
				(*(void(__thiscall**)(int, void*))(*(DWORD*)v5 + 12))(v5, (void*)a2);
				(*(void(__thiscall**)(int))(*(DWORD*)(v4 + 2708) + 12))(v4 + 2708);
				CEditor_Clear(v5);
				CEditor_Load(v5, (DWORD)Buffer);
				(*(void(__thiscall**)(int, int))(*(DWORD*)v5 + 112))(v5, 35); //CEditor_OnKeyDown VK_END
				(*(void(__thiscall**)(int, int))(*(DWORD*)v5 + 112))(v5, 13); //CEditor_OnKeyDown VK_RETURN
				Control_CContext_SetFocus(0);
			}
		}
	}
	else if (isGameBango) {
		if (KGameSys_m_pChattingControl && *(DWORD*)KGameSys_m_pChattingControl)
		{
			v4 = *(DWORD*)KGameSys_m_pChattingControl;
			result = snprintf(Buffer, 0x100, "%s", a2);
			v5 = v4 + 2088; //good for timo and xea checked.
			if (v4 != -2088)
			{
				(*(void(__thiscall**)(int, void*))(*(DWORD*)v5 + 12))(v5, (void*)a2);
				(*(void(__thiscall**)(int))(*(DWORD*)(v4 + 2088) + 12))(v4 + 2088);
				CEditor_Clear(v5);
				CEditor_Load(v5, (DWORD)Buffer);
				(*(void(__thiscall**)(int, int))(*(DWORD*)v5 + 108))(v5, 35); //CEditor_OnKeyDown VK_END
				(*(void(__thiscall**)(int, int))(*(DWORD*)v5 + 108))(v5, 13); //CEditor_OnKeyDown VK_RETURN
				Control_CContext_SetFocus(0);
			}
		}
	}
}

unsigned int GetPlayerMinHP()
{
	__try {
		if (myPlayerCurrentHealthXorKey1 && myPlayerCurrentHealthXorKey2 && *(DWORD*)myPlayerCurrentHealthXorKey1 != 0 && *(DWORD*)myPlayerCurrentHealthXorKey2 != 0) {
			unsigned int CurrentHPXor1 = *(DWORD*)(myPlayerCurrentHealthXorKey1);
			unsigned int CurrentHPXor2 = *(DWORD*)(myPlayerCurrentHealthXorKey2);
			return (CurrentHPXor1 ^ CurrentHPXor2);
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}
	return 0;
}

unsigned int GetPlayerMaxHP()
{
	__try {
		if (myPlayerCurrentHealthMax && *(DWORD*)myPlayerCurrentHealthMax != 0)
			return *(DWORD*)(myPlayerCurrentHealthMax);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}
	return 0;
}

unsigned int GetPlayerMinMP()
{
	__try {
		if (myPlayerCurrentManaMin && *(DWORD*)myPlayerCurrentManaMin != 0)
			return *(DWORD*)(myPlayerCurrentManaMin);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}
	return 0;
}

unsigned int GetPlayerMaxMP()
{
	__try {
		if (myPlayerCurrentManaMax && *(DWORD*)myPlayerCurrentManaMax != 0)
			return *(DWORD*)(myPlayerCurrentManaMax);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}
	return 0;
}

unsigned int GetDBItemIdByItemId(unsigned int itemId)
{
	unsigned int EachItemAddress = *(DWORD*)InventoryItemsArray;
	unsigned int totalItems = 0;

	__try {
		if (isGameBango) {
			if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
				totalItems = 0;
				EachItemAddress = *(DWORD*)InventoryItemsArray;
				while (totalItems < 144) {
					if (EachItemAddress) {
						unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

						if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000))  goto tryNext;
						if (whichItemId == itemId) {
							unsigned int databaseItemId = *(DWORD*)(EachItemAddress + 28);
							return databaseItemId;
						}
					}
					EachItemAddress += 104; //new engine new one uses 176
					totalItems++;
				}
			}
			return 0;
		} else if (isGameOldEngine) {
			if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
				totalItems = 0;
				EachItemAddress = *(DWORD*)InventoryItemsArray;
				while (totalItems < 144) {
					if (EachItemAddress) {
						unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

						if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000))  goto tryNext;
						if (whichItemId == itemId) {
							unsigned int databaseItemId = *(DWORD*)(EachItemAddress + 28);
							return databaseItemId;
						}
					}
					EachItemAddress += 120; //new engine new one uses 176
					totalItems++;
				}
			}
			return 0;
		}

		if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

					if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000))  goto tryNext;
					if (whichItemId == itemId) {
						unsigned int databaseItemId = *(DWORD*)(EachItemAddress + 28);
						return databaseItemId;
					}
				}
				EachItemAddress += 128; //new engine new one uses 176
				totalItems++;
			}
		tryNext:
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

					if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext2;
					if (whichItemId == itemId) {
						unsigned int databaseItemId = *(DWORD*)(EachItemAddress + 28);
						return databaseItemId;
					}
				}
				EachItemAddress += 176; //new engine new one uses 176
				totalItems++;
			}
		tryNext2:
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);

					if (whichItemId == itemId) {
						unsigned int databaseItemId = *(DWORD*)(EachItemAddress + 28);
						return databaseItemId;
					}
				}
				EachItemAddress += 124; //2018 engine uses this.
				totalItems++;
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}
	return 0;
}

unsigned int GetItemAmountByItemId(unsigned int itemId)
{
	unsigned int EachItemAddress = *(DWORD*)InventoryItemsArray;
	unsigned int totalItems = 0;
	__try {
		if (isGameBango) {
			if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
				EachItemAddress = *(DWORD*)InventoryItemsArray;
				totalItems = 0;
				//Hexdump((void*)EachItemAddress, 9999); //use this to dump and fix the offsets.
				while (totalItems < 144) {
					if (EachItemAddress) {
						unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

						if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext;
						if (whichItemId == itemId) {
							unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);
							return itemAmount;
						}
					}
					EachItemAddress += 104; //new engine new one uses
					totalItems++;
				}
			}
			return 0;
		} else if (isGameOldEngine) {
			if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
				EachItemAddress = *(DWORD*)InventoryItemsArray;
				totalItems = 0;
				//Hexdump((void*)EachItemAddress, 9999); //use this to dump and fix the offsets.
				while (totalItems < 144) {
					if (EachItemAddress) {
						unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

						if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext;
						if (whichItemId == itemId) {
							unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);
							return itemAmount;
						}
					}
					EachItemAddress += 120; //new engine new one uses
					totalItems++;
				}
			}
			return 0;
		}

		if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			totalItems = 0;
			//Hexdump((void*)EachItemAddress, 9999); //use this to dump and fix the offsets.
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

					if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext;
					if (whichItemId == itemId) {
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);
						return itemAmount;
					}
				}
				EachItemAddress += 128; //new engine new one uses 176
				totalItems++;
			}
		tryNext:
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

					//Not Geons or Ancient Tiger or Ancient Bird or Ancient Panther
					if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext2;
					if (whichItemId == itemId) {
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);
						return itemAmount;
					}
				}
				EachItemAddress += 176; //new engine new one uses 176
				totalItems++;
			}
		tryNext2:
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

					if (whichItemId == itemId) {
						return itemAmount;
					}
				}
				EachItemAddress += 124; //2018 engine uses this.
				totalItems++;
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}
	return 0;
}

void __cdecl GetItemsInformation()
{
	unsigned int EachItemAddress = *(DWORD*)InventoryItemsArray;
	unsigned int totalItems = 0;
	__try {
		if (isGameBango) {
			if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
				EachItemAddress = *(DWORD*)InventoryItemsArray;
				totalItems = 0;
				//Hexdump((void*)EachItemAddress, 9999); //use this to dump and fix the offsets.
				while (totalItems < 144) {
					if (EachItemAddress) {
						unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

						if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext;
						AddChattingMessage(0x26u, 43520, _XOR_("Name: [%s] Item Id: [%d] Amount: [%d]"), KMsg_Get(whichItemId), whichItemId, itemAmount);
						OutputDebugStringFormat(_XOR_("Item Id = %d Item Amount = %d"), whichItemId, itemAmount);
					}
					EachItemAddress += 104; //new engine new one uses 176
					totalItems++;
				}
			}
			return;
		} else if (isGameOldEngine) {
			if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
				EachItemAddress = *(DWORD*)InventoryItemsArray;
				totalItems = 0;
				//Hexdump((void*)EachItemAddress, 9999); //use this to dump and fix the offsets.
				while (totalItems < 144) {
					if (EachItemAddress) {
						unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
						unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

						if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext;
						AddChattingMessage(0x26u, 43520, _XOR_("Name: [%s] Item Id: [%d] Amount: [%d]"), KMsg_Get(whichItemId), whichItemId, itemAmount);
						OutputDebugStringFormat(_XOR_("Item Id = %d Item Amount = %d"), whichItemId, itemAmount);
					}
					EachItemAddress += 120; //new engine new one uses 176
					totalItems++;
				}
			}
			return;
		}

		if (InventoryItemsArray && *(DWORD*)InventoryItemsArray != 0) {
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			//Hexdump((void*)EachItemAddress, 9999); //use this to dump and fix the offsets.
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

					if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext;
					AddChattingMessage(0x26u, 43520, _XOR_("Name: [%s] Item Id: [%d] Amount: [%d]"), KMsg_Get(whichItemId), whichItemId, itemAmount);
					OutputDebugStringFormat(_XOR_("Item Id = %d Item Amount = %d"), whichItemId, itemAmount);
				}
				EachItemAddress += 128; //new engine new one uses 176
				totalItems++;
			}
			return;
		tryNext:
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);

					//Not Geons or Ancient Tiger or Ancient Bird or Ancient Panther
					if (whichItemId == 0 || ((whichItemId != 31 && whichItemId != 337 && whichItemId != 338 && whichItemId != 339 && whichItemId != 1688) && itemAmount > 100000)) goto tryNext2;
					AddChattingMessage(0x26u, 43520, _XOR_("2 Name: [%s] Item Id: [%d] Amount: [%d]"), KMsg_Get(whichItemId), whichItemId, itemAmount);
					OutputDebugStringFormat(_XOR_("2 Item Id = %d Item Amount = %d"), whichItemId, itemAmount);
				}
				EachItemAddress += 176; //new engine new one uses 176
				totalItems++;
			}
			return;
		tryNext2:
			totalItems = 0;
			EachItemAddress = *(DWORD*)InventoryItemsArray;
			while (totalItems < 144) {
				if (EachItemAddress) {
					unsigned int whichItemId = *(WORD*)(EachItemAddress + 32);
					unsigned int itemAmount = *(DWORD*)(EachItemAddress + 36);
					if (whichItemId == 0) return;
					AddChattingMessage(0x26u, 43520, _XOR_("3 Name: [%s] Item Id: [%d] Amount: [%d]"), KMsg_Get(whichItemId), whichItemId, itemAmount);
					OutputDebugStringFormat(_XOR_("3 Item Id = %d Item Amount = %d"), whichItemId, itemAmount);
				}
				EachItemAddress += 124; //2018 engine uses this.
				totalItems++;
			}
		}
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
	}
}

bool isHealItem(int dwIndex) {
	int CItemPtr;
	int m_nBigClass;
	int m_nSmallClass;
	int grade;
	int m_nHp;
	int m_nMp;

	CItemPtr = KMacro_FindItem(dwIndex);
	if (CItemPtr)
	{
		if (isGameTheHyperNetwork || isGameTiMo || isGameCurel) {
			m_nBigClass = *(DWORD*)(CItemPtr + 392); //good with xea and timo
			m_nSmallClass = *(DWORD*)(CItemPtr + 396); //good with xea and timo
			grade = *(DWORD*)(CItemPtr + 268); //good with xea and timo
		}
		else if (isGameOldEngine) {
			m_nBigClass = *(DWORD*)(CItemPtr + 380); //good with xea and timo
			m_nSmallClass = *(DWORD*)(CItemPtr + 384); //good with xea and timo
			grade = *(DWORD*)(CItemPtr + 272); //good with xea and timo
		}
		else if (isGameBango) {
			m_nBigClass = *(DWORD*)(CItemPtr + 344); //good with bango
			m_nSmallClass = *(DWORD*)(CItemPtr + 348); //good with bango
			grade = *(DWORD*)(CItemPtr + 236); //good with bango
		}
		//OutputDebugStringFormat(_XOR_("BigClass = %d SmallClass = %d Grade = %d"), m_nBigClass, m_nSmallClass, grade);
		//OutputDebugStringFormat(_XOR_("KMacro_CItem_IsUseable(CItemPtr) = %d"), KMacro_CItem_IsUseable(CItemPtr));
		return ((isGameBango || isGameOldEngine) ? m_nSmallClass == 12 : m_nSmallClass == ISC_REFRESH) && KMacro_CItem_IsUseable(CItemPtr) > 0;
	}
	return false;
}

void CheckHealing() {
	int HPNeeded = GetPlayerMaxHP() - GetPlayerMinHP();

	//HPneeded = 0 or you are dead then exit.
	if (HPNeeded <= 0 || GetPlayerMinHP() == 0)
		return;

	unsigned int databaseItemId = 0;

	bool doHealthHeal = false;

	doHealthHeal = GetPlayerMinHP() < (GetPlayerMaxHP() * dblHealthHealPercentage);

	if (doHealthHeal/*HPNeeded >= 1500*/) {
		//1500 HP
		if (GetItemAmountByItemId(9319) > 0 && isHealItem(9319)) //Extra large Medicine [1500]
			databaseItemId = GetDBItemIdByItemId(9319);
		//500 HP
		else if (GetItemAmountByItemId(2055) > 0 && isHealItem(2055)) //Large Medicine
			databaseItemId = GetDBItemIdByItemId(2055);
		else if (GetItemAmountByItemId(2932) > 0 && isHealItem(2932)) //Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2932);
		else if (GetItemAmountByItemId(4615) > 0 && isHealItem(4615)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(4615);
		else if (GetItemAmountByItemId(7507) > 0 && isHealItem(7507)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(7507);
		//300 HP
		else if (GetItemAmountByItemId(48) > 0 && isHealItem(48)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(48);
		else if (GetItemAmountByItemId(2046) > 0 && isHealItem(2046)) //Dragon Certificate[5Hour] -_-
			databaseItemId = GetDBItemIdByItemId(2046);
		else if (GetItemAmountByItemId(7506) > 0 && isHealItem(7506)) //[Event] Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(7506);
		else if (GetItemAmountByItemId(1564) > 0 && isHealItem(1564)) //MyungJoo suit Shorts of thief -_-
			databaseItemId = GetDBItemIdByItemId(1564);
		else if (GetItemAmountByItemId(4601) > 0 && isHealItem(4601)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(4601);
		else if (GetItemAmountByItemId(4048) > 0 && isHealItem(4048)) //Medium Medicine [300] (bounded)
			databaseItemId = GetDBItemIdByItemId(4048);
		else if (GetItemAmountByItemId(2221) > 0 && isHealItem(2221)) //Medium Medicine
			databaseItemId = GetDBItemIdByItemId(2221);
		//100 HP
		else if (GetItemAmountByItemId(47) > 0 && isHealItem(47)) //Small Medicine [100]
			databaseItemId = GetDBItemIdByItemId(47);
		else if (GetItemAmountByItemId(269) > 0 && isHealItem(269))
			databaseItemId = GetDBItemIdByItemId(269);
		else if (GetItemAmountByItemId(271) > 0 && isHealItem(271))
			databaseItemId = GetDBItemIdByItemId(271);
		else if (GetItemAmountByItemId(2441) > 0 && isHealItem(2441)) //Small Doggebi Medicine [100]
			databaseItemId = GetDBItemIdByItemId(2441);
		else if (GetItemAmountByItemId(2442) > 0 && isHealItem(2442)) //Medium Doggebi Medicine [300]
			databaseItemId = GetDBItemIdByItemId(2442);
		else if (GetItemAmountByItemId(2443) > 0 && isHealItem(2443)) //Large Doggebi Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2443);
		else if (GetItemAmountByItemId(919) > 0 && isHealItem(919)) //HP Medicine 300 Normal
			databaseItemId = GetDBItemIdByItemId(919);
		else if (GetItemAmountByItemId(929) > 0 && isHealItem(929)) //HP Medicine 500
			databaseItemId = GetDBItemIdByItemId(929);
		else if (GetItemAmountByItemId(931) > 0 && isHealItem(931)) //HP Medicine 600
			databaseItemId = GetDBItemIdByItemId(931);
		else if (GetItemAmountByItemId(9290) > 0 && isHealItem(9290)) //HP Medicine 650
			databaseItemId = GetDBItemIdByItemId(9290);
		else if (GetItemAmountByItemId(9291) > 0 && isHealItem(9291)) //HP Medicine 700
			databaseItemId = GetDBItemIdByItemId(9291);
		else if (GetItemAmountByItemId(9292) > 0 && isHealItem(9292)) //HP Medicine 650 [750]
			databaseItemId = GetDBItemIdByItemId(9292);
		else if (GetItemAmountByItemId(9293) > 0 && isHealItem(9293)) //HP Medicine 700 [800]
			databaseItemId = GetDBItemIdByItemId(9293);
		else if (GetItemAmountByItemId(9294) > 0 && isHealItem(9294)) //HP Medicine 850
			databaseItemId = GetDBItemIdByItemId(9294);
		else if (GetItemAmountByItemId(9295) > 0 && isHealItem(9295)) //HP Medicine 900
			databaseItemId = GetDBItemIdByItemId(9295);
		else if (GetItemAmountByItemId(9296) > 0 && isHealItem(9296)) //HP Medicine 900 [950]
			databaseItemId = GetDBItemIdByItemId(9296);
	} else if (doHealthHeal/*HPNeeded >= 500*/) {
		//1500 HP
		if (GetItemAmountByItemId(9319) > 0 && isHealItem(9319)) //Extra large Medicine [1500]
			databaseItemId = GetDBItemIdByItemId(9319);
		//500 HP
		else if (GetItemAmountByItemId(2055) > 0 && isHealItem(2055)) //Large Medicine
			databaseItemId = GetDBItemIdByItemId(2055);
		else if (GetItemAmountByItemId(2932) > 0 && isHealItem(2932)) //Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2932);
		else if (GetItemAmountByItemId(4615) > 0 && isHealItem(4615)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(4615);
		else if (GetItemAmountByItemId(7507) > 0 && isHealItem(7507)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(7507);
		//300 HP
		else if (GetItemAmountByItemId(48) > 0 && isHealItem(48)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(48);
		else if (GetItemAmountByItemId(2046) > 0 && isHealItem(2046)) //Dragon Certificate[5Hour] -_-
			databaseItemId = GetDBItemIdByItemId(2046);
		else if (GetItemAmountByItemId(7506) > 0 && isHealItem(7506)) //[Event] Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(7506);
		else if (GetItemAmountByItemId(1564) > 0 && isHealItem(1564)) //MyungJoo suit Shorts of thief -_-
			databaseItemId = GetDBItemIdByItemId(1564);
		else if (GetItemAmountByItemId(4601) > 0 && isHealItem(4601)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(4601);
		else if (GetItemAmountByItemId(4048) > 0 && isHealItem(4048)) //Medium Medicine [300] (bounded)
			databaseItemId = GetDBItemIdByItemId(4048);
		else if (GetItemAmountByItemId(2221) > 0 && isHealItem(2221)) //Medium Medicine
			databaseItemId = GetDBItemIdByItemId(2221);
		//100 HP
		else if (GetItemAmountByItemId(47) > 0 && isHealItem(47)) //Small Medicine [100]
			databaseItemId = GetDBItemIdByItemId(47);
		else if (GetItemAmountByItemId(269) > 0 && isHealItem(269))
			databaseItemId = GetDBItemIdByItemId(269);
		else if (GetItemAmountByItemId(271) > 0 && isHealItem(271))
			databaseItemId = GetDBItemIdByItemId(271);
		else if (GetItemAmountByItemId(2441) > 0 && isHealItem(2441)) //Small Doggebi Medicine [100]
			databaseItemId = GetDBItemIdByItemId(2441);
		else if (GetItemAmountByItemId(2442) > 0 && isHealItem(2442)) //Medium Doggebi Medicine [300]
			databaseItemId = GetDBItemIdByItemId(2442);
		else if (GetItemAmountByItemId(2443) > 0 && isHealItem(2443)) //Large Doggebi Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2443);
		else if (GetItemAmountByItemId(919) > 0 && isHealItem(919)) //HP Medicine 300 Normal
			databaseItemId = GetDBItemIdByItemId(919);
		else if (GetItemAmountByItemId(929) > 0 && isHealItem(929)) //HP Medicine 500
			databaseItemId = GetDBItemIdByItemId(929);
		else if (GetItemAmountByItemId(931) > 0 && isHealItem(931)) //HP Medicine 600
			databaseItemId = GetDBItemIdByItemId(931);
		else if (GetItemAmountByItemId(9290) > 0 && isHealItem(9290)) //HP Medicine 650
			databaseItemId = GetDBItemIdByItemId(9290);
		else if (GetItemAmountByItemId(9291) > 0 && isHealItem(9291)) //HP Medicine 700
			databaseItemId = GetDBItemIdByItemId(9291);
		else if (GetItemAmountByItemId(9292) > 0 && isHealItem(9292)) //HP Medicine 650 [750]
			databaseItemId = GetDBItemIdByItemId(9292);
		else if (GetItemAmountByItemId(9293) > 0 && isHealItem(9293)) //HP Medicine 700 [800]
			databaseItemId = GetDBItemIdByItemId(9293);
		else if (GetItemAmountByItemId(9294) > 0 && isHealItem(9294)) //HP Medicine 850
			databaseItemId = GetDBItemIdByItemId(9294);
		else if (GetItemAmountByItemId(9295) > 0 && isHealItem(9295)) //HP Medicine 900
			databaseItemId = GetDBItemIdByItemId(9295);
		else if (GetItemAmountByItemId(9296) > 0 && isHealItem(9296)) //HP Medicine 900 [950]
			databaseItemId = GetDBItemIdByItemId(9296);
	} else if (doHealthHeal/*HPNeeded >= 300*/) {
		//300 HP
		if (GetItemAmountByItemId(48) > 0 && isHealItem(48)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(48);
		else if (GetItemAmountByItemId(2046) > 0 && isHealItem(2046)) //Dragon Certificate[5Hour] -_-
			databaseItemId = GetDBItemIdByItemId(2046);
		else if (GetItemAmountByItemId(7506) > 0 && isHealItem(7506)) //[Event] Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(7506);
		else if (GetItemAmountByItemId(1564) > 0 && isHealItem(1564)) //MyungJoo suit Shorts of thief -_-
			databaseItemId = GetDBItemIdByItemId(1564);
		else if (GetItemAmountByItemId(4601) > 0 && isHealItem(4601)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(4601);
		else if (GetItemAmountByItemId(4048) > 0 && isHealItem(4048)) //Medium Medicine [300] (bounded)
			databaseItemId = GetDBItemIdByItemId(4048);
		else if (GetItemAmountByItemId(2221) > 0 && isHealItem(2221)) //Medium Medicine
			databaseItemId = GetDBItemIdByItemId(2221);
		//500 HP
		else if (GetItemAmountByItemId(2055) > 0 && isHealItem(2055)) //Large Medicine
			databaseItemId = GetDBItemIdByItemId(2055);
		else if (GetItemAmountByItemId(2932) > 0 && isHealItem(2932)) //Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2932);
		else if (GetItemAmountByItemId(4615) > 0 && isHealItem(4615)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(4615);
		else if (GetItemAmountByItemId(7507) > 0 && isHealItem(7507)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(7507);
		//1500 HP
		else if (GetItemAmountByItemId(9319) > 0 && isHealItem(9319)) //Extra large Medicine [1500]
			databaseItemId = GetDBItemIdByItemId(9319);
		//100 HP
		else if (GetItemAmountByItemId(47) > 0 && isHealItem(47)) //Small Medicine [100]
			databaseItemId = GetDBItemIdByItemId(47);
		else if (GetItemAmountByItemId(269) > 0 && isHealItem(269))
			databaseItemId = GetDBItemIdByItemId(269);
		else if (GetItemAmountByItemId(271) > 0 && isHealItem(271))
			databaseItemId = GetDBItemIdByItemId(271);
		else if (GetItemAmountByItemId(2441) > 0 && isHealItem(2441)) //Small Doggebi Medicine [100]
			databaseItemId = GetDBItemIdByItemId(2441);
		else if (GetItemAmountByItemId(2442) > 0 && isHealItem(2442)) //Medium Doggebi Medicine [300]
			databaseItemId = GetDBItemIdByItemId(2442);
		else if (GetItemAmountByItemId(2443) > 0 && isHealItem(2443)) //Large Doggebi Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2443);
		else if (GetItemAmountByItemId(919) > 0 && isHealItem(919)) //HP Medicine 300 Normal
			databaseItemId = GetDBItemIdByItemId(919);
		else if (GetItemAmountByItemId(929) > 0 && isHealItem(929)) //HP Medicine 500
			databaseItemId = GetDBItemIdByItemId(929);
		else if (GetItemAmountByItemId(931) > 0 && isHealItem(931)) //HP Medicine 600
			databaseItemId = GetDBItemIdByItemId(931);
		else if (GetItemAmountByItemId(9290) > 0 && isHealItem(9290)) //HP Medicine 650
			databaseItemId = GetDBItemIdByItemId(9290);
		else if (GetItemAmountByItemId(9291) > 0 && isHealItem(9291)) //HP Medicine 700
			databaseItemId = GetDBItemIdByItemId(9291);
		else if (GetItemAmountByItemId(9292) > 0 && isHealItem(9292)) //HP Medicine 650 [750]
			databaseItemId = GetDBItemIdByItemId(9292);
		else if (GetItemAmountByItemId(9293) > 0 && isHealItem(9293)) //HP Medicine 700 [800]
			databaseItemId = GetDBItemIdByItemId(9293);
		else if (GetItemAmountByItemId(9294) > 0 && isHealItem(9294)) //HP Medicine 850
			databaseItemId = GetDBItemIdByItemId(9294);
		else if (GetItemAmountByItemId(9295) > 0 && isHealItem(9295)) //HP Medicine 900
			databaseItemId = GetDBItemIdByItemId(9295);
		else if (GetItemAmountByItemId(9296) > 0 && isHealItem(9296)) //HP Medicine 900 [950]
			databaseItemId = GetDBItemIdByItemId(9296);
	} else if (doHealthHeal/*HPNeeded >= 100*/) {
		//100 HP
		if (GetItemAmountByItemId(47) > 0 && isHealItem(47)) //Small Medicine [100]
			databaseItemId = GetDBItemIdByItemId(47);
		//300 HP
		else if (GetItemAmountByItemId(48) > 0 && isHealItem(48)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(48);
		else if (GetItemAmountByItemId(2046) > 0 && isHealItem(2046)) //Dragon Certificate[5Hour] -_-
			databaseItemId = GetDBItemIdByItemId(2046);
		else if (GetItemAmountByItemId(7506) > 0 && isHealItem(7506)) //[Event] Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(7506);
		else if (GetItemAmountByItemId(1564) > 0 && isHealItem(1564)) //MyungJoo suit Shorts of thief -_-
			databaseItemId = GetDBItemIdByItemId(1564);
		else if (GetItemAmountByItemId(4601) > 0 && isHealItem(4601)) //Medium Medicine [300]
			databaseItemId = GetDBItemIdByItemId(4601);
		else if (GetItemAmountByItemId(4048) > 0 && isHealItem(4048)) //Medium Medicine [300] (bounded)
			databaseItemId = GetDBItemIdByItemId(4048);
		else if (GetItemAmountByItemId(2221) > 0 && isHealItem(2221)) //Medium Medicine
			databaseItemId = GetDBItemIdByItemId(2221);
		//500 HP
		else if (GetItemAmountByItemId(2055) > 0 && isHealItem(2055)) //Large Medicine
			databaseItemId = GetDBItemIdByItemId(2055);
		else if (GetItemAmountByItemId(2932) > 0 && isHealItem(2932)) //Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2932);
		else if (GetItemAmountByItemId(4615) > 0 && isHealItem(4615)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(4615);
		else if (GetItemAmountByItemId(7507) > 0 && isHealItem(7507)) //[Event] Large Medicine [500]
			databaseItemId = GetDBItemIdByItemId(7507);
		else if (GetItemAmountByItemId(271) > 0 && isHealItem(271))
			databaseItemId = GetDBItemIdByItemId(271);
		else if (GetItemAmountByItemId(269) > 0 && isHealItem(269))
			databaseItemId = GetDBItemIdByItemId(269);
		//1500 HP
		else if (GetItemAmountByItemId(9319) > 0 && isHealItem(9319)) //Extra large Medicine [1500]
			databaseItemId = GetDBItemIdByItemId(9319);
		else if (GetItemAmountByItemId(2441) > 0 && isHealItem(2441)) //Small Doggebi Medicine
			databaseItemId = GetDBItemIdByItemId(2441);
		else if (GetItemAmountByItemId(2442) > 0 && isHealItem(2442)) //Medium Doggebi Medicine [300]
			databaseItemId = GetDBItemIdByItemId(2442);
		else if (GetItemAmountByItemId(2443) > 0 && isHealItem(2443)) //Large Doggebi Medicine [500]
			databaseItemId = GetDBItemIdByItemId(2443);
		else if (GetItemAmountByItemId(919) > 0 && isHealItem(919)) //HP Medicine 300 Normal
			databaseItemId = GetDBItemIdByItemId(919);
		else if (GetItemAmountByItemId(929) > 0 && isHealItem(929)) //HP Medicine 500
			databaseItemId = GetDBItemIdByItemId(929);
		else if (GetItemAmountByItemId(931) > 0 && isHealItem(931)) //HP Medicine 600
			databaseItemId = GetDBItemIdByItemId(931);
		else if (GetItemAmountByItemId(9290) > 0 && isHealItem(9290)) //HP Medicine 650
			databaseItemId = GetDBItemIdByItemId(9290);
		else if (GetItemAmountByItemId(9291) > 0 && isHealItem(9291)) //HP Medicine 700
			databaseItemId = GetDBItemIdByItemId(9291);
		else if (GetItemAmountByItemId(9292) > 0 && isHealItem(9292)) //HP Medicine 650 [750]
			databaseItemId = GetDBItemIdByItemId(9292);
		else if (GetItemAmountByItemId(9293) > 0 && isHealItem(9293)) //HP Medicine 700 [800]
			databaseItemId = GetDBItemIdByItemId(9293);
		else if (GetItemAmountByItemId(9294) > 0 && isHealItem(9294)) //HP Medicine 850
			databaseItemId = GetDBItemIdByItemId(9294);
		else if (GetItemAmountByItemId(9295) > 0 && isHealItem(9295)) //HP Medicine 900
			databaseItemId = GetDBItemIdByItemId(9295);
		else if (GetItemAmountByItemId(9296) > 0 && isHealItem(9296)) //HP Medicine 900 [950]
			databaseItemId = GetDBItemIdByItemId(9296);
	}

	if (databaseItemId != 0 && C2S_USE_ITEM_PACKETTYPE) {
#ifdef DEBUGMODE
		Log(false, _XOR_("Use item Packet Type: [%X]\n"), C2S_USE_ITEM_PACKETTYPE);
#endif
		UseItemPacket(C2S_USE_ITEM_PACKETTYPE, "d", databaseItemId);
		AddInfoMessage(255, _XOR_("[Healing][Heal needed: %d HP]"), HPNeeded);
	}
}

void CheckMana() {
	int MPNeeded = GetPlayerMaxMP() - GetPlayerMinMP();

	//MPneeded = 0
	if (MPNeeded <= 0)
		return;

	unsigned int databaseItemId = 0;

	bool doManaHeal = false;

	doManaHeal = GetPlayerMinMP() < (GetPlayerMaxMP() * dblManaHealPercentage);

	if (doManaHeal/*MPNeeded >= 500*/) {
		//500 MP
		if (GetItemAmountByItemId(2473) > 0 && isHealItem(2473)) //Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(2473);
		else if (GetItemAmountByItemId(3352) > 0 && isHealItem(3352)) //Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(3352);
		else if (GetItemAmountByItemId(7854) > 0 && isHealItem(7854)) //[VIP] Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(7854);
		//300 MP
		else if (GetItemAmountByItemId(1319) > 0 && isHealItem(1319))  //Medium Magic Potion
			databaseItemId = GetDBItemIdByItemId(1319);
		//100 MP
		else if (GetItemAmountByItemId(1318) > 0 && isHealItem(1318)) //Small Magic Potion
			databaseItemId = GetDBItemIdByItemId(1318);
		//300 MP
		else if (GetItemAmountByItemId(2306) > 0 && isHealItem(2306))
			databaseItemId = GetDBItemIdByItemId(2306);
		else if (GetItemAmountByItemId(982) > 0 && isHealItem(982))
			databaseItemId = GetDBItemIdByItemId(982);
		else if (GetItemAmountByItemId(2648) > 0 && isHealItem(2648)) //[Rare] Black Tortoise -_-
			databaseItemId = GetDBItemIdByItemId(2648);
		else if (GetItemAmountByItemId(1667) > 0 && isHealItem(1667)) //Talisman of Transmigration -_-
			databaseItemId = GetDBItemIdByItemId(1667);
		else if (GetItemAmountByItemId(270) > 0 && isHealItem(270))
			databaseItemId = GetDBItemIdByItemId(270);
		else if (GetItemAmountByItemId(268) > 0 && isHealItem(268))
			databaseItemId = GetDBItemIdByItemId(268);
		else if (GetItemAmountByItemId(928) > 0 && isHealItem(928)) //MP Medicine 300
			databaseItemId = GetDBItemIdByItemId(928);
		else if (GetItemAmountByItemId(930) > 0 && isHealItem(930)) //MP Medicine 550 (500)
			databaseItemId = GetDBItemIdByItemId(930);
		else if (GetItemAmountByItemId(932) > 0 && isHealItem(932)) //MP Medicine 600
			databaseItemId = GetDBItemIdByItemId(932);
		else if (GetItemAmountByItemId(9304) > 0 && isHealItem(9304)) //MP Medicine 650
			databaseItemId = GetDBItemIdByItemId(9304);
		else if (GetItemAmountByItemId(9298) > 0 && isHealItem(9298)) //MP Medicine 700
			databaseItemId = GetDBItemIdByItemId(9298);
		else if (GetItemAmountByItemId(9299) > 0 && isHealItem(9299)) //MP Medicine 750 (750)
			databaseItemId = GetDBItemIdByItemId(9299);
		else if (GetItemAmountByItemId(9300) > 0 && isHealItem(9300)) //MP Medicine 700 (800)
			databaseItemId = GetDBItemIdByItemId(9300);
		else if (GetItemAmountByItemId(9301) > 0 && isHealItem(9301)) //MP Medicine 850
			databaseItemId = GetDBItemIdByItemId(9301);
		else if (GetItemAmountByItemId(9302) > 0 && isHealItem(9302)) //MP Medicine 900
			databaseItemId = GetDBItemIdByItemId(9302);
		else if (GetItemAmountByItemId(9303) > 0 && isHealItem(9303)) //MP Medicine 950
			databaseItemId = GetDBItemIdByItemId(9303);
	}
	else if (doManaHeal/*MPNeeded >= 300*/) {
		//300 MP
		if (GetItemAmountByItemId(1319) > 0 && isHealItem(1319)) //Medium Magic Potion
			databaseItemId = GetDBItemIdByItemId(1319);
		//100 MP
		else if (GetItemAmountByItemId(1318) > 0 && isHealItem(1318)) //Small Magic Potion
			databaseItemId = GetDBItemIdByItemId(1318);
		//300 MP
		else if (GetItemAmountByItemId(2306) > 0 && isHealItem(2306))
			databaseItemId = GetDBItemIdByItemId(2306);
		else if (GetItemAmountByItemId(982) > 0 && isHealItem(982))
			databaseItemId = GetDBItemIdByItemId(982);
		else if (GetItemAmountByItemId(2648) > 0 && isHealItem(2648)) //[Rare] Black Tortoise -_-
			databaseItemId = GetDBItemIdByItemId(2648);
		else if (GetItemAmountByItemId(1667) > 0 && isHealItem(1667)) //Talisman of Transmigration -_-
			databaseItemId = GetDBItemIdByItemId(1667);
		else if (GetItemAmountByItemId(270) > 0 && isHealItem(270))
			databaseItemId = GetDBItemIdByItemId(270);
		else if (GetItemAmountByItemId(268) > 0 && isHealItem(268))
			databaseItemId = GetDBItemIdByItemId(268);
		//500 MP
		else if (GetItemAmountByItemId(2473) > 0 && isHealItem(2473)) //Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(2473);
		else if (GetItemAmountByItemId(3352) > 0 && isHealItem(3352)) //Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(3352);
		else if (GetItemAmountByItemId(7854) > 0 && isHealItem(7854)) //[VIP] Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(7854);
		else if (GetItemAmountByItemId(928) > 0 && isHealItem(928)) //MP Medicine 300
			databaseItemId = GetDBItemIdByItemId(928);
		else if (GetItemAmountByItemId(930) > 0 && isHealItem(930)) //MP Medicine 550 (500)
			databaseItemId = GetDBItemIdByItemId(930);
		else if (GetItemAmountByItemId(932) > 0 && isHealItem(932)) //MP Medicine 600
			databaseItemId = GetDBItemIdByItemId(932);
		else if (GetItemAmountByItemId(9304) > 0 && isHealItem(9304)) //MP Medicine 650
			databaseItemId = GetDBItemIdByItemId(9304);
		else if (GetItemAmountByItemId(9298) > 0 && isHealItem(9298)) //MP Medicine 700
			databaseItemId = GetDBItemIdByItemId(9298);
		else if (GetItemAmountByItemId(9299) > 0 && isHealItem(9299)) //MP Medicine 750 (750)
			databaseItemId = GetDBItemIdByItemId(9299);
		else if (GetItemAmountByItemId(9300) > 0 && isHealItem(9300)) //MP Medicine 700 (800)
			databaseItemId = GetDBItemIdByItemId(9300);
		else if (GetItemAmountByItemId(9301) > 0 && isHealItem(9301)) //MP Medicine 850
			databaseItemId = GetDBItemIdByItemId(9301);
		else if (GetItemAmountByItemId(9302) > 0 && isHealItem(9302)) //MP Medicine 900
			databaseItemId = GetDBItemIdByItemId(9302);
		else if (GetItemAmountByItemId(9303) > 0 && isHealItem(9303)) //MP Medicine 950
			databaseItemId = GetDBItemIdByItemId(9303);

	}
	else if (doManaHeal/*MPNeeded >= 100*/) {
		//100 MP
		if (GetItemAmountByItemId(1318) > 0 && isHealItem(1318)) //Small Magic Potion
			databaseItemId = GetDBItemIdByItemId(1318);
		//300 MP
		else if (GetItemAmountByItemId(1319) > 0 && isHealItem(1319))  //Medium Magic Potion
			databaseItemId = GetDBItemIdByItemId(1319);
		else if (GetItemAmountByItemId(2306) > 0 && isHealItem(2306))
			databaseItemId = GetDBItemIdByItemId(2306);
		else if (GetItemAmountByItemId(982) > 0 && isHealItem(982))
			databaseItemId = GetDBItemIdByItemId(982);
		else if (GetItemAmountByItemId(2648) > 0 && isHealItem(2648)) //[Rare] Black Tortoise -_-
			databaseItemId = GetDBItemIdByItemId(2648);
		else if (GetItemAmountByItemId(1667) > 0 && isHealItem(1667)) //Talisman of Transmigration -_-
			databaseItemId = GetDBItemIdByItemId(1667);
		else if (GetItemAmountByItemId(270) > 0 && isHealItem(270))
			databaseItemId = GetDBItemIdByItemId(270);
		//500 MP
		else if (GetItemAmountByItemId(2473) > 0 && isHealItem(2473)) //Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(2473);
		else if (GetItemAmountByItemId(3352) > 0 && isHealItem(3352)) //Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(3352);
		else if (GetItemAmountByItemId(7854) > 0 && isHealItem(7854)) //[VIP] Medium Magic Potion [500]
			databaseItemId = GetDBItemIdByItemId(7854);
		else if (GetItemAmountByItemId(928) > 0 && isHealItem(928)) //MP Medicine 300
			databaseItemId = GetDBItemIdByItemId(928);
		else if (GetItemAmountByItemId(930) > 0 && isHealItem(930)) //MP Medicine 550 (500)
			databaseItemId = GetDBItemIdByItemId(930);
		else if (GetItemAmountByItemId(932) > 0 && isHealItem(932)) //MP Medicine 600
			databaseItemId = GetDBItemIdByItemId(932);
		else if (GetItemAmountByItemId(9304) > 0 && isHealItem(9304)) //MP Medicine 650
			databaseItemId = GetDBItemIdByItemId(9304);
		else if (GetItemAmountByItemId(9298) > 0 && isHealItem(9298)) //MP Medicine 700
			databaseItemId = GetDBItemIdByItemId(9298);
		else if (GetItemAmountByItemId(9299) > 0 && isHealItem(9299)) //MP Medicine 750 (750)
			databaseItemId = GetDBItemIdByItemId(9299);
		else if (GetItemAmountByItemId(9300) > 0 && isHealItem(9300)) //MP Medicine 700 (800)
			databaseItemId = GetDBItemIdByItemId(9300);
		else if (GetItemAmountByItemId(9301) > 0 && isHealItem(9301)) //MP Medicine 850
			databaseItemId = GetDBItemIdByItemId(9301);
		else if (GetItemAmountByItemId(9302) > 0 && isHealItem(9302)) //MP Medicine 900
			databaseItemId = GetDBItemIdByItemId(9302);
		else if (GetItemAmountByItemId(9303) > 0 && isHealItem(9303)) //MP Medicine 950
			databaseItemId = GetDBItemIdByItemId(9303);
	}

	if (databaseItemId != 0 && C2S_USE_ITEM_PACKETTYPE) {
#ifdef DEBUGMODE
		Log(false, _XOR_("Use item Packet Type: [%X]\n"), C2S_USE_ITEM_PACKETTYPE);
#endif
		UseItemPacket(C2S_USE_ITEM_PACKETTYPE, "d", databaseItemId);
		AddInfoMessage(16711680, _XOR_("[Mana Healing][Mana needed: %d MP]"), MPNeeded);
	}
}

void AFKCheck(const char* message)
{
	DWORD TickCount; // rax
	char* v2; // [esp+4h] [ebp-2C8h]
	int v4; // [esp+20h] [ebp-2ACh] BYREF
	char v5[4]; // [esp+24h] [ebp-2A8h] BYREF
	int v6; // [esp+28h] [ebp-2A4h]
	char* Str; // [esp+2Ch] [ebp-2A0h]
	DWORD v8; // [esp+30h] [ebp-29Ch]
	unsigned int v9; // [esp+38h] [ebp-294h]
	char v10[4]; // [esp+3Ch] [ebp-290h]
	char v11[2]; // [esp+40h] [ebp-28Ch] BYREF
	char v12{}; // [esp+47h] [ebp-285h] BYREF
	char Destination[512]; // [esp+48h] [ebp-284h] BYREF
	char Buffer[128]; // [esp+248h] [ebp-84h] BYREF
	int seconds = 0;

	if (message)
	{
		if (*message)
		{
			*(WORD*)v11 = 0;
			memset(Destination, 0, sizeof(Destination));
			v9 = 0;
			strcpy_s(Destination, sizeof(Destination), ltrim(message).c_str());

			if (strnlen(Destination, sizeof(Destination)) > 1)
			{
				Str = (char*)Real_strstr(Destination, _XOR_("[AFK Check]"));
				if (Str)
				{
					v2 = Real_strstr(Str, _XOR_("Press "));

					if (Real_strstr(Str, _XOR_("Answer "))
						&& sscanf_s(Str, _XOR_("[AFK Check] Answer [%d %c %d] within [%d] second(s) to continue..."), &v4, &v12, sizeof(v12), &v5, &seconds) >= 4)
					{
						*(DWORD*)v10 = 0;
						v6 = v12 - '*';
						switch (v12)
						{
						case '*':
							*(DWORD*)v10 = v4 * *(DWORD*)v5;
							break;
						case '+':
							*(DWORD*)v10 = v4 + *(DWORD*)v5;
							break;
						case '-':
							*(DWORD*)v10 = *(DWORD*)v5 - v4;
							break;
						case '/':
							*(DWORD*)v10 = *(DWORD*)v5 / v4;
							break;
						default:
							break;
						}
						memset(Buffer, 0, sizeof(Buffer));
						sprintf_s(Buffer, "%d", *(DWORD*)v10);
						TickCount = GetTickCount();

						// First time seeing AFK message
						if (!g_AfkPending)
						{
							g_AfkDetectedAt = TickCount;
							g_AfkPending = true;
						}

						// After 5 seconds → press
						if (g_AfkPending && TickCount - g_AfkDetectedAt >= 5000)
						{
							//snprintf(afkCommand, sizeof(afkCommand), "%s", Buffer);
							sub_10003BA0(Buffer);
							AddInfoMessage(15073034, _XOR_("[AFK Check] Answer[%s]"), Buffer);
							g_AfkPending = false; // prevent repeat
						}
					}

					if (v2 &&
						sscanf_s(
							Destination,
							_XOR_("[AFK Check] Press [%1c] within [%d] second(s) to continue..."),
							v11,
							_countof(v11),
							&seconds) >= 2)
					{
						DWORD TickCount = GetTickCount();

						// First time seeing AFK message
						if (!g_AfkPending)
						{
							g_AfkDetectedAt = TickCount;
							g_AfkPending = true;
						}

						// After 5 seconds → press
						if (g_AfkPending && TickCount - g_AfkDetectedAt >= 5000)
						{
							snprintf(afkCommand, sizeof(afkCommand), "%c", v11[0]);
							//sub_10003BA0(v11);
							//AddInfoMessage(15073034, _XOR_("[AFK Check] Answer[%s] v1"), v11);
							g_AfkPending = false; // prevent repeat
						}
					}
				}
			}
		}
	}
}

void __fastcall AFKCheck2(int a1, int edx, char* Str, char* Source)
{
	char* Buffer; // [esp+18h] [ebp-55Ch]
	unsigned int v12; // [esp+1Ch] [ebp-558h] BYREF
	char v16[512]; // [esp+30h] [ebp-544h] BYREF
	char Destination[512]; // [esp+230h] [ebp-344h] BYREF
	char v18[256]; // [esp+430h] [ebp-144h] BYREF
	char v19[64]; // [esp+530h] [ebp-44h] BYREF

	memset(v16, 0, sizeof(v16));
	memset(Destination, 0, sizeof(Destination));
	v12 = 0;
	if (Source && *Source)
		strcpy_s(Destination, sizeof(Destination), ltrim(Source).c_str());
	CHyperView_SetText(a1, Str, Source);

	if (Real_strstr(Str, _XOR_("name"))) {
		if (KWindowCollector_Find && KHyperView_FindElement && CHyperView_SetText)
		{
			int windowPointer = KWindowCollector_Find(_XOR_("antiafk"));
			if (windowPointer) {
				int inputPointer = KHyperView_FindElement(windowPointer, _XOR_("captcha"));
				int attempts = 10;
				while (attempts-- > 0) {
					inputPointer = KHyperView_FindElement(windowPointer, _XOR_("captcha"));
					if (inputPointer) {
						CHyperView_SetText(windowPointer, _XOR_("captcha"), Destination);
						SendLeftClick(446, 116); //Click Confirm button.
					}
					Sleep(2000);
				}
			}
		}
	}

	if (Real_strstr(Str, _XOR_("title")))
	{
		if (Destination)
		{
			if (strnlen(Destination, sizeof(Destination)) > 1)
			{
				if (!bDropNoticeOff && dropNames.size() > 0)
				{
					for (const auto& drop : dropNames) {
						Buffer = Real_strstr(Destination, drop.c_str());
						if (Buffer)
						{
							memset(v18, 0, sizeof(v18));
							memset(v19, 0, sizeof(v19));
							//v6 = (char*)sub_10004EE0(&unk_1004E60C);
							if (sscanf_s(Buffer, _XOR_("%s got %s"), v19, sizeof(v19), v18, sizeof(v18)) >= 2)
								AddChattingMessage(0x2Au, 43520, _XOR_(" [Drop] [Notice] %s got %s."), v19, v18);
						}
					}
				}
				if (Real_strstr(Destination, _XOR_("[AFK Check]")))
				{
					int count = sscanf_s(
						Destination,
						_XOR_("[AFK Check] Press [%c] within [%d] second(s) to continue..."),
						v16,
						sizeof(v16),
						&v12);

					if (count >= 1)
					{
						DWORD TickCount = GetTickCount();

						// First time seeing AFK message
						if (!g_AfkPending)
						{
							g_AfkDetectedAt = TickCount;
							g_AfkPending = true;
						}

						// Wait 5 seconds before filling afkCommand
						if (TickCount - g_AfkDetectedAt >= 5000)
						{
							//sub_10003BA0(v16);
							snprintf(afkCommand, sizeof(afkCommand), "%s", v16);
							//AddInfoMessage(15073034, _XOR_("[AFK Check] Answer[%s]"), v16);
							g_AfkPending = false; // done
						}
					}
				}
			}
		}
	}
}

void __fastcall AFKCheckHook(void* thisPtr, void* edx, const char* message)
{
	CControlEx_CProgress_SetTip((DWORD)thisPtr, (DWORD)message); //this is std::string
	AFKCheck(message);
}

void __cdecl MainKeyHotKeysHook(int hotKey)
{
	int KeyPicked; // [esp+28h] [ebp-88h]
	char Buffer[128]; // [esp+2Ch] [ebp-84h] BYREF
	int v11;
	int Id; // eax
	const char* Name; // eax
	int Level; // [esp+18h] [ebp-DCh]
	int Speed; // [esp+20h] [ebp-D4h]
	float Distance; // [esp+24h] [ebp-D0h]
	int HPMin; // [esp+34h] [ebp-C0h]
	int HPMax; // [esp+4Ch] [ebp-A8h]
	int Character; // [esp+64h] [ebp-90h]
	int master;
	DWORD target;

	if (!hasSubscription) {
		memset(Buffer, 0, sizeof(Buffer));
#ifdef OFFICAL
		sprintf_s(Buffer, _XOR_("Bot disabled, Please Pay 25$ to PayPal: Sales@HighGamer.com"));
#endif
#ifdef OFFICAL_NOT
		sprintf_s(Buffer, _XOR_("Bot disabled — A new ultra-private launch is live. To regain access, DM @Private_Bot on Discord immediately."));
#endif
		AddInfoMessage(0xE5FF0A, Buffer);
		HotKeysHook(hotKey);
		return;
	}

	switch (hotKey)
	{
	case VK_F1:
		KeyPicked = 1;
		break;
	case VK_F2:
		KeyPicked = 2;
		break;
	case VK_F3:
		KeyPicked = 3;
		break;
	case VK_F4:
		KeyPicked = 4;
		break;
	case VK_F5:
		KeyPicked = 5;
		break;
	case VK_F6:
		KeyPicked = 6;
		break;
	case VK_F7:
		KeyPicked = 7;
		break;
	case VK_F8:
		KeyPicked = 8;
		break;
	case VK_F9:
		KeyPicked = 9;
		break;
	case VK_DELETE: //Delete key
		KeyPicked = 10;
		break;
	case VK_F11:
		KeyPicked = 11;
		break;
	case VK_F12:
		KeyPicked = 16;
		break;
	case VK_PRIOR: //Page Up
		KeyPicked = 12;
		break;
	case VK_NEXT: //Page Down
		KeyPicked = 13;
		break;
	case VK_PAUSE: //Pause break key for speed hack
		KeyPicked = 14;
		break;
	case VK_SCROLL: //Scroll Lock key for 1 hit hack.
		KeyPicked = 15;
		break;
	default:
		HotKeysHook(hotKey);
		return;
	}

	memset(Buffer, 0, sizeof(Buffer));
	switch (KeyPicked)
	{
	case 1:
		LoadConfig();
		LoadAllSkillsAndBuffs();
		sprintf_s(Buffer, _XOR_("Config reloaded."));
		break;
	case 2:
		bAttackHackToggle = bAttackHackToggle == 0;
		AttackWithSkill();

		if (bAttackHackToggle)
			sprintf_s(Buffer, _XOR_("[Attack Hack] %s "), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[Attack Hack] %s "), _XOR_("Off"));

		break;
	case 14:
		master = *(DWORD*)CGame_Character_m_Master;
		if (master) {
			if (!speedHackOn)
				myOldSpeed = GetSpeed(master);
			
			if (!speedHackOn) {
				SetSpeed(master, 78);
				speedHackOn = TRUE;
			}
			else if (speedHackOn) {
				SetSpeed(master, myOldSpeed);
				speedHackOn = FALSE;
			}
		}
		if (speedHackOn)
			sprintf_s(Buffer, _XOR_("[Speed Hack] %s "), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[Speed Hack] %s "), _XOR_("Off"));
		break;
	case 15:
		bAutoNormalAttackSpam = bAutoNormalAttackSpam == 0;
		SpamNormalAttacks();

		if (bAutoNormalAttackSpam)
			sprintf_s(Buffer, _XOR_("[1 Hit Hack] %s "), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[1 Hit Hack] %s "), _XOR_("Off"));
		break;
	case 3:
	case 12:
		bAutoTarget = bAutoTarget == 0;
		*(BYTE*)KSetting_op_m_nParty_Refusal = bAutoTarget == 0;
		*(BYTE*)KSetting_op_m_nTrade_Refusal = bAutoTarget == 0;
		*(BYTE*)KSetting_op_m_nPVP_Refusal = bAutoTarget == 0;

		if (bAutoTarget)
		{
			ClearTarget();
			KWindowCollector_CloseReservation(_XOR_("hell_time"));
			if(isGameCurel)
				v11 = KWindowCollectorCurel_Load(_XOR_("hell_time"), 0, 0, 0, 0);
			else
				v11 = KWindowCollector_Load(_XOR_("hell_time"), 0, 0, 0, 0, 0);
			if (v11)
			{
				if(HellRelated) HellRelated(v11, 1);
				KGameSys_SetHellTime(dwShutdownTime, 0);
				KGameSys_RefreshHellTime(v11);
			}

			ShutdownKalTimer = (1000 * dwShutdownTime) + GetTickCount();
			AddInfoMessage(15073034, _XOR_("Client will be closed in %d seconds."), dwShutdownTime);

			StartBotX = getXServer(*(DWORD*)CGame_Character_m_Master);
			StartBotY = getYServer(*(DWORD*)CGame_Character_m_Master);
			StartBotScreenCoordsX = getCharCurrentXPosition(*(DWORD*)CGame_Character_m_Master);
			StartBotScreenCoordsY = getCharCurrentYPosition(*(DWORD*)CGame_Character_m_Master);
			StartBotScreenCoordsZ = getCharCurrentZPosition(*(DWORD*)CGame_Character_m_Master);
		}
		else
		{
			if (ShutdownKalTimer)
				KWindowCollector_CloseReservation(_XOR_("hell_time"));
			ShutdownKalTimer = 0;

			StartBotScreenCoordsX = 0.0f;
			StartBotScreenCoordsY = 0.0f;
			StartBotScreenCoordsZ = 0.0f;
		}
		if (bAutoTarget)
			sprintf_s(Buffer, _XOR_("[AutoTarget] %s "), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[AutoTarget] %s "), _XOR_("Off"));
		break;
	case 4:
		AddInfoMessage(
			15073034,
			_XOR_("[SendSkill] Pre[%d] Cast[%d] Skill[%d] Combo[%d %d]"),
			PreSkill(),
			*(unsigned __int8*)CGame_Character_m_bSkillCast,
			Skill(),
			*(unsigned __int8*)CGame_Character_m_bComboSkill,
			*(unsigned __int8*)CGame_Character_m_byUseComboSkill );
		break;
	case 5:
		bTeleportBlock = bTeleportBlock == 0;
		if (bTeleportBlock)
			sprintf_s(Buffer, _XOR_("Teleport_Block: %s"), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("Teleport_Block: %s"), _XOR_("Off"));
		break;
	case 6:
		bHideObjects = bHideObjects == 0;
		if (bHideObjects)
			sprintf_s(Buffer, _XOR_("[Hide_Objects]: %s"), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[Hide_Objects]: %s"), _XOR_("Off"));
		break;
	case 7:
		bMobCollisions = bMobCollisions == 0;
		if (bMobCollisions)
			sprintf_s(Buffer, _XOR_("[Mob_Collisions]: %s"), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[Mob_Collisions]: %s"), _XOR_("Off"));
		break;
	case 8:
		bEnablePlayersAppear = bEnablePlayersAppear == 0;
		if (bEnablePlayersAppear)
			sprintf_s(Buffer, _XOR_("[PlayerAppear] %s"), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[PlayerAppear] %s"), _XOR_("Off"));
		break;
	case 16:
		bIsWoodenBoxBot = bIsWoodenBoxBot == 0;
		if (bIsWoodenBoxBot)
			sprintf_s(Buffer, _XOR_("[Wooden Box] %s"), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[Wooden Box] %s"), _XOR_("Off"));
		break;
	case 9:
		*(DWORD*)bSetFrame = *(DWORD*)bSetFrame == 0;
		if (*(DWORD*)bSetFrame)
			sprintf_s(Buffer, _XOR_("[SetFrame] %s"), _XOR_("On"));
		else
			sprintf_s(Buffer, _XOR_("[SetFrame] %s"), _XOR_("Off"));
		break;
	case 10:
		bAutoPimp = bAutoPimp == 0;
		if (bAutoPimp) {
			donePolish = false;
			donePimping = false;
			sprintf_s(Buffer, _XOR_("[Auto Pimp] %s"), _XOR_("On"));
			AddInfoMessage(255, _XOR_("Please drop your weapon or armor to use auto pimp. While this is spamming."));
		}
		else {
			sprintf_s(Buffer, _XOR_("[Auto Pimp] %s"), _XOR_("Off"));
		}
		break;
	case 11:
		AddInfoMessage(0xE5FF0A, _XOR_("[Players Around]"));
		GetInformationAboutEntities(CK_PLAYER);

		master = *(DWORD*)CGame_Character_m_Master;
		target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);

		if (target && target != 0xFFFFFFFF)
		{
			Id = GetId(target);
			Character = CGame_Character_FindCharacter(Id, 0);
			if (Character)
			{
				Distance = DistanceBetweenEntity(master, Character);
				Level = GetLevel(Character);
				HPMin = GetMinHP(Character);
				HPMax = GetMaxHP(Character);
				if (HPMax)
				{
					Speed = GetSpeed(Character);
					Name = (const char*)GetName(Character);
					sprintf_s(
						Buffer,
						_XOR_("[%s] Lv.%d HP(%d/%d)[%d%%] Speed(%d) Distance[%.2f]"),
						Name,
						Level,
						HPMin,
						HPMax,
						100 * HPMin / HPMax,
						Speed,
						Distance);
				}
			}
		}
		break;
	case 13:
		GetItemsInformation();
		break;
	}
	if (strlen(Buffer) > 0)
		AddInfoMessage(0xE5FF0A, Buffer);
}

void __cdecl KeyPress(int charValue)
{
	//Find offset @ CD3DApplication::Create()

	if (!KalOnlineHWND) {
		if (isGameTheHyperNetwork || isGameOldEngine || isGameTiMo || isGameCurel || isGameBango)
			KalOnlineHWND = *(HWND*)(*(DWORD*)CMyD3DApplication_g_pMyD3DApp + 224); //Checked good for timo and xea and bango
	}

	if (KalOnlineHWND != FindProcessWindow())
		KalOnlineHWND = FindProcessWindow();

	if (KalOnlineHWND)
	{
		if (dwAfkCheckType)
		{
			if (dwAfkCheckType == 1 && charValue >= 'A' && charValue <= 'z')
				charValue = tolower(charValue);
		}
		else if (charValue >= 'a' && charValue <= 'z')
		{
			charValue = toupper(charValue);
		}

		
		PressKey(KalOnlineHWND, charValue);

		/*SendMessageA(KalOnlineHWND, WM_MOUSEWHEEL, 0, 0x1F401F4);
		SendMessageA(KalOnlineHWND, WM_CHAR, charValue, 0x101);
		*/
		/*
		SendMessageA(KalOnlineHWND, WM_KEYDOWN, charValue, 0);
		SendMessageA(KalOnlineHWND, WM_CHAR, charValue, 0);
		SendMessageA(KalOnlineHWND, WM_KEYUP, charValue, 0);

		SendMapKey(toupper(charValue));
		SendLetter(charValue);

		int x = 1;
		int y = 1;
		SendMessageA(KalOnlineHWND, WM_MBUTTONDOWN, 0, MAKELPARAM(x, y));
		SendMessageA(KalOnlineHWND, WM_MBUTTONUP, 0, MAKELPARAM(x, y)); // usually needed too
		*/
		/*
		SendMessageA(KalOnlineHWND, WM_MOUSEWHEEL, 0, 0x1F401F4);

		SendMessageA(KalOnlineHWND, WM_KEYDOWN, toupper(charValue), 0x00170001);
		SendMessageA(KalOnlineHWND, WM_CHAR, charValue, 0x00170001);
		SendMessageA(KalOnlineHWND, WM_KEYUP, toupper(charValue), 0xC0170001);
		*/
	}
}

void AFKCheckPressed()
{
	DWORD TickCount; // [esp+0h] [ebp-10h]

	TickCount = GetTickCount();
	if (AFKCheckPressTimer < TickCount)
	{
		AFKCheckPressTimer = TickCount + 5000;

		int sizeOfAfkMessage = strlen(afkCommand);
		std::string joined;

		for (int i = 0; i < sizeOfAfkMessage; ++i) {
			//Control_CContext_SetFocus(0);
			KeyPress(afkCommand[i]);
			joined += afkCommand[i];
		}
		if(sizeOfAfkMessage >= 1)
			AddInfoMessage(15073034, _XOR_("[AFK Check] Button pressed: [%s]"), joined.c_str());
		memset(afkCommand, 0, sizeof(afkCommand));
	}
}

void TwiceAsFastGetTickCount()
{
	DWORD TickCount; // rax
	DWORD IsMoving = 0;

	if (isInitialized)
	{
		TickCount = GetTickCount();

		if (TickCount >= MainLoopTimer)
		{
			MainLoopTimer = TickCount + 20;

			if (strnlen(afkCommand, 512) && KGameSys_InGamePlay())
				AFKCheckPressed();
			if (ShutdownKalTimer && TickCount > ShutdownKalTimer)
				ExitProcess(0);

			if (bStopTimeOnLastPoint && TickCount > StopTimeOnLastPointTimer)
				bStopTimeOnLastPoint = 0;

			IsMoving = ProcessMovement();
			if (!IsMoving)
			{
				IsMoving = 0;
			}
			else
			{
				IsMoving = 1;
				ClearTarget();
				/*
				if (KGameSys_InGamePlay() && *(DWORD*)CGame_Character_m_Target_Clicked)
				{
					*(DWORD*)CGame_Character_m_Target_Clicked = (isGameBango ? 0xFFFFFFFF : 0);
					KGameSys_SelUID(-1, -1, -1);
					*(DWORD*)CGame_Character_m_Target_Clicked = (isGameBango ? 0xFFFFFFFF : 0);
				}*/
			}

			if (KGameSys_InGamePlay()) {
				//Auto use item for health
				if ((ManaUseEveryThree++ % 3) != 0 && TickCount > HealingTimer)
				{
					CheckHealing();
					HealingTimer = TickCount + 600;
				}
				//Auto use item for mana
				if ((ManaUseEveryThree++ % 3) == 0 && TickCount > ManaTimer)
				{
					CheckMana();
					ManaTimer = TickCount + 600;
				}
				//Auto use Items
				if (TickCount > UseItemsTimer) {
					AutoUseItems();
					UseItemsTimer = TickCount + 600;
				}
				//Auto Pimp item.
				if (bAutoPimp && TickCount > AutoPimpTimer) {
					AutoPimpItem();
					AutoPimpTimer = TickCount + 600;
				}

				if (bUseRebirthOnDeath && TickCount > RebirthTimer && GetPlayerMinHP() == 0) {
					DWORD databaseItemId = GetDBItemIdByItemId(482); //High-Grade Scroll of Rebirth
					if(databaseItemId == 0)
						databaseItemId = GetDBItemIdByItemId(483); //Scroll of Rebirth
					if (databaseItemId == 0)
						databaseItemId = GetDBItemIdByItemId(499); //NULL [High-Grade Scroll of Rebirth]
					if (databaseItemId == 0)
						databaseItemId = GetDBItemIdByItemId(500); //NULL [Scroll of Rebirth]

					if (databaseItemId != 0 && C2S_USE_ITEM_PACKETTYPE) {
#ifdef DEBUGMODE
						Log(false, _XOR_("Use item Packet Type: [%X]\n"), C2S_USE_ITEM_PACKETTYPE);
#endif
						UseItemPacket(C2S_USE_ITEM_PACKETTYPE, _XOR_("d"), databaseItemId);
					}
					RebirthTimer = TickCount + 5000;
				}

				if (bTeleportSystemOn && TickCount > UseTeleportSystemTimer) {
					int x, y, z;
					sscanf(TeleportPosition, _XOR_("%d,%d,%d"), &x, &y, &z);
					if (x == 0 || y == 0 || z == 0)
					{
						AddInfoMessage(15073034, _XOR_("[Teleport] %s "), _XOR_("Invalid coordinates. Use x,y,z"));
					} else {
						GotoPosition(x, y, z);
						AddInfoMessage(15073034, _XOR_("[Teleport to area] %s "), _XOR_("Done"));
					}

					UseTeleportSystemTimer = TickCount + dwTeleportAutoTimer;
				}
			} else {
				//get my Player's character name.
				bGetMyPlayerName = true;
			}

			//Beheader
			if (((bBehead && !bBeheadWithPacket) || bBeheadWithPacket) && TickCount > IdleeTimeAfterTargetKneeTimer) {
				if (bBeheadWithPacket) {
					if (!beheadMonsters.empty() && !isUsingPreSkillAnimation) {
						DWORD beheadMonsterId = beheadMonsters.front().first;
						DWORD readyBeheadLastDelay = beheadMonsters.front().second;

						if ((TickCount - readyBeheadLastDelay) >= dwReadyBeheadDelay && (TickCount - BeheadDelayTimer) >= dwBeheadDelay) {
							DWORD target = CGame_Character_FindCharacter(beheadMonsterId, 0);

							DWORD player = *(DWORD*)CGame_Character_m_Master;
							DWORD myX = getXServer(player);
							DWORD myY = getYServer(player);
							DWORD targetX = getXServer(target);
							DWORD targetY = getYServer(target);
							int distance = Distance(myX, targetX, myY, targetY);

							if (distance < dwBeheadDistance) {
								if (SetMonsterTargetId && target > 0) {
									ClearTarget();
									SetMonsterTargetId(target);
								}
								SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), 1, 1, beheadMonsterId);
								bBehead = false;
							}

							// Remove from behead list by monsterId
							beheadMonsters.erase(
								std::remove_if(beheadMonsters.begin(), beheadMonsters.end(),
									[beheadMonsterId](const std::pair<DWORD, DWORD>& entry) {
										return entry.first == beheadMonsterId;
									}),
								beheadMonsters.end());

							BeheadDelayTimer = TickCount;
						}
					}
				} else {
					if (!isGameBango) {
						int target = CGame_Character_FindCharacter(GetId(*(DWORD*)CGame_Character_m_Target_Clicked), 0);
						if (SetMonsterTargetId && target > 0) {
							ClearTarget();
							SetMonsterTargetId(target);
						}
					}
					Send_Skill(1, false); //Behead
					bBehead = false;
				}
			}

			//Item pickup
			if (bItemPick && TickCount > IdleeTimeAfterTargetsDeathTimer) {
				Send_Item(64);
				bItemPick = false;
			}

			//Attack spammer for 1 hit hack.
			if (bAutoNormalAttackSpam && TickCount > AttackSpamTimer) {
				SpamNormalAttacks();
				AttackSpamTimer = TickCount + dwAttackSpamDelay;
			}

			if (bAttackHackToggle && TickCount > AttackHackTimer) {
				AttackWithSkill();
				AttackHackTimer = TickCount + dwAttackHackDelay;
			}

			if (bAutoTarget)
			{
				AutoRebuff();
				if (bAttackHack && (bAttackWhileLuring || (bStopTimeOnLastPoint && TickCount < StopTimeOnLastPointTimer) || !IsMoving)) {
					AttackWithSkill();
				}

				if (TickCount > SpinSlashMaxChargeTimer && (bAttackWhileLuring || (bStopTimeOnLastPoint && TickCount < StopTimeOnLastPointTimer) || !IsMoving)) {
					AutoChargeSpinSlash();
					SpinSlashMaxChargeTimer = TickCount + 1000;  // set next tick delay
				}
				if (bSpinSlashMode == 1 && (bAttackWhileLuring || (bStopTimeOnLastPoint && TickCount < StopTimeOnLastPointTimer) || !IsMoving))
				{
					DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
					if (isValidEntity(target))
						DoSpinSlashSkill(38, GetId(target)); //Spin Slash
					else
						DoSpinSlashSkill(38, 0); //Spin Slash
				}
				else if (bSpinSlashMode == 2 && (bAttackWhileLuring || (bStopTimeOnLastPoint && TickCount < StopTimeOnLastPointTimer) || !IsMoving))
				{
					if (DelayUseOnLastPointTimer)
					{
						if (TickCount > DelayUseOnLastPointTimer)
						{
							DelayUseOnLastPointTimer = 0;
							DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
							if (isValidEntity(target))
								DoSpinSlashSkill(38, GetId(target)); //Spin Slash
							else
								DoSpinSlashSkill(38, 0); //Spin Slash
						}
					}
				}

				if ((!isStopMovementSkill
					&& IdleeTimeAfterTargetKneeTimer < TickCount
					&& IdleeTimeAfterTargetsDeathTimer < TickCount
					&& !bBehead
					&& (bAttackWhileLuring || (bStopTimeOnLastPoint && TickCount < StopTimeOnLastPointTimer)))
					||
					(!isStopMovementSkill
					&& IdleeTimeAfterTargetKneeTimer < TickCount
					&& IdleeTimeAfterTargetsDeathTimer < TickCount
					&& !bBehead
					&& !IsMoving))
				{
					if (dwResetTargetIfNoDamageFor
						&& TickCount >= ResetTargetIfNoDamageForStartTimer
						&& (TickCount - ResetTargetIfNoDamageForStartTimer) > dwResetTargetIfNoDamageFor
						&& (isGameBango ? *(DWORD*)CGame_Character_m_Target_Clicked != 0xFFFFFFFF : *(DWORD*)CGame_Character_m_Target_Clicked))
					{
						ClearTarget();
					}

					if (dwLeftClickTime)
					{
						if (TickCount > LeftClickTimer)
						{
							DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
							if ((isGameBango ? *(DWORD*)CGame_Character_m_Target_Clicked != 0xFFFFFFFF : *(DWORD*)CGame_Character_m_Target_Clicked))
							{
								if (isValidEntity(target))
								{
									LeftClickTimer = TickCount + dwLeftClickTime;
									Vector3 vPick = { getCharCurrentXPosition(target), getCharCurrentZPosition(target), getCharCurrentYPosition(target) };
									if(m_JobNo(*(DWORD*)CGame_Character_m_Master) == PC_MAGE && GetPlayerMinMP() > 100)
										KGameSysOnRButtonDown(target, vPick, 0);
									else
										KGameSysOnLButtonDown(target, vPick, 0);
								}
							}
						}
					}

					if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)) &&
							TickCount >= AttackMonsterTimer &&
							doActionToClosestTarget())
					{
							AttackMonsterTimer = TickCount + 500;
							ResetTargetIfNoDamageForStartTimer = TickCount + dwResetTargetIfNoDamageFor;
							LeftClickTimer = TickCount + dwLeftClickTime;
					}
				}
			}

			KWindowCollector_CloseTop();
		}
	}
}

int __stdcall resetAnimation(int a1)
{
	int v2; // [esp+4h] [ebp-8h]
	int v3; // [esp+8h] [ebp-4h]

	if (isGameTheHyperNetwork || isGameTiMo || isGameCurel) {
		//Search for "davi_ef121" and also CBaseProjectile::FrameMove to find it.
		v3 = *(DWORD*)CGame_Character_m_Master;
		v2 = (*(int(__thiscall**)(DWORD, int, DWORD))(**(DWORD**)CGame_Character_m_Master + 136))(
			*(DWORD*)CGame_Character_m_Master,
			a1,
			0);  //good for timo and xea too
		if ((*(unsigned __int8(__thiscall**)(int))(*(DWORD*)v3 + 232))(v3) && !v2) //good for timo and xea
			(*(void(__thiscall**)(int, DWORD, int, int))(*(DWORD*)v3 + 140))(v3, 0, 4, 1); //pTarget->ModelChange() //good for timo and xea
		else
			(*(void(__thiscall**)(int, int, int, DWORD))(*(DWORD*)v3 + 140))(v3, v2, 1, 0); //pTarget->ModelChange()
	}
	else if (isGameOldEngine) {
		//Search for "davi_ef121" and also CBaseProjectile::FrameMove to find it.
		v3 = *(DWORD*)CGame_Character_m_Master;
		v2 = (*(int(__thiscall**)(DWORD, int, DWORD))(**(DWORD**)CGame_Character_m_Master + 136))(
			*(DWORD*)CGame_Character_m_Master,
			a1,
			0);  //good for timo and xea too
		if ((*(unsigned __int8(__thiscall**)(int))(*(DWORD*)v3 + 212))(v3) && !v2) //good for timo and xea
			(*(void(__thiscall**)(int, DWORD, int, int))(*(DWORD*)v3 + 132))(v3, 0, 4, 1); //pTarget->ModelChange() //good for timo and xea
		else
			(*(void(__thiscall**)(int, int, int, DWORD))(*(DWORD*)v3 + 132))(v3, v2, 1, 0); //pTarget->ModelChange()
	}
	else if (isGameBango) {
		//Search for "davi_ef121" and also CBaseProjectile::FrameMove to find it.
		v3 = *(DWORD*)CGame_Character_m_Master;
		/*v2 = (*(int(__thiscall**)(DWORD, int, DWORD))(**(DWORD**)CGame_Character_m_Master + 136))(
			*(DWORD*)CGame_Character_m_Master,
			a1,
			0);*/  //good for bango
		//if ((*(unsigned __int8(__thiscall**)(int))(*(DWORD*)v3 + 232))(v3) && !v2) //good for timo and xea
			(*(void(__thiscall**)(int, DWORD, int, int))(*(DWORD*)v3 + 132))(v3, 0, 4, 1); //pTarget->ModelChange() //good for timo and xea
		//else
		//	(*(void(__thiscall**)(int, int, int, DWORD))(*(DWORD*)v3 + 132))(v3, v2, 1, 0); //pTarget->ModelChange()
	}

	return 0;
}

int __cdecl doAction(int target, int mode)
{
	switch (mode)
	{
	case 1: //left click
	{
		Vector3 vPick = { getCharCurrentXPosition(target), getCharCurrentZPosition(target), getCharCurrentYPosition(target) };
		KGameSysOnLButtonDown(target, vPick, 0);
	}
		break;
	case 2: //right click
	{
		Vector3 vPick = { getCharCurrentXPosition(target), getCharCurrentZPosition(target), getCharCurrentYPosition(target) };
		KGameSysOnRButtonDown(target, vPick, 0);
	}
		break;
	case 3: //left click Shift
	{
		Vector3 vPick = { getCharCurrentXPosition(target), getCharCurrentZPosition(target), getCharCurrentYPosition(target) };
		KGameSysOnLButtonDown(target, vPick, 1);
	}
		break;
	case 4: //right click Shift
	{
		Vector3 vPick = { getCharCurrentXPosition(target), getCharCurrentZPosition(target), getCharCurrentYPosition(target) };
		KGameSysOnRButtonDown(target, vPick, 1);
	}
		break;
	case 5: //resetAnimation
		resetAnimation(0);
		break;
	case 0: //nothing
		if(KGameSys_SetTip_InGuildWar) KGameSys_SetTip_InGuildWar();
		break;
	default:
		return 1;
	}
	return 1;
}

int __cdecl doActionToClosestTarget()
{
	//TODO: CONVERT TO TIMO

	int targetFound; // [esp+8h] [ebp-8h]
	DWORD target; // [esp+Ch] [ebp-4h]

	targetFound = FindClosestTargetInArea(CK_MONSTER, 1);

	if (!targetFound)
	{
		if(StartBotScreenCoordsX != 0.0f && StartBotScreenCoordsY != 0.0f && StartBotScreenCoordsZ != 0.0f)
			SetMove(StartBotScreenCoordsX, StartBotScreenCoordsY, StartBotScreenCoordsZ);
		if (KGameSys_SetTip_InGuildWar) KGameSys_SetTip_InGuildWar();
		return 0;
	}
	target = CGame_Character_FindCharacter(targetFound, 0);

	if (!target || (!bIsWoodenBoxBot && (m_iDie(target) || GetMinHP(target) <= 0)))
		return 0;

	if ((m_n64MState2(*(DWORD*)CGame_Character_m_Master) & 0x10000) == 0)
	{
		CGame_Character_Reset_ComboSkill(0);
		CGame_Character_Reset_PileSkill();

		//Reset Multi-skills
		CurrentKnightMultiSkillUpwardSlashRotation = 0;
		CurrentKnightMultiSkillFlashingSlashRotation = 0;
		CurrentKnightMultiSkillWideningWoundRotation = 0;
		CurrentKnightMultiSkillPowerfulWideningWoundRotation = 0;
	}

	if (SetMonsterTargetId) {
		ClearTarget();
		SetMonsterTargetId(target);
	}

	doAction(target, dwActionAfterFindingNewTarget);
	return 1;
}

BOOL __cdecl KGameSys_ChkObjectCrash_Point(int target)
{
	int myPlayer; // [esp+2Ch] [ebp-2Ch]
	float playerX; // [esp+8h] [ebp-50h]
	float playerZ; // [esp+10h] [ebp-48h]
	float playerY; // [esp+14h] [ebp-44h]
	float targetX; // [esp+1Ch] [ebp-3Ch]
	float targetZ; // [esp+20h] [ebp-38h]
	float targetY; // [esp+28h] [ebp-30h]
	float diffX; // [esp+34h] [ebp-24h]
	float diffZ; // [esp+40h] [ebp-18h]
	float diffY; // [esp+48h] [ebp-10h] BYREF

	myPlayer = *(DWORD*)CGame_Character_m_Master;
	if (!target || !myPlayer)
		return 0;
	Vector3 vec1 = {
		getCharCurrentXPosition(myPlayer),
		getCharCurrentZPosition(myPlayer),
		getCharCurrentYPosition(myPlayer),
	};

	targetX = getCharCurrentXPosition(target);
	playerX = getCharCurrentXPosition(myPlayer);
	diffX = targetX - playerX;
	targetZ = getCharCurrentZPosition(target);
	playerZ = getCharCurrentZPosition(myPlayer);
	diffZ = targetZ - playerZ;
	targetY = getCharCurrentYPosition(target);
	playerY = getCharCurrentYPosition(myPlayer);
	diffY = targetY - playerY;

	Vector3 vec2;
	
	if(isGameTheHyperNetwork || isGameTiMo || isGameCurel || isGameOldEngine) {
		vec1 = {
			getCharCurrentXPosition(myPlayer),
			getCharCurrentZPosition(myPlayer),
			getCharCurrentYPosition(myPlayer),
		};

		vec2 = {
			diffX,
			diffZ,
			diffY
		};
		
		vec1.z = (float)*(int*)(getKMacroCode(myPlayer) + 156) + playerZ; //Z [attheight]        //good with timo and xea
		vec2.z = (float)*(int*)(getKMacroCode(target) + 156) + diffZ; //Z [attheight]
		*(DWORD*)XEngine_m_nAction = 160; //(XEngine::FLOOR | XEngine::COLLISION)
		return !XEngine_CollidePoint(vec1, vec2) && (!*(DWORD*)KGameSys_m_bTarget || *(DWORD*)(getKMacroCode(target) + 28) != 383); //good with timo and xea
	} else if(isGameBango) {
		vec1 = {
			getCharCurrentXPosition(myPlayer),
			getCharCurrentZPosition(myPlayer),
			getCharCurrentYPosition(myPlayer),
		};

		vec2 = {
			diffX,
			diffZ,
			diffY
		};
		
		vec1.z = (float)*(DWORD*)(getKMacroCode(myPlayer) + 140) + playerZ; //Y [attheight]        //good with timo and xea
		vec2.z = (float)*(DWORD*)(getKMacroCode(target) + 140) + diffZ; //Y [attheight]
		*(DWORD*)XEngine_m_nAction = 160; //(XEngine::FLOOR | XEngine::COLLISION)
		return !XEngine_CollidePoint(vec1, vec2) && (!*(DWORD*)KGameSys_m_bTarget || *(DWORD*)(getKMacroCode(target) + 24) != 383); //good with timo and xea
	}
	//TODO: FIX LATER
	/*
		// '공격'할려는 상대와의 사이에 오브젝트가 있는지 확인한다.
		D3DXVECTOR3 point = CGame_Character::m_Master->m_vPosi;
		D3DXVECTOR3 velocity = pTarget->m_vPosi - CGame_Character::m_Master->m_vPosi;
		point.y += CGame_Character::m_Master->m_pKMacroCode->attheight; //diob=공격높이
		velocity.y += pTarget->m_pKMacroCode->attheight;

		XEngine::m_nAction = (XEngine::ACTION) (XEngine::FLOOR | XEngine::COLLISION); //diob=(행동) (바닥 | 충돌)
		BOOL bWall = XEngine::CollidePoint( point, velocity); //diob=타겟과의 사이에 벽이 있는지 검사
	#ifdef DEF_TARGET_DIOB_20070718
		if( bWall || (KGameSys::m_bTarget && pTarget->m_pKMacroCode->codeno == 383))
	*/
	return TRUE; //allow it by default i guess.
}

int __cdecl FindClosestTargetInArea(int entityType, bool repeat)
{
	double distance; // st7
	int targetLevel; // [esp+18h] [ebp-70h]
	int targetName; // [esp+1Ch] [ebp-6Ch]
	int targetId; // [esp+24h] [ebp-64h]
	int targetMaxHP; // [esp+2Ch] [ebp-5Ch]
	int targetMinHP; // [esp+30h] [ebp-58h]
	double lowestDistance; // [esp+40h] [ebp-48h]
	int monsterIndex; // [esp+44h] [ebp-44h]
	int targetY; // [esp+4Ch] [ebp-3Ch]
	int targetX; // [esp+58h] [ebp-30h]
	int player; // [esp+6Ch] [ebp-1Ch]
	int pickedTarget; // [esp+70h] [ebp-18h]
	int target; // [esp+78h] [ebp-10h]
	t_TargetInfoMapOld::iterator it;
	t_TargetInfoMapNew::iterator it2;

	t_TargetInfoMapOld* myMapOld;
	t_TargetInfoMapNew* myMapNew;

	pickedTarget = 0;
	lowestDistance = 999999.0f;
	monsterIndex = 0;
	player = *(DWORD*)CGame_Character_m_Master;

	if (isGameTheHyperNetwork || isGameTiMo || isGameCurel || isGameOldEngine) {
		myMapOld = reinterpret_cast<t_TargetInfoMapOld*>((void*)EntityIDs);

		if (myMapOld->size() == 0)
			return 0;

		// Begin iteration over entities

		for (it = myMapOld->begin(); it != myMapOld->end(); ++it)
		{
			const int key = it->first;
			const TargetInfo& target_ = it->second;
			target = (DWORD)target_.m_pTarget;

			if (target)
			{
				if (target != player)
				{
					if (player)
					{
						//AddInfoMessage(255, _XOR_("Found target: %s (ID: %d) (entryType = %d) (hp %d/%d) (transform: %d)"), GetName(target), GetId(target), GetEntityType(target), GetMinHP(target), GetMaxHP(target), KGameSys_GetTransformSkillNumber(target));
						if (GetEntityType(target) == entityType && 
							((!bIsWoodenBoxBot && GetMinHP(target) > 0 && !m_iDie(target) && !KGameSys_GetTransformSkillNumber(target)) ||
								(bIsWoodenBoxBot && KGameSys_GetTransformSkillNumber(target) == 1) ||
								(bIsWoodenBoxBot && !repeat && GetMinHP(target) > 0 && !m_iDie(target) && !KGameSys_GetTransformSkillNumber(target))))
						{
							targetId = GetId(target);
							targetName = GetName(target);
							targetLevel = GetLevel(target);
							targetX = getXServer(target);
							targetY = getYServer(target);

							if (!bAttackOnlyFullHp || (targetMinHP = GetMinHP(target), targetMaxHP = GetMaxHP(target), targetMinHP == targetMaxHP))
							{
								if (!dwSpotRadius ||
									(targetX >= StartBotX - dwSpotRadius && targetX <= StartBotX + dwSpotRadius
										&& targetY >= StartBotY - dwSpotRadius && targetY <= StartBotY + dwSpotRadius))
								{
									if (!bIgnoreMonstersBehindObjects || KGameSys_ChkObjectCrash_Point(target))
									{
										if (bIsWoodenBoxBot && strcmp((const char*)targetName, _XOR_("Wooden Box")) == 0) {
											distance = DistanceBetweenEntity(player, target);
											++monsterIndex;

											if (!IsDeltaGreaterThanScaledMax2(distance, (float)dwTargetSearchRange, 0.00000011920929))
												continue;

											if (IsDeltaGreaterThanScaledMax2(distance, (float)lowestDistance, 0.00000011920929))
											{
												lowestDistance = distance;
												pickedTarget = targetId;
											}
										} else if (!bIsWoodenBoxBot || !repeat) {
											distance = DistanceBetweenEntity(player, target);
											++monsterIndex;

											if (!IsDeltaGreaterThanScaledMax2(distance, (float)dwTargetSearchRange, 0.00000011920929))
												continue;

											if (IsDeltaGreaterThanScaledMax2(distance, (float)lowestDistance, 0.00000011920929))
											{
												lowestDistance = distance;
												pickedTarget = targetId;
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
	} else if (isGameBango) {
		myMapNew = reinterpret_cast<t_TargetInfoMapNew*>((void*)EntityIDs);

		if (myMapNew->size() == 0)
			return 0;

		// Begin iteration over entities

		for (it2 = myMapNew->begin(); it2 != myMapNew->end(); ++it2)
		{
			const int key = it2->first;
			const TargetInfo& target_ = it2->second;
			target = (DWORD)target_.m_pTarget;

			if (target)
			{
				if (target != player)
				{
					if (player)
					{
						//AddInfoMessage(255, _XOR_("Found target: %s (ID: %d) (entryType = %d) (hp %d/%d) (transform: %d)"), GetName(target), GetId(target), GetEntityType(target), GetMinHP(target), GetMaxHP(target), KGameSys_GetTransformSkillNumber(target));
						if (GetEntityType(target) == entityType &&
							((!bIsWoodenBoxBot && GetMinHP(target) > 0 && !m_iDie(target) && !KGameSys_GetTransformSkillNumber(target)) ||
								(bIsWoodenBoxBot && KGameSys_GetTransformSkillNumber(target) == 1) ||
								(bIsWoodenBoxBot && !repeat && GetMinHP(target) > 0 && !m_iDie(target) && !KGameSys_GetTransformSkillNumber(target))))
						{
							targetId = GetId(target);
							targetName = GetName(target);
							targetLevel = GetLevel(target);
							targetX = getXServer(target);
							targetY = getYServer(target);

							if (!bAttackOnlyFullHp || (targetMinHP = GetMinHP(target), targetMaxHP = GetMaxHP(target), targetMinHP == targetMaxHP))
							{
								if (!dwSpotRadius ||
									(targetX >= StartBotX - dwSpotRadius && targetX <= StartBotX + dwSpotRadius
										&& targetY >= StartBotY - dwSpotRadius && targetY <= StartBotY + dwSpotRadius))
								{
									if (!bIgnoreMonstersBehindObjects || KGameSys_ChkObjectCrash_Point(target))
									{
										if (bIsWoodenBoxBot && strcmp((const char*)targetName, _XOR_("Wooden Box")) == 0) {
											distance = DistanceBetweenEntity(player, target);
											++monsterIndex;

											if (!IsDeltaGreaterThanScaledMax2(distance, (float)dwTargetSearchRange, 0.00000011920929))
												continue;

											if (IsDeltaGreaterThanScaledMax2(distance, (float)lowestDistance, 0.00000011920929))
											{
												lowestDistance = distance;
												pickedTarget = targetId;
											}
										} else if((!bIsWoodenBoxBot || !repeat)) {
											distance = DistanceBetweenEntity(player, target);
											++monsterIndex;

											if (!IsDeltaGreaterThanScaledMax2(distance, (float)dwTargetSearchRange, 0.00000011920929))
												continue;

											if (IsDeltaGreaterThanScaledMax2(distance, (float)lowestDistance, 0.00000011920929))
											{
												lowestDistance = distance;
												pickedTarget = targetId;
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
	}

	if (repeat)
	{
		if (!pickedTarget)
			pickedTarget = FindClosestTargetInArea(entityType, 0);
	}

	return pickedTarget;
}

int __cdecl CGame_Character_CheckKeyState_Hook(int a1)
{
	int target; // [esp+10h] [ebp-Ch]
	int targetFound; // [esp+14h] [ebp-8h]

	if (!KGameSys_InGamePlay())
		return CGame_Character_CheckKeyState(a1);
	if (a1 == VK_ESCAPE && KWindowCollector_Find(_XOR_("processingbar")))
		KWindowCollector_CloseReservation(_XOR_("processingbar"));
	if (bEnableTab && a1 == VK_TAB)
	{
		if (UseTabKey) UseTabKey();
	}
	else
	{
		if (a1 == VK_Y || a1 == VK_y)
		{
			targetFound = FindClosestTargetOfType(1);
			if (targetFound)
			{
				target = CGame_Character_FindCharacter(targetFound, 0);
				if (target)
				{
					if ((m_n64MState2(*(DWORD*)CGame_Character_m_Master) & 0x10000) == 0)
					{
						CGame_Character_Reset_ComboSkill(0);
						CGame_Character_Reset_PileSkill();

						//Reset Multi-Skills
						CurrentKnightMultiSkillUpwardSlashRotation = 0;
						CurrentKnightMultiSkillFlashingSlashRotation = 0;
						CurrentKnightMultiSkillWideningWoundRotation = 0;
						CurrentKnightMultiSkillPowerfulWideningWoundRotation = 0;
					}
					if (SetMonsterTargetId) {
						ClearTarget();
						SetMonsterTargetId(target);
					}
				}
			}
		}
		if (a1 == VK_OEM_3 && (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) != 0xFFFFFFFF : *(DWORD*)CGame_Character_m_Target_Clicked)) { //~ tilda key
			DWORD Target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
			Vector3 vPick = { getCharCurrentXPosition(Target),
							  getCharCurrentZPosition(Target),
							  getCharCurrentYPosition(Target)
			};
			KGameSysOnLButtonDown(Target, vPick, 0);
		}

		if (a1 == VK_HOME || a1 == VK_U)
		{
			RecordMovementPath();
		}
		else if (a1 == VK_END || a1 == VK_K || a1 == VK_k)
		{
			FollowMovementPath();
		}
		else if (a1 == VK_DELETE || a1 == VK_O || a1 == VK_o)
		{
			PathSave();
		}
		else if (a1 == VK_INSERT || a1 == VK_L || a1 == VK_l)
		{
			PathLoad();
		}
	}
	return CGame_Character_CheckKeyState(a1);
}

void __cdecl FollowMovementPath()
{
	MovementPathCount = 0;
	isFollowingPath = isFollowingPath == 0;

	AddInfoMessage(15073034, _XOR_("Path points amount: %d"), movements.size());
	if (isFollowingPath == 1)
		AddInfoMessage(15073034, _XOR_("Following path %s."), _XOR_("start"));
	else
		AddInfoMessage(15073034, _XOR_("Following path %s."), _XOR_("end"));
}

void __cdecl RecordMovementPath()
{
	float x; // [esp+Ch] [ebp-1Ch]
	float y; // [esp+10h] [ebp-18h]
    float z; // [esp+14h] [ebp-14h]
	const char* v6; // [esp+18h] [ebp-10h]
	int player; // [esp+20h] [ebp-8h]

	isFollowingPath = 0;
	if (!isRecordingPath)
	{
		movements.clear();
		AddInfoMessage(255, _XOR_("Path reseted."));
	}
	isRecordingPath = isRecordingPath == 0;
	if (isRecordingPath)
	{
		player = *(DWORD*)CGame_Character_m_Master;
		x = getCharCurrentXPosition(player);
		y = getCharCurrentYPosition(player);
		z = getCharCurrentZPosition(player);

		AddNewMovement(x, y, z);
	}

	if (isRecordingPath == 1)
		v6 = _XOR_("start");
	else
		v6 = _XOR_("end");
	AddInfoMessage(15073034, _XOR_("Recording path %s."), v6);
}

void __cdecl AddNewMovement(float x, float y, float z)
{
	// Local variable definitions
	int player = *(DWORD*)CGame_Character_m_Master;

	// These two floats represent the player's current position
	float posX = getCharCurrentXPosition(player);
	float posY = getCharCurrentYPosition(player);

	// Get current time
	DWORD now = GetTickCount();

	// Calculate time since last movement event
	DWORD elapsed = (lastMovement.elapsed == 0) ? 0 : (now - lastMovement.elapsed);

	// Prepare data for processing (likely a selection or hit check)
	lastMovement.currentX = posX;
	lastMovement.currentY = posY;
	lastMovement.x = x;
	lastMovement.y = y;
	lastMovement.z = z;
	//lastMovement.elapsed = elapsed;

	// Make a copy *before* changing timestamp
	MovementStruct movementCopy = lastMovement;
	movementCopy.elapsed = elapsed;  // store actual elapsed time

	movements.push_back(movementCopy);

	lastMovement.elapsed = now;
}

std::string GetDllPath()
{
	char path[MAX_PATH] = { 0 };
	HMODULE hModule = NULL;

	// Get handle to the current module (this DLL)
	if (GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
		GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
		(LPCTSTR)GetDllPath,
		&hModule))
	{
		GetModuleFileNameA(hModule, path, MAX_PATH);
	}

	return std::string(path);
}

std::string GetDllDirectoryPath()
{
	std::string fullPath = GetDllPath();
	size_t pos = fullPath.find_last_of(_XOR_("\\/"));
	return (pos != std::string::npos) ? fullPath.substr(0, pos) : "";
}

void __cdecl PathLoad()
{
	movements.clear();
	std::string filePath;
	if (hackDirectory.empty())
		filePath = _XOR_("C:\\PathSaved.txt"); // Failed
	else
		filePath = std::string(hackDirectory) + _XOR_("\\PathSaved.txt");

	std::ifstream in(filePath.c_str());
	if (!in.is_open()) {
		AddInfoMessage(255, _XOR_("Path not loaded, PathSaved.txt was empty."));
		return;
	}

	std::string line;

	// Read each point
	while (std::getline(in, line)) {
		if (line.find(_XOR_("(point")) != std::string::npos) {
			MovementStruct mv{};
			int idx;
			if (sscanf_s(
				line.c_str(),
				_XOR_("\t(point (index %d) (xyz \"%f\" \"%f\" \"%f\") (elapsed %d))"),
				&idx, &mv.x, &mv.y, &mv.z, &mv.elapsed
			) == 5) {
				movements.push_back(mv);
			}
		}
	}

	if (movements.size() > 0)
		AddInfoMessage(15073034, _XOR_("Path loaded from PathSaved.txt, points amount: %d."), movements.size());
	else
		AddInfoMessage(255, _XOR_("Path not loaded, PathSaved.txt was corrupt."));
}

// Converts FILETIME to Unix timestamp in seconds since 1970-01-01.
int __cdecl GetSystemMilliseconds()
{
	FILETIME fileTime = {};
	GetSystemTimeAsFileTime(&fileTime);

	// Combine the high and low parts of FILETIME into a 64-bit integer.
	ULONGLONG time = (static_cast<ULONGLONG>(fileTime.dwHighDateTime) << 32) | fileTime.dwLowDateTime;

	// Convert from Windows epoch (1601) to Unix epoch (1970)
	constexpr ULONGLONG WINDOWS_TO_UNIX_EPOCH = 116444736000000000ULL;

	// Sanity check: avoid overflow if the value is too far in the future
	constexpr ULONGLONG MAX_VALID_FILETIME = 116444736000000000ULL + 21474720000000000ULL;

	int result = -1;
	if (time < MAX_VALID_FILETIME)
	{
		// Convert 100-nanosecond intervals to seconds
		result = static_cast<int>((time - WINDOWS_TO_UNIX_EPOCH) / 10000000);
	}

	return result;
}

// Returns the current system time in seconds since the Unix epoch (1970), or -1 on overflow.
int64_t GetUnixTimeSeconds()
{
	FILETIME fileTime = {};
	GetSystemTimeAsFileTime(&fileTime);

	// Convert FILETIME (100-nanosecond intervals since Jan 1, 1601) to 64-bit integer
	ULARGE_INTEGER time;
	time.LowPart = fileTime.dwLowDateTime;
	time.HighPart = fileTime.dwHighDateTime;

	// Convert to seconds since Jan 1, 1970 (Unix epoch)
	constexpr int64_t FILETIME_TO_UNIX_EPOCH = 116444736000000000LL;
	constexpr int64_t MAX_SECONDS = 0x793582AFFLL; // Safety cap

	int64_t unixTime = (time.QuadPart - FILETIME_TO_UNIX_EPOCH) / 10000000;
	if (unixTime > MAX_SECONDS)
		unixTime = -1;

	return static_cast<int>(unixTime);
}

// Fills the buffer with formatted date and time: [DD/MM/YYYY] [HH:MM:SS]
void GetDateAndTime(char* buffer, size_t bufferSize)
{
	int64_t currentTime = GetUnixTimeSeconds();
	if (currentTime == -1)
		return;

	std::tm localTime = {};
	_localtime64_s(&localTime, &currentTime);

	sprintf_s(
		buffer,
		bufferSize,
		_XOR_("[%02d/%02d/%04d] [%02d:%02d:%02d]"),
		localTime.tm_mday,
		localTime.tm_mon + 1,
		localTime.tm_year + 1900,
		localTime.tm_hour,
		localTime.tm_min,
		localTime.tm_sec
	);
}

void __cdecl PathSave()
{
	std::string filePath;
	if (hackDirectory.empty())
		filePath = _XOR_("C:\\PathSaved.txt"); // Failed
	else
		filePath = std::string(hackDirectory) + _XOR_("\\PathSaved.txt");

	// Prepare path data
	char fileStreamBuffer[176];
	std::ofstream out(filePath.c_str());

	// Get current date/time string
	char dateTimeStr[128];
	GetDateAndTime(dateTimeStr, sizeof(dateTimeStr));

	out << dateTimeStr;
	out << _XOR_("\n-------------------------------\n");

	char lineBuffer[256];
	int index = 0;

	// Write header for points
	int systemMillis = GetSystemMilliseconds();
	out << _XOR_("(pathway (name \"");
	out << systemMillis;
	out << _XOR_("\")\n");

	// Write points (index/xyz/delay/elapsed)
	if (!movements.empty()) {
		int index = 0;
		for (const auto& mv : movements) {
			sprintf_s(lineBuffer, sizeof(lineBuffer),
				_XOR_("\t(point (index %d) (xyz \"%.2f\" \"%.2f\" \"%.2f\") (elapsed %d))"),
				index++, mv.x, mv.y, mv.z, mv.elapsed);

			out << lineBuffer << "\n";
		}
	}

	out << ")\n\n";

	out.close();

	AddInfoMessage(15073034, _XOR_("Path saved to PathSaved.txt, points amount: %d"), movements.size());
}

int KGameSys_OnLButtonDownHook(int target, Vector3 vPick, bool bSHIFT)
{
	if (isRecordingPath)
		AddNewMovement(vPick.x, vPick.y, vPick.z);
	return KGameSysOnLButtonDown(target,vPick, bSHIFT);
}

void __fastcall KGameSys_OnRButtonDownHook(int a1, int *edx)
{
	CGame_Character_Reset_RangeSkill();
	if (isGameTheHyperNetwork || isGameTiMo || isGameCurel) {
		if (!*(DWORD*)(a1 + 228)) { //m_bWantTarget    //good with timo and xea
			KMacro_CSkill_SendSkill(a1);
			return;
		}
		KGameSys_SetActionMacro(*(DWORD*)(a1 + 236), 0); //good with timo and xea
	}
	else if (isGameOldEngine) {
		if (!*(DWORD*)(a1 + 232)) { //m_bWantTarget    //good with timo and xea
			KMacro_CSkill_SendSkill(a1);
			return;
		}
		KGameSys_SetActionMacro(*(DWORD*)(a1 + 240), 0); //good with timo and xea
	}
	else if (isGameBango) {
		if (!*(DWORD*)(a1 + 204)) { //m_bWantTarget    //good with bango
			KMacro_CSkill_SendSkill(a1);
			return;
		}
		KGameSys_SetActionMacro(*(DWORD*)(a1 + 212), 0); //good with bango
	}
	if ((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) != 0xFFFFFFFF : *(DWORD*)CGame_Character_m_Target_Clicked)) {
		DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
		Vector3 vPick = { getCharCurrentXPosition(target),
						  getCharCurrentZPosition(target),
						  getCharCurrentYPosition(target)
		};

		KGameSysOnRButtonDown(target, vPick, 0);
	}
}

void __fastcall NoMobCollision(int a1, int *edx)
{
	if (!bMobCollisions)
		CGameTarget_CollideBox(a1);
}

int __cdecl HideObjectsHook(int a1, int a2)
{
	if (bHideObjects)
		return 0;
	else
		return XBaseModel_Create(a1, a2);
}

BYTE* __cdecl ReadPacket(BYTE* a1, const char* format, ...)
{
	va_list args;
	va_start(args, format);

	int sizeOfFormat = strlen(format);
	for (unsigned int i = 0; i < sizeOfFormat; ++i)
	{
		switch (format[i])
		{
		case '?': {
			DWORD size = va_arg(args, DWORD);
			a1 += size;
			break;
		}
		case 'D': {
			ULONGLONG* dst = va_arg(args, ULONGLONG*);
			*dst = *reinterpret_cast<ULONGLONG*>(a1);
			a1 += 8;
			break;
		}
		case 'I': {
			DWORD* dst = va_arg(args, DWORD*);
			dst[0] = *reinterpret_cast<DWORD*>(a1);
			dst[1] = *(reinterpret_cast<DWORD*>(a1) + 1);
			a1 += 8;
			break;
		}
		case 'b': {
			BYTE* dst = va_arg(args, BYTE*);
			*dst = *a1++;
			break;
		}
		case 'd':
		case 'f': {
			DWORD* dst = va_arg(args, DWORD*);
			*dst = *reinterpret_cast<DWORD*>(a1);
			a1 += 4;
			break;
		}
		case 'm': {
			BYTE** dst = va_arg(args, BYTE**);
			*dst = a1;
			DWORD len = va_arg(args, DWORD);
			a1 += len;
			break;
		}
		case 's': {
			char** dst = va_arg(args, char**);
			*dst = reinterpret_cast<char*>(a1);
			a1 += strlen(reinterpret_cast<char*>(a1)) + 1;
			break;
		}
		case 'w': {
			WORD* dst = va_arg(args, WORD*);
			*dst = *reinterpret_cast<WORD*>(a1);
			a1 += 2;
			break;
		}
		default:
			break; // skip unknown format chars
		}
	}

	va_end(args);
	return a1;
}

void __cdecl sub_100121D0(int a1)
{
	int v1; // [esp+4h] [ebp-14h] BYREF
	int v2; // [esp+8h] [ebp-10h] BYREF
	int v3; // [esp+Ch] [ebp-Ch] BYREF
	int v4; // [esp+10h] [ebp-8h] BYREF
	char v5; // [esp+16h] [ebp-2h] BYREF
	char v6; // [esp+17h] [ebp-1h] BYREF

	ReadPacket((BYTE*)(a1 + 3), _XOR_("bbdddd"), &v5, &v6, &v2, &v1, &v4, &v3);
	if (v2 == GetMyPlayerId())
		monsterHitOrDead(v1);
}

void __cdecl sub_10011DF0(int a1, const char *a2, int a3)
{
  int v4; // [esp+10h] [ebp-28h]
  int v5; // [esp+14h] [ebp-24h]
  int itemBigClass; // [esp+20h] [ebp-18h]
  int v8; // [esp+28h] [ebp-10h]
  char *Str; // [esp+2Ch] [ebp-Ch]
  int grade; // [esp+30h] [ebp-8h]
  bool v11; // [esp+37h] [ebp-1h]
  int itemSmallClass;

  if (a1 != 0 && a1 != 31 ) //Doesnt equal Geons
  {
    v5 = dwDropMsgWeaponGrade;
    v4 = dwDropMsgArmorGrade;
    v11 = 0;
    v8 = KMacro_FindItem(a1);
    if ( v8 )
    {
	  if (isGameTheHyperNetwork || isGameCurel || isGameTiMo) {
		  itemBigClass = *(DWORD*)(v8 + 392); //good with xea and timo
		  itemSmallClass = *(DWORD*)(v8 + 396); //good with xea and timo
		  grade = *(DWORD*)(v8 + 268); //good with xea and timo
	  }
	  else if (isGameOldEngine) {
		  itemBigClass = *(DWORD*)(v8 + 380); //good with old engine
		  itemSmallClass = *(DWORD*)(v8 + 384); //good with old engine
		  grade = *(DWORD*)(v8 + 272); //good with old engine
	  }
	  else if (isGameBango) {
		  itemBigClass = *(DWORD*)(v8 + 344); //good with bango
		  itemSmallClass = *(DWORD*)(v8 + 348); //good with bango
		  grade = *(DWORD*)(v8 + 236); //good with bango
	  }

      if (!itemBigClass && grade >= v5)
        v11 = 1;
      if (itemBigClass == 1 && grade >= v4 )
        v11 = 1;
	  if (bShowTalismanDrops && itemBigClass == 2 || itemSmallClass == 14)
		v11 = 1;
      Str = (char *)KMsg_Get(a1);

	  for (const auto& name : dropNames)
	  {
		  if (!name.empty() && name.find(Str) != std::string::npos)
		  {
			  v11 = 1;
			  break;
		  }
	  }

      if ( v11 )
      {
		if (bShowTalismanDrops && itemSmallClass == 14)
		{
			const char* itemName;
			if(isGameTheHyperNetwork || isGameCurel || isGameTiMo)
				itemName = (char*)KMsg_Get_Prefix(4, *(DWORD*)(v8 + 344)); //good with xea and timo
			else if (isGameOldEngine)
				itemName = (char*)KMsg_Get_Prefix(4, *(DWORD*)(v8 + 332)); //good with old engine
			else if (isGameBango)
				itemName = (char*)KMsg_Get_Prefix(4, *(DWORD*)(v8 + 296)); //good with bango

			if (itemName)
			{
				if (a3) {
					if(strlen(DropPrefix) > 0)
						AddChattingMessage(0x26u, 43520, _XOR_("[%s] [Talisman Drop] %s got %s[%s]."), DropPrefix, a2, Str, itemName);
					else
						AddChattingMessage(0x26u, 43520, _XOR_("[Talisman Drop] %s got %s[%s]."), a2, Str, itemName);
				} else {
					if (strlen(DropPrefix) > 0)
						AddChattingMessage(0x25u, 65280, _XOR_("[%s] [Talisman Drop] %s[%s]"), DropPrefix, Str, itemName);
					else
						AddChattingMessage(0x25u, 65280, _XOR_("[Talisman Drop] %s[%s]"), Str, itemName);
				}
			}
		}
        if ( a3 )
        {
			if (grade) {
				if(strlen(DropPrefix) > 0)
					AddChattingMessage(0x26u, 43520, _XOR_("[%s] [Drop] [Pick] [G%d] %s got %s."), DropPrefix, grade, a2, Str);
				else
					AddChattingMessage(0x26u, 43520, _XOR_("[Drop] [Pick] [G%d] %s got %s."), grade, a2, Str);
			} else {
				if(strlen(DropPrefix) > 0)
					AddChattingMessage(0x26u, 43520, _XOR_("[%s] [Drop] [Pick] %s got %s."), DropPrefix, a2, Str);
				else
					AddChattingMessage(0x26u, 43520, _XOR_("[Drop] [Pick] %s got %s."), a2, Str);
			}
        }
        else if (grade)
        {
		  if (strlen(DropPrefix) > 0)
              AddChattingMessage(0x25u, 65280, _XOR_("[%s] [Drop] [Pick] [G%d] You got %s."), DropPrefix, grade, Str);
		  else
			  AddChattingMessage(0x25u, 65280, _XOR_("[Drop] [Pick] [G%d] You got %s."), grade, Str);
        }
        else
        {
		  if (strlen(DropPrefix) > 0)
		      AddChattingMessage(0x25u, 65280, _XOR_("[%s] [Drop] [Pick] You got %s."), DropPrefix, Str);
		  else
			  AddChattingMessage(0x25u, 65280, _XOR_("[Drop] [Pick] You got %s."), Str);
        }
      }
    }
  }
}

void __cdecl sub_10011FA0(int a1)
{
	//TODO: Check Offset With TiMo
	int v1; // [esp+8h] [ebp-1Ch] BYREF
	int v2; // [esp+10h] [ebp-14h]
	int itemAmountPacket; // [esp+14h] [ebp-10h] BYREF
	int itemIIDPacket; // [esp+18h] [ebp-Ch] BYREF
	int itemPtr; // [esp+1Ch] [ebp-8h]
	char v6; // [esp+23h] [ebp-1h] BYREF
	int itemIndex;
	int itemAmount;

	ReadPacket((BYTE*)(a1 + 3), _XOR_("ddbd"), &itemIIDPacket, &itemAmountPacket, &v6, &v1);

	itemPtr = KMainCharInfo_FindItemFromIID(itemIIDPacket);
	if (itemPtr)
	{
		if (isGameTheHyperNetwork || isGameOldEngine || isGameTiMo || isGameCurel || isGameBango) {
			itemIndex = *(unsigned __int16*)(itemPtr + 32);
			itemAmount = *(DWORD*)(itemPtr + 36);
		}

		if (itemAmountPacket > itemAmount || itemAmount == 0) 
			sub_10011DF0(itemIndex, playerName, 0);
	}
}

void __cdecl sub_10011D00(int a1)
{
	int v2; // [esp+4h] [ebp-1Ch] BYREF
	int v3; // [esp+8h] [ebp-18h] BYREF
	__int16 v6; // [esp+14h] [ebp-Ch] BYREF
	__int16 v7; // [esp+18h] [ebp-8h] BYREF
	char v8; // [esp+1Ch] [ebp-4h] BYREF
	char v9; // [esp+1Dh] [ebp-3h] BYREF
	char v10; // [esp+1Eh] [ebp-2h] BYREF
	char v11; // [esp+1Fh] [ebp-1h] BYREF
	int v12;
	int v13;

	ReadPacket((BYTE*)(a1 + 3), _XOR_("bddbb"), &v9, &v3, &v2, &v11, &v10);
	if (v11 == 1)
	{
		ReadPacket((BYTE*)a1, _XOR_("wwb"), &v7, &v6, &v8);
		v13 = v6 + v7;
		if (v3 == GetMyPlayerId())
		{
			v12 = CGame_Character_FindCharacter(v2, 0);
			if (bPvpBattleUI)
			{
				if (v12)
				{
					if (!GetEntityType(v12))
					{
						if (v13)
						{
							if ((v8 & 2) != 0)
							{
								KBattle_UI_DrawOnCharacter(BattleIndicator, 2, v7, v2);
								if (v6)
									KBattle_UI_DrawOnCharacter(BattleIndicator, 3, v6, v2);
							}
							else
							{
								KBattle_UI_DrawOnCharacter(BattleIndicator, 1, v7, v2);
								if (v6)
									KBattle_UI_DrawOnCharacter(BattleIndicator, 3, v6, v2);
							}
						}
						else
						{
							KBattle_UI_DrawOnCharacter(BattleIndicator, 5, 0, v2);
						}
					}
				}
			}
			monsterHitOrDead(v2);
		}
			
	}
}

void __cdecl sub_1000B920(void** thisPtr, unsigned int a2, const std::_Container_base12* a3)
{
	//DWORD v4[2]; // [esp+0h] [ebp-Ch] BYREF
	//int* v5; // [esp+8h] [ebp-4h]

	//v5 = thisPtr;
	//sub_1000AE10(v4, a2, a3);
	//behead_mtx.lock();
	//sub_1000D3B0(v5 + 86, (int)v4);
	//behead_mtx.unlock();
}

void __cdecl sub_1000B8A0(char* thisPtr)
{
	/*
	char v1[8]; // [esp+0h] [ebp-14h] BYREF
	DWORD v2; // [esp+8h] [ebp-Ch]
	char* v3; // [esp+Ch] [ebp-8h]
	int i; // [esp+10h] [ebp-4h]

	v3 = thisPtr;
	v2 = GetTickCount() + 600;
	second_mtx.lock();
	for (i = 0; i < 3; ++i)
	{
		//sub_1000AE10(v1, 32, v2 + 100 * i);
		//sub_1000D350(v3 + 344, (int)v1);
	}
	second_mtx.unlock();
	*/
}

void __cdecl sub_1000B970(int monsterId, int isBehead)
{
	DWORD TickCount; // eax

	TickCount = GetTickCount();

	if (isBehead)
	{
		//Behead Code
		IdleeTimeAfterTargetKneeTimer = TickCount + dwIdleetimeAfterTargetKnee;
		beheadMonsters.push_back({ monsterId, TickCount });
		bBehead = true;
		/*
		if (dwBeheadKey)
		{*/
			//sub_1000B920((void**)thisPtr, dwBeheadKey, (const std::_Container_base12*)(TickCount + 300));
		//}
	}
	else
	{
		//Dead Code
		//sub_1000B8A0((void**)thisPtr);
		//IdleeTimeAfterTargetsDeathTimer = TickCount + dwIdleeTimeAfterTargetsDeath;
		//dword_1004E0D4Timer = TickCount + dword_1004E0D4;
		//dword_1004E0CCTimer = TickCount + dword_1004E0CC;
	}
}

void __cdecl sub_10012230(int a1)
{
	int v2; // eax
	int v3; // eax
	int v4; // eax
	int v5; // eax
	int v6; // [esp+18h] [ebp-8h] BYREF
	char v7; // [esp+1Fh] [ebp-1h] BYREF

	DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
	if (target == 0xFFFFFFFF) target = 0;

	ReadPacket((BYTE*)(a1 + 3), _XOR_("db"), &v6, &v7);
	if (v7 == 8) //KNEELING
	{
		//Behead this monster.
		if (target && bBeheadOnlyMyTarget)
		{
			v2 = GetId(target);
			if (v2 == v6)
				sub_1000B970(v6, 1);
		}
		else if (!bBeheadOnlyMyTarget) {
			sub_1000B970(v6, 1);
		}
	}
	if (v7 == 14)
	{
		if (target)
		{
			v3 = GetId(target);
			if (v3 == v6)
				sub_1000B970(v6, 0);
		}
	}
	if (v7 == 10) //DESTROYED
	{
		if (target)
		{
			v4 = GetId(target);
			if (v6 == v4)
				sub_1000B970(v6, 0);
		}
	}
	if (v7 == 9) //death / DESTROYED_AFTER_TIME
	{
		if (target)
		{
			v5 = GetId(target);
			if (v6 == v5)
				sub_1000B970(v6, 0);
		}
		if (*(DWORD*)CGame_Character_m_Master && v6 == GetId(*(DWORD*)CGame_Character_m_Master))
		{
			if (dwShutdownOnDeath)
				ShutdownKalTimer = (1000 * dwShutdownOnDeath) + GetTickCount();
		}
	}
}

void __cdecl monsterHitOrDead(int monsterId)
{
	//Behead code goes here.
	//MessageBox(0, "Monster something did maybe dead", "DEAD", 0);
	//*(DWORD*)(this + 88) = GetTickCount();
	//*(DWORD*)(this + 104) = 0;
	//*(DWORD*)(this + 108) = 0;
}

void __cdecl S2C_ATTACK(int a1)
{
	int v2; // [esp+4h] [ebp-18h] BYREF
	int v3; // [esp+8h] [ebp-14h] BYREF
	int v4; // [esp+Ch] [ebp-10h] BYREF
	int v5; // [esp+10h] [ebp-Ch] BYREF
	char v7; // [esp+1Bh] [ebp-1h] BYREF
	int target;
	int v8;

	ReadPacket((BYTE*)(a1 + 3), _XOR_("ddddb"), &v3, &v2, &v5, &v4, &v7);
	v8 = v4 + v5;

	if (v3 == GetMyPlayerId()) {
		target = CGame_Character_FindCharacter(v2, 0);
		if (target)
		{
			if (!GetEntityType(target))
			{
				if (v8)
				{
					if ((v7 & 2) != 0)
					{
						KBattle_UI_DrawOnCharacter(BattleIndicator, 2, v5, v2);
						if (v7)
							KBattle_UI_DrawOnCharacter(BattleIndicator, 3, v4, v2);
					}
					else
					{
						KBattle_UI_DrawOnCharacter(BattleIndicator, 1, v5, v2);
						if (v7)
							KBattle_UI_DrawOnCharacter(BattleIndicator, 3, v4, v2);
					}
				}
				else
				{
					KBattle_UI_DrawOnCharacter(BattleIndicator, 5, 0, v2);
				}
			}
		}
		monsterHitOrDead(v2);
	}
}

void __cdecl ItemDrop(int a1)
{
	int myX; // eax
	int myY; // [esp-8h] [ebp-84h]
	int dropId; // [esp+0h] [ebp-7Ch] BYREF
	unsigned __int16 itemIndex; // [esp+8h] [ebp-74h] BYREF
	int player; // [esp+Ch] [ebp-70h] BYREF
	int dropX; // [esp+10h] [ebp-6Ch] BYREF
	int dropY; // [esp+14h] [ebp-68h] BYREF
	int itemAmount; // [esp+18h] [ebp-64h] BYREF
	int v12; // [esp+1Ch] [ebp-60h] BYREF
	int v8; // [esp+38h] [ebp-44h]
	DWORD itemSmallClass = 0; // [esp+3Ch] [ebp-40h]
	BYTE* v15; // [esp+40h] [ebp-3Ch]
	char* Str; // [esp+4Ch] [ebp-30h]
	int v19; // [esp+54h] [ebp-28h]
	DWORD grade = 0; // [esp+64h] [ebp-18h]
	DWORD itemBigClass = 0; // [esp+68h] [ebp-14h]
	int v27; // [esp+74h] [ebp-8h]
	bool v28 = false; // [esp+7Bh] [ebp-1h]
	const char* itemName;

	v15 = ReadPacket((BYTE*)(a1 + 3), _XOR_("wdddddd"), &itemIndex, &dropId, &dropX, &dropY, &itemAmount, &v12, &v8);

	if ((dwDropMsgWeaponGrade || dwDropMsgArmorGrade) && itemIndex != 31) //31 = Geons
	{
		v28 = false;
		v27 = KMacro_FindItem(itemIndex);
		if (v27)
		{
			if (isGameTheHyperNetwork || isGameTiMo || isGameCurel) {
				itemBigClass = *(DWORD*)(v27 + 392); //good with xea and timo
				itemSmallClass = *(DWORD*)(v27 + 396); //good with xea and timo
				grade = *(DWORD*)(v27 + 268); //good with xea and timo
			}
			else if (isGameOldEngine) {
				itemBigClass = *(DWORD*)(v8 + 380); //good with old engine
				itemSmallClass = *(DWORD*)(v8 + 384); //good with old engine
				grade = *(DWORD*)(v8 + 272); //good with old engine
			}
			else if (isGameBango) {
				itemBigClass = *(DWORD*)(v27 + 344); //good with bango
				itemSmallClass = *(DWORD*)(v27 + 348); //good with bango
				grade = *(DWORD*)(v27 + 236); //good with bango
			}

			if (!itemBigClass && grade >= dwDropMsgWeaponGrade)
				v28 = true;
			if (itemBigClass == 1 && grade >= dwDropMsgArmorGrade)
				v28 = true;
			if (bShowTalismanDrops && itemBigClass == 2 && itemSmallClass == 14)
				v28 = true;
			Str = (char*)KMsg_Get(itemIndex);

			for (const auto& name : dropNames)
			{
				if (!name.empty() && name.find(Str) != std::string::npos)
				{
					v28 = true;
					break;
				}
			}
		}
	}

	v28 = !v28 ? bPickupAllItems : v28; //Pickup all items.

	if (v28)
	{
		player = *(DWORD*)CGame_Character_m_Master;
		myX = getXServer(player);
		myY = getYServer(player);
		int distance = Distance(myX, dropX, myY, dropY);

		if (distance < dwItemPickupDistance) {
			IdleeTimeAfterTargetsDeathTimer = GetTickCount() + dwIdleeTimeAfterTargetsDeath;

			if (bPickupAllItemsWithPacket /*&& distance < 32*/) {
				if(isGameBango || isGameOldEngine)
					PickUpSendPacket(*((BYTE*)itemPickupPacketId), _XOR_("ddd"), dropId, (dropX >> 5), (dropY >> 5));
				else
					PickUpSendPacket(*((BYTE*)itemPickupPacketId), _XOR_("dddb"), dropId, (dropX >> 5), (dropY >> 5), *((BYTE*)itemPickUpPacketAppender));
			}

			if(!bPickupAllItemsWithPacket)
				bItemPick = true;

			Str = (char*)KMsg_Get(itemIndex);
			if (itemSmallClass == 14)
			{
				if (isGameTheHyperNetwork || isGameTiMo || isGameCurel)
					itemName = (char*)KMsg_Get_Prefix(4, *(DWORD*)(v8 + 344)); //good with xea and timo
				else if (isGameOldEngine)
					itemName = (char*)KMsg_Get_Prefix(4, *(DWORD*)(v8 + 332)); //good with old engine
				else if (isGameBango)
					itemName = (char*)KMsg_Get_Prefix(4, *(DWORD*)(v8 + 296)); //good with bango

				if (itemName)
				{
					AddInfoMessage(4227327, _XOR_("[Drop][Attempting Pickup] %s[%s]"), Str, itemName);
				}
			}
			else
			{
				AddInfoMessage(4227327, _XOR_("[Drop][Attempting Pickup] %s"), Str);
			}
		}
	}

	if (bAutoPimp) {
		pimpItemItemId = itemIndex;
		AddInfoMessage(255, _XOR_("[Pimp Item Set][Item Index: %d][%s]"), pimpItemItemId, (char*)KMsg_Get(itemIndex));
	}
}

int __cdecl OnRecvPacketHandler(int packet)
{
	int size;
	char* v2; // [esp+0h] [ebp-3Ch] BYREF
	BYTE* v3; // [esp+4h] [ebp-38h]
	BYTE* packetData; // [esp+8h] [ebp-34h]
	unsigned __int16 v5; // [esp+Ch] [ebp-30h] BYREF
	int packetType; // [esp+10h] [ebp-2Ch]
	char v7; // [esp+17h] [ebp-25h] BYREF
	unsigned __int16 v8; // [esp+18h] [ebp-24h] BYREF
	int v9; // [esp+1Ch] [ebp-20h] BYREF
	char v10; // [esp+20h] [ebp-1Ch] BYREF
	int v11; // [esp+24h] [ebp-18h] BYREF
	int v12; // [esp+28h] [ebp-14h] BYREF
	char v13; // [esp+2Ch] [ebp-10h] BYREF
	char v14; // [esp+2Dh] [ebp-Fh] BYREF
	char v15; // [esp+2Eh] [ebp-Eh] BYREF
	char v16; // [esp+2Fh] [ebp-Dh] BYREF
	char v17; // [esp+30h] [ebp-Ch] BYREF
	char v18; // [esp+31h] [ebp-Bh] BYREF
	char v19; // [esp+32h] [ebp-Ah] BYREF
	char v20; // [esp+33h] [ebp-9h] BYREF
	unsigned __int16 v21; // [esp+34h] [ebp-8h] BYREF
	char v22; // [esp+36h] [ebp-6h] BYREF
	char v23; // [esp+37h] [ebp-5h] BYREF
	int v18_ = 0;
	int v19_ = 0;
	int v20_ = 0;
	int v22_ = 0;
	unsigned __int16 v41_ = 0;
	unsigned __int64 v47_ = 0;
	char* Str_ = 0;
	int v17_ = 0;
	int v21_ = 0;
	int v32_ = 0;
	int v33_ = 0;
	unsigned __int64 v34_ = 0;
	int v39_ = 0;
	unsigned __int8 v49_ = 0;
	unsigned __int8 v52_ = 0;
	BYTE* v54_ = 0;
	unsigned __int8 v57_ = 0;
	int v61_ = 0;
	char v82_[77];

	size = *(unsigned __int16*)(packet + 0);
	packetData = (BYTE*)(packet + 3);
	packetType = *(unsigned __int8*)(packet + 2);

	//OutputDebugStringFormat("Size: %d PacketType = %d\n", size, packetType);
	//Hexdump((void*)packet, size);

	switch (packetType)
	{
	case 5: //S2C_SKILLADDVALUE
		sub_100121D0(packet);
		break;
	case 9: //unknown packet probably wrong??
		v3 = ReadPacket(packetData, _XOR_("b"), &v7);
		if (v7 == 42)
		{
			ReadPacket(v3, _XOR_("sw"), &v2, &v5);
			strcpy(playerName, v2);
			sub_10011DF0(v5, v2, 1);
		}
		break;
	case 25:
		sub_10011FA0(packet);
		break;
	case 107: //S2C_CREATEPLAYER
		memset(v82_, 0, sizeof(v82_));
		v54_ = ReadPacket(packetData, _XOR_("dsbdddwI"), &v39_, &Str_, &v57_, &v18_, &v19_, &v20_, &v41_, &v47_);
		v54_ = ReadPacket(v54_, _XOR_("m"), v82_, 76);
		v54_ = ReadPacket(v54_, _XOR_("bbI"), &v49_, &v52_, &v34_);
		if (v57_ < 0)
		{
			AddInfoMessage(65280, _XOR_("[Strange Player][%d][%s]"), v39_, Str_);
		}
		else
		{
			v61_ = 0;
			if (Real_strstr(Str_, "<") || (v32_ = v34_ & 0x80000, v33_ = 0, (v34_ & 0x80000) != 0))
				v61_ = 1;
			/*
			if (byte_10011809)
				return 0;
			if (byte_10011808)
			{
				v30_ = v47_ & 0x20;
				v31_ = 0;
				if ((v47_ & 0x20) != 0)
					return 0;
			}
			if (byte_1001180A)
			{
				v28_ = v47_ & 0x10;
				v29_ = 0;
				if ((v47_ & 0x10) != 0)
					return 0;
			}
			*/
			if (bEnablePlayersAppear || v61_)
			{
				if (v61_)
					AddInfoMessage(255, _XOR_("[GM Appear] %s \n"), Str_);
				else
					AddInfoMessage(54010, _XOR_("[Player Appear] %s \n"), Str_);
			}
			if (bGetMyPlayerName) {
				Log(false, _XOR_("My PlayerName: %s"), Str_);
				strcpy(playerName, Str_);
				bGetMyPlayerName = false;
			}
		}
		break;
	case 120: //S2C_USE_SKILL (fix later proper name)
		sub_10011D00(packet);
		break;
	case 133:
		ReadPacket(
			packetData,
			_XOR_("wdbddbbbbbbbbwbb"),
			&v8,
			&v9,
			&v10,
			&v11,
			&v12,
			&v13,
			&v14,
			&v15,
			&v16,
			&v17,
			&v18,
			&v19,
			&v20,
			&v21,
			&v22,
			&v23);
		sub_10011DF0(v8, playerName, 0);
		break;
	case 137: //S2C_ACTION.
		sub_10012230(packet);
		break;
	case 144: //S2C_ATTACK
		S2C_ATTACK(packet);
		break;
	case 153:
		ItemDrop(packet);
		break;
	default:
		return 1;
	}
	return 1;
}

int __cdecl OnRecvPacketHandlerBango(int packet)
{
	char* v2; // [esp+0h] [ebp-3Ch] BYREF
	BYTE* v3; // [esp+4h] [ebp-38h]
	BYTE* packetData; // [esp+8h] [ebp-34h]
	unsigned __int16 v5; // [esp+Ch] [ebp-30h] BYREF
	int packetType; // [esp+10h] [ebp-2Ch]
	char v7; // [esp+17h] [ebp-25h] BYREF
	unsigned __int16 v8; // [esp+18h] [ebp-24h] BYREF
	int v9; // [esp+1Ch] [ebp-20h] BYREF
	char v10; // [esp+20h] [ebp-1Ch] BYREF
	int v11; // [esp+24h] [ebp-18h] BYREF
	int v12; // [esp+28h] [ebp-14h] BYREF
	char v13; // [esp+2Ch] [ebp-10h] BYREF
	char v14; // [esp+2Dh] [ebp-Fh] BYREF
	char v15; // [esp+2Eh] [ebp-Eh] BYREF
	char v16; // [esp+2Fh] [ebp-Dh] BYREF
	char v17; // [esp+30h] [ebp-Ch] BYREF
	char v18; // [esp+31h] [ebp-Bh] BYREF
	char v19; // [esp+32h] [ebp-Ah] BYREF
	char v20; // [esp+33h] [ebp-9h] BYREF
	unsigned __int16 v21; // [esp+34h] [ebp-8h] BYREF
	char v22; // [esp+36h] [ebp-6h] BYREF
	char v23; // [esp+37h] [ebp-5h] BYREF
	int v18_ = 0;
	int v19_ = 0;
	int v20_ = 0;
	int v22_ = 0;
	unsigned __int16 v41_ = 0;
	unsigned __int64 v47_ = 0;
	char* Str_ = 0;
	int v17_ = 0;
	int v21_ = 0;
	int v32_ = 0;
	int v33_ = 0;
	unsigned __int64 v34_ = 0;
	int v39_ = 0;
	unsigned __int8 v49_ = 0;
	unsigned __int8 v52_ = 0;
	BYTE* v54_ = 0;
	unsigned __int8 v57_ = 0;
	int v61_ = 0;
	char v82_[77];

	packetData = (BYTE*)(packet + 3);
	packetType = *(unsigned __int8*)(packet + 2);

	switch (packetType)
	{
	case 10: //S2C_SKILLADDVALUE  bango fixed
		sub_100121D0(packet);
		break;
	case 999: //S2C_ACTION  bango fixed. (need find this)
		v3 = ReadPacket(packetData, _XOR_("b"), &v7);
		if (v7 == 42)
		{
			ReadPacket(v3, _XOR_("sw"), &v2, &v5);
			strcpy(playerName, v2);
			sub_10011DF0(v5, v2, 1);
		}
		break;
	case 9: //item dropping packet bango fixed
		sub_10011FA0(packet);
		break;
	case 50: //S2C_CREATEPLAYER bango fixed
		memset(v82_, 0, sizeof(v82_));
		v54_ = ReadPacket(packetData, _XOR_("dsbdddwI"), &v39_, &Str_, &v57_, &v18_, &v19_, &v20_, &v41_, &v47_);
		v54_ = ReadPacket(v54_, _XOR_("m"), v82_, 76);
		v54_ = ReadPacket(v54_, _XOR_("bbI"), &v49_, &v52_, &v34_);
		if (v57_ < 0)
		{
			AddInfoMessage(65280, _XOR_("[Strange Player][%d][%s]"), v39_, Str_);
		}
		else
		{
			v61_ = 0;
			if (Real_strstr(Str_, "<") || (v32_ = v34_ & 0x80000, v33_ = 0, (v34_ & 0x80000) != 0))
				v61_ = 1;
			/*
			if (byte_10011809)
				return 0;
			if (byte_10011808)
			{
				v30_ = v47_ & 0x20;
				v31_ = 0;
				if ((v47_ & 0x20) != 0)
					return 0;
			}
			if (byte_1001180A)
			{
				v28_ = v47_ & 0x10;
				v29_ = 0;
				if ((v47_ & 0x10) != 0)
					return 0;
			}
			*/
			if (bEnablePlayersAppear || v61_)
			{
				if (v61_)
					AddInfoMessage(255, _XOR_("[GM Appear] %s \n"), Str_);
				else
					AddInfoMessage(54010, _XOR_("[Player Appear] %s \n"), Str_);
			}
			if (bGetMyPlayerName) {
				Log(false, _XOR_("My PlayerName: %s"), Str_);
				strcpy(playerName, Str_);
				bGetMyPlayerName = false;
			}
		}
		break;
	case 63: //S2C_USE_SKILL (fix later proper name) bango fixed.
		sub_10011D00(packet);
		break;
	case 89: //another item dropping packet bango fixed
		ReadPacket(
			packetData,
			_XOR_("wdbddbbbbbbbbwbb"),
			&v8,
			&v9,
			&v10,
			&v11,
			&v12,
			&v13,
			&v14,
			&v15,
			&v16,
			&v17,
			&v18,
			&v19,
			&v20,
			&v21,
			&v22,
			&v23);
		sub_10011DF0(v8, playerName, 0);
		break;
	case 61: //S2C_ACTION also?? check later  bango fixed
		sub_10012230(packet);
		break;
	case 62: //S2C_ATTACK bango fixed
		S2C_ATTACK(packet);
		break;
	case 54: //bango fixed
		ItemDrop(packet);
		break;
	default:
		return 1;
	}
	return 1;
}

void __cdecl ClearTarget()
{
	if (m_JobNo(*(DWORD*)CGame_Character_m_Master) == PC_KNIGHT && *(BYTE*)CGame_Character_m_byUseComboSkill == 41) {
		CGame_Character_Reset_ComboSkill(0);
		//Reset Multi-Skills
		CurrentKnightMultiSkillUpwardSlashRotation = 0;
		CurrentKnightMultiSkillFlashingSlashRotation = 0;
		CurrentKnightMultiSkillWideningWoundRotation = 0;
		CurrentKnightMultiSkillPowerfulWideningWoundRotation = 0;
	}
	if (KGameSys_SetTip_InGuildWar) KGameSys_SetTip_InGuildWar();

	DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
	if (target == 0xFFFFFFFF) target = 0;

	if (target)
	{
		if (GetId(target) == *(DWORD*)KGameSys_m_nSelUID)
		{
			*(DWORD*)CGame_Character_m_Target_Clicked = (isGameBango ? 0xFFFFFFFF : 0);
			KGameSys_SelUID(-1, -1, -1);
			*(DWORD*)CGame_Character_m_Target_Clicked = (isGameBango ? 0xFFFFFFFF : 0);
		}
	}
}

void __cdecl GetInformationAboutEntities(int type)
{
	int i; // [esp+10h] [ebp-38h] BYREF
	int v4; // [esp+14h] [ebp-34h]
	int ID; // [esp+1Ch] [ebp-2Ch]
	int Level; // [esp+20h] [ebp-28h]
	float Distance; // [esp+24h] [ebp-24h]
	int MyPlayerObject; // [esp+28h] [ebp-20h]
	int Speed; // [esp+30h] [ebp-18h]
	char* Name; // [esp+34h] [ebp-14h]
	int EntityType; // [esp+38h] [ebp-10h]
	int Color; // [esp+3Ch] [ebp-Ch]
	char TypeName[256]; // [esp+40h] [ebp-8h]
	int EntityObject; // [esp+44h] [ebp-4h]
	t_TargetInfoMapOld::iterator it;
	t_TargetInfoMapNew::iterator it2;

	t_TargetInfoMapOld* myMapOld;
	t_TargetInfoMapNew* myMapNew;

	v4 = 0;
	i = 0;

	if (isGameTheHyperNetwork || isGameOldEngine || isGameTiMo || isGameCurel) {
		myMapOld = reinterpret_cast<t_TargetInfoMapOld*>((void*)EntityIDs);

		AddInfoMessage(0xFF, _XOR_("Total Entities: %d"), myMapOld->size());

		if (myMapOld->size() == 0)
			return;

		strcpy(TypeName, _XOR_("NULL"));
		if (type == CK_PLAYER)
			strcpy(TypeName, _XOR_("Player"));
		if (type == CK_MONSTER)
			strcpy(TypeName, _XOR_("Monster"));
		if (type == CK_NPC)
			strcpy(TypeName, _XOR_("Npc"));

		MyPlayerObject = *(DWORD*)CGame_Character_m_Master;

		// Begin iteration over entities
		for (it = myMapOld->begin(); it != myMapOld->end(); ++it)
		{
			const int key = it->first;
			const TargetInfo& target = it->second;
			EntityObject = (DWORD)target.m_pTarget;

			if (EntityObject) {
				ID = GetId(EntityObject);
				EntityType = GetEntityType(EntityObject);
				Name = (char*)GetName(EntityObject);
				Level = GetLevel(EntityObject);
				if (EntityType == -1 || EntityType == type)
				{
					Speed = GetSpeed(EntityObject);
					Color = 0xE5FF0A;
					if (Speed >= 90)
						Color = 0xF74F0;
					if ((m_n64MState(EntityObject) & 0x80000) != 0)
						Color = 0xF74F0;
					if (Real_strstr(Name, "<"))
						Color = 0xF74F0;
					Distance = DistanceBetweenEntity(MyPlayerObject, EntityObject);
					AddInfoMessage(
						Color,
						_XOR_("[%s] ID[%d] Lv[%d] Distance[%.2f] Speed[%d] %s"),
						TypeName,
						ID,
						Level,
						Distance,
						Speed,
						Name);
				}
			}
		}
	}
	else if (isGameBango) {
		myMapNew = reinterpret_cast<t_TargetInfoMapNew*>((void*)EntityIDs);

		AddInfoMessage(0xFF, _XOR_("Total Entities: %d"), myMapNew->size());

		if (myMapNew->size() == 0)
			return;

		strcpy(TypeName, _XOR_("NULL"));
		if (type == CK_PLAYER)
			strcpy(TypeName, _XOR_("Player"));
		if (type == CK_MONSTER)
			strcpy(TypeName, _XOR_("Monster"));
		if (type == CK_NPC)
			strcpy(TypeName, _XOR_("Npc"));

		MyPlayerObject = *(DWORD*)CGame_Character_m_Master;
		int count = 0;
		// Begin iteration over entities
		for (it2 = myMapNew->begin(); it2 != myMapNew->end(); ++it2)
		{

			const int key = it2->first;
			const TargetInfo& target = it2->second;
			EntityObject = (DWORD)target.m_pTarget;

			if (EntityObject) {
				ID = GetId(EntityObject);
				EntityType = GetEntityType(EntityObject);
				Name = (char*)GetName(EntityObject);
				Level = GetLevel(EntityObject);

				if (EntityType == -1 || EntityType == type)
				{
					Speed = GetSpeed(EntityObject);
					Color = 0xE5FF0A;
					if (Speed >= 90)
						Color = 0xF74F0;
					if ((m_n64MState(EntityObject) & 0x80000) != 0)
						Color = 0xF74F0;
					if (Real_strstr(Name, "<"))
						Color = 0xF74F0;
					Distance = DistanceBetweenEntity(MyPlayerObject, EntityObject);
					AddInfoMessage(
						Color,
						_XOR_("[%s] ID[%d] Lv[%d] Distance[%.2f] Speed[%d] %s"),
						TypeName,
						ID,
						Level,
						Distance,
						Speed,
						Name);
				}
			}
		}
	}
}

DWORD __cdecl GetBangoTargetPointer(int targetIndex)
{
	int i; // [esp+10h] [ebp-38h] BYREF
	int v4; // [esp+14h] [ebp-34h]
	int ID; // [esp+1Ch] [ebp-2Ch]
	int Level; // [esp+20h] [ebp-28h]
	float Distance; // [esp+24h] [ebp-24h]
	int MyPlayerObject; // [esp+28h] [ebp-20h]
	int Speed; // [esp+30h] [ebp-18h]
	char* Name; // [esp+34h] [ebp-14h]
	int EntityType; // [esp+38h] [ebp-10h]
	int Color; // [esp+3Ch] [ebp-Ch]
	char TypeName[256]; // [esp+40h] [ebp-8h]
	int EntityObject; // [esp+44h] [ebp-4h]
	t_TargetInfoMapNew::iterator it;
	t_TargetInfoMapNew* myMapNew;

	if (isGameBango) {
		myMapNew = reinterpret_cast<t_TargetInfoMapNew*>((void*)EntityIDs);

		if (targetIndex == 0xFFFFFFFF || myMapNew->size() == 0)
			return 0xFFFFFFFF;

		// Begin iteration over entities
		for (it = myMapNew->begin(); it != myMapNew->end(); ++it)
		{

			const int key = it->first;
			const TargetInfo& target = it->second;
			EntityObject = (DWORD)target.m_pTarget;

			if (key == targetIndex)
				return EntityObject;
		}
	}
	return 0xFFFFFFFF;
}

int FindClosestEnemyInRange(float maxRange)
{
	t_TargetInfoMapOld::iterator it;
	t_TargetInfoMapNew::iterator it2;

	t_TargetInfoMapOld* myMapOld;
	t_TargetInfoMapNew* myMapNew;

	int self = *(DWORD*)CGame_Character_m_Master;
	int bestTarget = 0;
	float closestDistance = 999999.0f;

	if (isGameTheHyperNetwork || isGameOldEngine || isGameTiMo || isGameCurel) {
		t_TargetInfoMapOld* myMapOld = reinterpret_cast<t_TargetInfoMapOld*>((void*)EntityIDs);

		if (myMapOld->size() == 0)
			return 0;

		// Begin iteration over entities
		for (it = myMapOld->begin(); it != myMapOld->end(); ++it)
		{
			const int key = it->first;
			const TargetInfo& target = it->second;
			int enemy = (DWORD)target.m_pTarget;

			if (!enemy || enemy == self)
				continue;

			// Verify enemy is attackable
			if (GetEntityType(enemy) != CK_MONSTER)  // IsMonster
				continue;
			if (GetMinHP(enemy) <= 0)  // HP > 0
				continue;
			if (m_iDie(enemy))       // IsDead
				continue;
			if (KGameSys_GetTransformSkillNumber(enemy))       // IsProtected or Invalid
				continue;

			// These calls look like: GetX/Y/Z/State info
			int id = GetId(enemy);
			char* name = (char*)GetName(enemy);
			int level = GetLevel(enemy);
			int nServerX = getXServer(enemy);
			int nServerY = getYServer(enemy);

			float dist = DistanceBetweenEntity(self, enemy);

			if (!IsDeltaGreaterThanScaledMax2(dist, maxRange, 0.00000011920929))
				continue;

			if (IsDeltaGreaterThanScaledMax2(dist, closestDistance, 0.00000011920929))
			{
				closestDistance = dist;
				bestTarget = id;  // `x` likely represents the unit ID or pointer
			}
		}
	} else if (isGameBango) {
		t_TargetInfoMapNew* myMapNew = reinterpret_cast<t_TargetInfoMapNew*>((void*)EntityIDs);

		if (myMapNew->size() == 0)
			return 0;

		// Begin iteration over entities
		for (it2 = myMapNew->begin(); it2 != myMapNew->end(); ++it2)
		{
			const int key = it2->first;
			const TargetInfo& target = it2->second;
			int enemy = (DWORD)target.m_pTarget;

			if (!enemy || enemy == self)
				continue;

			// Verify enemy is attackable
			if (GetEntityType(enemy) != CK_MONSTER)  // IsMonster
				continue;
			if (GetMinHP(enemy) <= 0)  // HP > 0
				continue;
			if (m_iDie(enemy))       // IsDead
				continue;
			if (KGameSys_GetTransformSkillNumber(enemy))       // IsProtected or Invalid
				continue;

			// These calls look like: GetX/Y/Z/State info
			int id = GetId(enemy);
			char* name = (char*)GetName(enemy);
			int level = GetLevel(enemy);
			int nServerX = getXServer(enemy);
			int nServerY = getYServer(enemy);

			float dist = DistanceBetweenEntity(self, enemy);

			if (!IsDeltaGreaterThanScaledMax2(dist, maxRange, 0.00000011920929))
				continue;

			if (IsDeltaGreaterThanScaledMax2(dist, closestDistance, 0.00000011920929))
			{
				closestDistance = dist;
				bestTarget = id;  // `x` likely represents the unit ID or pointer
			}
		}
	}

	return bestTarget;
}

int __cdecl FindClosestTargetOfType(int entityType)
{
	float searchRange; // [esp+28h] [ebp-20h]
	int bestMatchID; // [esp+34h] [ebp-14h]
	float closestDistance; // [esp+38h] [ebp-10h]
	float distance; // [esp+3Ch] [ebp-Ch]
	int selfEntityID; // [esp+40h] [ebp-8h]
	int targetEntityID; // [esp+44h] [ebp-4h]
	t_TargetInfoMapOld::iterator it;
	t_TargetInfoMapNew::iterator it2;

	t_TargetInfoMapOld* myMapOld;
	t_TargetInfoMapNew* myMapNew;

	// Get the ID of the current player/actor
	selfEntityID = *(DWORD*)CGame_Character_m_Master;

	bestMatchID = 0;
	closestDistance = 999999.0f;
	searchRange = (float)dwTargetSearchRangeTab;

	if (isGameTheHyperNetwork || isGameOldEngine || isGameTiMo || isGameCurel) {
		t_TargetInfoMapOld* myMapOld = reinterpret_cast<t_TargetInfoMapOld*>((void*)EntityIDs);

		if (myMapOld->size() == 0)
			return 0;

		// Begin iteration over entities
		for (it = myMapOld->begin(); it != myMapOld->end(); ++it)
		{
			const int key = it->first;
			const TargetInfo& target = it->second;
			targetEntityID = (DWORD)target.m_pTarget;

			if (targetEntityID)
			{
				if (targetEntityID != selfEntityID)
				{
					if (selfEntityID)
					{
						if (GetEntityType(targetEntityID) == entityType)
						{
							int id = GetId(targetEntityID);
							char* name = (char*)GetName(targetEntityID);
							int level = GetLevel(targetEntityID);
							distance = DistanceBetweenEntity(selfEntityID, targetEntityID);

							if (!KGameSys_GetTransformSkillNumber(targetEntityID) && !m_iDie(targetEntityID))
							{
								if (IsDeltaGreaterThanScaledMax2(distance, searchRange, 0.00000011920929))
								{
									if (IsDeltaGreaterThanScaledMax2(distance, closestDistance, 0.00000011920929))
									{
										closestDistance = distance;
										bestMatchID = id;
									}
								}
							}
						}
					}
				}
			}
		}
	} else if (isGameBango) {
		t_TargetInfoMapNew* myMapNew = reinterpret_cast<t_TargetInfoMapNew*>((void*)EntityIDs);

		if (myMapNew->size() == 0)
			return 0;

		// Begin iteration over entities
		for (it2 = myMapNew->begin(); it2 != myMapNew->end(); ++it2)
		{
			const int key = it2->first;
			const TargetInfo& target = it2->second;
			targetEntityID = (DWORD)target.m_pTarget;

			if (targetEntityID)
			{
				if (targetEntityID != selfEntityID)
				{
					if (selfEntityID)
					{
						if (GetEntityType(targetEntityID) == entityType)
						{
							int id = GetId(targetEntityID);
							char* name = (char*)GetName(targetEntityID);
							int level = GetLevel(targetEntityID);
							distance = DistanceBetweenEntity(selfEntityID, targetEntityID);

							if (!KGameSys_GetTransformSkillNumber(targetEntityID) && !m_iDie(targetEntityID))
							{
								if (IsDeltaGreaterThanScaledMax2(distance, searchRange, 0.00000011920929))
								{
									if (IsDeltaGreaterThanScaledMax2(distance, closestDistance, 0.00000011920929))
									{
										closestDistance = distance;
										bestMatchID = id;
									}
								}
							}
						}
					}
				}
			}
		}
	}
	return bestMatchID;
}

void AutoChargeSpinSlash()
{
	if (!dwSpinSlashMaxCharge)
		return;

	if (m_JobNo(*(DWORD*)CGame_Character_m_Master) != PC_KNIGHT)
		return;

	if (*(BYTE*)KGameSys_m_byMortal >= dwSpinSlashMaxCharge)
		return;

	if (!dwAutoChargeRange)
		return;

	int skillsToCheck[] = { 16, 25 };  // Spin Slash, Half Swing
	// 16 - Powerful Upward Slash
	// 25 - Half Swing
	// 17 - Brutal Attack
	// 3 - Lightning Slash
	// 13 - Widening Wound

	DWORD now = GetTickCount();

	int sizeOfSkills = _countof(skillsToCheck);

	for (int i = 0; i < sizeOfSkills; ++i)
	{

		int skillId = skillsToCheck[i];
		if (skillId == 25 && !bUseHalfSwingToCharge)
			continue;

		DWORD* skill = (DWORD*)KMacro_FindSkill(skillId);

		if (!skill)
			continue;

		int enemy = FindClosestEnemyInRange((float)dwAutoChargeRange);
		if (!enemy)
			continue;

		int target = CGame_Character_FindCharacter(enemy, 0);
		if (!target)
			continue;

		if ((skillId == 25 || skillId == 16) && !AutoChargeSpinRangeSpinSlash(skill, target))
			continue;

		if (!IsSkillReady(skill))  // skill ready/usable?
			continue;

		float cooldown = KMacro_CSkill_GetDelayTime((DWORD)skill);

		if (i != (LastSkillIndexAutoChargeSpinSlash % _countof(skillsToCheck)))
			continue;

		if (cooldownsForSkills[skillId] > now || now < globalSkillCooldown + dwGlobalSkillsDelay || isUsingPreSkillAnimation)
			continue;

		if (cooldown < 0) {
			LastSkillIndexAutoChargeSpinSlash = ((i + 1) % _countof(skillsToCheck));
			continue;
		}

		cooldownsForSkills[skillId] = now + 1000 * (int)cooldown;
		Log(false, _XOR_("Charging Skill for Spin Slash skill using: [%s]\n"), KMsg_SkillName(skillId));

		SkillSendPacket(*((BYTE*)SkillPacketId), _XOR_("bbd"), skillId, 1, enemy);

		globalSkillCooldown = now;
		LastSkillIndexAutoChargeSpinSlash = ((i + 1) % _countof(skillsToCheck));

		break;
	}
}

void __cdecl SpamNormalAttacks() {
	int self = *(DWORD*)CGame_Character_m_Master;

	DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);


	if ((!target || target == 0xFFFFFFFF) || !(isValidEntity(target) || isValidEntityPlayer(target)))
		return;

	if (!*(DWORD*)CGame_Character_m_Master || m_iDie(self)) //if player is dead.
		return;

	if (isValidEntity(target) || isValidEntityPlayer(target))
		target = CGame_Character_FindCharacter(GetId(target), 0);
	else
		target = 0;

	if (!target)
		return;

	//Set Target just to be sure.
	if (SetMonsterTargetId && target > 0) {
		ClearTarget();
		SetMonsterTargetId(target);
	}

	if (dwAttackSpamProtection == 0) {
		AttackSendPacket(*(BYTE*)AttackPacketId, _XOR_("bdd"), GetEntityType(target), GetId(target), getZServer(self));
	}
	else if (dwAttackSpamProtection == 1) {
		Vector3 vPick = { getCharCurrentXPosition(target), getCharCurrentZPosition(target), getCharCurrentYPosition(target) };
		KGameSysOnLButtonDown(target, vPick, 0);
	}
}

void __cdecl AttackWithSkill()
{
	//TODO: TIMO CHECK the offsets.
	int self = *(DWORD*)CGame_Character_m_Master;
	DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);

	if (!target || target == 0xFFFFFFFF || !(isValidEntity(target) || isValidEntityPlayer(target)))
		return;

	if (!*(DWORD*)CGame_Character_m_Master || m_iDie(self)) //if player is dead.
		return;

	if (GetPlayerMinMP() < 100) return; //if mana low stop using skills.

	if (isValidEntity(target) || isValidEntityPlayer(target))
		target = CGame_Character_FindCharacter(GetId(target), 0);
	else
		target = 0;
		
	if (!target)
		return;

	//Knight Skills
	std::vector<int> skills = { 16, 25, 17, 3, 13 };
	// 16 - Powerful Upward Slash
	// 25 - Half Swing
	// 17 - Brutal Attack
	// 3 - Lightning Slash
	// 13 - Widening Wound

	int m_byGrade = *(BYTE*)KMainCharInfo_m_byGrade;
	int m_byJob = *(BYTE*)KMainCharInfo_m_byJob;

	// Grade = 1 = Wandering Knight
	//[Just Lightning Slash]
	//Grade = 3 = Apprentice Knight [lvl 30]
	//[Transcendental Blow][Upward Slash]
	//Grade = 7 = Vagabond Swordsman [lvl 50]
	//[Powerful Upward Slash][Brutal Attack][Full Swing]
	//Grade = 11 = Commander [lvl 50]
	//[Widening Wound][???]
	//Grade = 23 = God of Sword [lvl 70]
	//[Nothing] just [Spin Slash] not used here.
	//Grade = 43 = General [lvl 70]
	//[Provocation of Blow]

	/*
	if (m_JobNo(self) == PC_KNIGHT) {
		//Wandering Knight
		if (m_byGrade == 1) {
			skills = { 3 };
			// 3 - Lightning Slash
		}
		//Apprentice Knight [lvl 30]
		if (m_byGrade == 3) {
			skills = { 3, 5, 7 };
			// 3 - Lightning Slash
			// 5 - Transcendental Blow
			// 7 - Upward Slash
		}
		//Vagabond Swordsman [lvl 50]
		if (m_byGrade == 7) {
			skills = { 16, 25, 17, 3, 13 };
			// 16 - Powerful Upward Slash
			// 25 - Half Swing
			// 17 - Brutal Attack
			// 3 - Lightning Slash
			// 13 - Widening Wound
		}

		//Commander [lvl 50]
		if (m_byGrade == 11) {
			skills = { 13, 41, 5, 7, 3 };
			// 13 - Widening Wound
			// 41 - Powerful Widening Wound
			// 5 - Transcendental Blow
			// 7 - Upward Slash
			// 3 - Lightning Slash
		}

		//God of Sword [lvl 70]
		if (m_byGrade == 23) {
			skills = { 16, 25, 17, 3, 13 };
			// 16 - Powerful Upward Slash
			// 25 - Half Swing
			// 17 - Brutal Attack
			// 3 - Lightning Slash
			// 13 - Widening Wound
		}

		//General [lvl 70]
		if (m_byGrade == 43) {
			skills = { 13, 41, 5, 7, 3, 42 };
			// 13 - Widening Wound
			// 41 - Powerful Widening Wound
			// 5 - Transcendental Blow
			// 7 - Upward Slash
			// 3 - Lightning Slash
			// 42 - Provocation of Blow
		}
	} else if (m_JobNo(self) == PC_MAGE) {
		// Scholar
		if (m_byGrade == 1) {
			skills = { 2, 3, 4, 23 };
			//2 - Fire Magic
			//3 - Ice Magic
			//4 - Lightning Magic
			//23 - Lightning Blow
		}

		// Literary Man
		if (m_byGrade == 3) {
			skills = { 2, 3, 4, 23, 9, 24, 25, 27 };
			//2 - Fire Magic
			//3 - Ice Magic
			//4 - Lightning Magic
			//23 - Lightning Blow

			//9 - Shock Wave
			//24 - Splashy Ice
			//25 - Fire Blow
			//27 - Frost
		}

		//Hermit
		if (m_byGrade == 7) {
			skills = { 2, 3, 4, 23, 9, 24, 25, 27, 31, 32, 33, 37, 41, 42, 43, 44, 45, 46, 47, 48 };
			//2 - Fire Magic
			//3 - Ice Magic
			//4 - Lightning Magic
			//23 - Lightning Blow

			//9 - Shock Wave
			//24 - Splashy Ice
			//25 - Fire Blow
			//27 - Frost

			//31 - Lightning Summons
			//32 - Hail
			//33 - Flame Bomb
			//37 - Cold Binding
			//41 - Chain Lightning
			//42 - Thunder
			//43 - Thunder Storm
			//44 - Ice Restriction
			//45 - Ice Storm
			//46 - Explosion
			//47 - Explosive Burst
			//48 - Fire Storm
		}

		//Chairperson of Joong-Bang
		if (m_byGrade == 11) {
			skills = { 2, 3, 4, 23, 9, 24, 25, 27, 36, 40 };
			//2 - Fire Magic
			//3 - Ice Magic
			//4 - Lightning Magic
			//23 - Lightning Blow

			//9 - Shock Wave
			//24 - Splashy Ice
			//25 - Fire Blow
			//27 - Frost

			//36 - Hypnotism
			//40 - Soul Destruction
		}

		//Ascetic
		if (m_byGrade == 23) {
			skills = { 2, 3, 4, 23, 9, 24, 25, 27, 31, 32, 33, 37, 41, 42, 43, 44, 45, 46, 47, 48, 65, 66, 67, 73, 74, 75 };
			//2 - Fire Magic
			//3 - Ice Magic
			//4 - Lightning Magic
			//23 - Lightning Blow

			//9 - Shock Wave
			//24 - Splashy Ice
			//25 - Fire Blow
			//27 - Frost

			//31 - Lightning Summons
			//32 - Hail
			//33 - Flame Bomb
			//37 - Cold Binding
			//41 - Chain Lightning
			//42 - Thunder
			//43 - Thunder Storm
			//44 - Ice Restriction
			//45 - Ice Storm
			//46 - Explosion
			//47 - Explosive Burst
			//48 - Fire Storm

			//65 - Flame Injection
			//66 - Icicle
			//67 - Lightning Arrow
			//73 - Fireball
			//74 - Ice Arrow
			//75 - Thunderbolt
		}

		// Military Adviser
		if (m_byGrade == 43) {
			skills = { 2, 3, 4, 23, 9, 24, 25, 27, 36, 40 };
			//2 - Fire Magic
			//3 - Ice Magic
			//4 - Lightning Magic
			//23 - Lightning Blow

			//9 - Shock Wave
			//24 - Splashy Ice
			//25 - Fire Blow
			//27 - Frost

			//36 - Hypnotism
			//40 - Soul Destruction
		}
	}
	else if (m_JobNo(self) == PC_THIEF) {
		//Wandering Thief [nothing]
		if (m_byGrade == 1) {
			skills = {  };
		}

		//Thief Guild member [lvl 30]
		if (m_byGrade == 3) {
			skills = { 12 };
			// 12 - Dual Shadow
		}

		//Hitman [lvl 50]
		if (m_byGrade == 7) {
			skills = { 12, 14, 16, 17, 18 };
			// 12 - Dual Shadow
			// 14 - Fatal Wound
			// 16 - Vital Strike
			// 17 - Rupture
			// 18 - Final Blow
			// 21 - Suicidal Blow (doesn't work..)
		}

		//I. Swordman [lvl 50]
		if (m_byGrade == 11) {
			skills = { 19, 22, 23 };
			//19 - Spin Attack
			//22 - Armor Breaker
			//23 - Twin Blade Strike
		}

		//Dark Shadow [lvl 70]
		if (m_byGrade == 23) {
			skills = { 19, 22, 23, 36 };
			//19 - Spin Attack
			//22 - Armor Breaker
			//23 - Twin Blade Strike
			//36 - Spin Blade
		}

		//Unearthly Ghost [Lvl 70]
		if (m_byGrade == 43) {
			skills = { 19, 22, 23, 28, 32 };
			//19 - Spin Attack
			//22 - Armor Breaker
			//23 - Twin Blade Strike
			//28 - Lightning Slash
			//32 - Shadow Slash
		}
	}
	else if (m_JobNo(self) == PC_ARCHER) {
		//Wandering Archer
		if (m_byGrade == 1) {
			skills = { 3, 4, 9 };
			//3 - Staggering Blow
			//4 - Passive Attack
			//9 - Heart Breaker
		}

		//Apprentice Archer
		if (m_byGrade == 3) {
			skills = { 3, 4, 9, 6, 13, 14 };
			//3 - Staggering Blow
			//4 - Passive Attack
			//9 - Heart Breaker
			//6 - Flamy Arrow
			//13 - Poison Arrow
			//14 - Blow-up Arrow
		}

		//Expert Archer
		if (m_byGrade == 7) {
			skills = { 3, 4, 9, 6, 13, 14, 16, 21 };
			//3 - Staggering Blow
			//4 - Passive Attack
			//9 - Heart Breaker
			//6 - Flamy Arrow
			//13 - Poison Arrow
			//14 - Blow-up Arrow

			//16 - Focus Shot
			//21 - Mysterious Arrow
		}

		//Imperial Commander
		if (m_byGrade == 11) {
			skills = { 3, 4, 9, 6, 13, 14, 18, 19, 22, 23, 36, 37, 38, 39, 40, 41, 42, 43 };
			//3 - Staggering Blow
			//4 - Passive Attack
			//9 - Heart Breaker
			//6 - Flamy Arrow
			//13 - Poison Arrow
			//14 - Blow-up Arrow

			//18 - Life Absorption
			//19 - Pain
			//22 - Speed of Attack Reducer
			//23 - Sight Interruption
			//36 - Curse of Strength
			//37 - Curse of Health
			//38 - Curse of Agility
			//39 - Curse of Intellegence
			//40 - Curse of Wisdom
			//41 - Curse of Defense
			//42 - Poison Cloud
			//43 - Loss of Confidence
		}

		//God of Bow
		if (m_byGrade == 23) {
			skills = { 3, 4, 9, 6, 13, 14, 16, 21, 47, 51 };
			//3 - Staggering Blow
			//4 - Passive Attack
			//9 - Heart Breaker
			//6 - Flamy Arrow
			//13 - Poison Arrow
			//14 - Blow-up Arrow

			//16 - Focus Shot
			//21 - Mysterious Arrow

			//47 - Arrow rain
			//51 - Combative Spirit
		}

		//Imperial General
		if (m_byGrade == 43) {
			skills = { 3, 4, 9, 6, 13, 14, 18, 19, 22, 23, 36, 37, 38, 39, 40, 41, 42, 43, 49, 50 };
			//3 - Staggering Blow
			//4 - Passive Attack
			//9 - Heart Breaker
			//6 - Flamy Arrow
			//13 - Poison Arrow
			//14 - Blow-up Arrow

			//18 - Life Absorption
			//19 - Pain
			//22 - Speed of Attack Reducer
			//23 - Sight Interruption
			//36 - Curse of Strength
			//37 - Curse of Health
			//38 - Curse of Agility
			//39 - Curse of Intellegence
			//40 - Curse of Wisdom
			//41 - Curse of Defense
			//42 - Poison Cloud
			//43 - Loss of Confidence

			//49 - Arrow Explosion
			//50 - Virulent Arrow
		}
	}
	*/

	skills = GetSkills(m_JobNo(self), m_byGrade);

	struct Candidate {
		int skillId;
		DWORD readyAt; // time it becomes available
		bool repeatSkill;
	};

	std::vector<Candidate> candidates;
	candidates.reserve(skills.size());

	// build candidate list
	for (int skillId : skills) {
		DWORD readyAt = cooldownsForSkills[skillId];
		bool repeatSkill = false;

		// enforce repeat for Knight skill 41
		if (m_JobNo(self) == PC_KNIGHT && skillId == 7 && CurrentKnightMultiSkillUpwardSlashRotation < 2)
			repeatSkill = true;
		if (m_JobNo(self) == PC_KNIGHT && skillId == 9 && CurrentKnightMultiSkillFlashingSlashRotation < 2)
			repeatSkill = true;
		if (m_JobNo(self) == PC_KNIGHT && skillId == 13 && CurrentKnightMultiSkillWideningWoundRotation < 3)
			repeatSkill = true;
		if (m_JobNo(self) == PC_KNIGHT && skillId == 41 && CurrentKnightMultiSkillPowerfulWideningWoundRotation < 3 && strcmp((const char*)KMsg_SkillName(skillId), _XOR_("Surround Slash")) != 0)
			repeatSkill = true;
		if (m_JobNo(self) == PC_KNIGHT && skillId == 41 && bPowerfulWideningWoundLastHitOnly)
			repeatSkill = false;
		if (m_JobNo(self) == PC_KNIGHT && skillId == 15 && !isValidEntityPlayer(target)) //is monster cannot use Shield Attack.
			continue;
		candidates.push_back({ skillId, readyAt, repeatSkill });
	}

	// sort: repeatSkill gets top priority, then earliest-ready time
	std::sort(candidates.begin(), candidates.end(),
		[](const Candidate& a, const Candidate& b) {
			if (a.repeatSkill != b.repeatSkill)
				return a.repeatSkill > b.repeatSkill; // true comes before false
			return a.readyAt < b.readyAt;
	});

	DWORD now = GetTickCount();
	
	// pick first usable
	for (auto& c : candidates) {
		if (now >= c.readyAt &&
			now > globalSkillCooldown + dwGlobalSkillsDelay &&
			!isUsingPreSkillAnimation)
		{
			int skillId = c.skillId;

			if (!(m_JobNo(self) == PC_KNIGHT && skillId == 41 && CurrentKnightMultiSkillPowerfulWideningWoundRotation < 3))
				CGame_Character_Reset_ComboSkill(skillId);            // Sets skill being cast
			CGame_Character_Reset_PileSkill();

			if (m_JobNo(self) == PC_KNIGHT && skillId == 25) { // Special logic for Half Swing
				int skillPtr = KMacro_FindSkill(skillId);
				KMacro_CSkill_SetPileCount(skillPtr, *(BYTE*)KGameSys_m_byMortal);
			}

			if (m_JobNo(self) == PC_KNIGHT && skillId == 7) { // Special logic Upward Slash
				if (CurrentKnightMultiSkillUpwardSlashRotation >= 2)
					CurrentKnightMultiSkillUpwardSlashRotation = 0; //++CurrentKnightMultiSkillUpwardSlashRotation % _countof(KnightUpwardSlash);
				skillId = KnightUpwardSlash[CurrentKnightMultiSkillUpwardSlashRotation];
				//CurrentKnightMultiSkillUpwardSlashRotation = ++CurrentKnightMultiSkillUpwardSlashRotation % _countof(KnightUpwardSlash);
				++CurrentKnightMultiSkillUpwardSlashRotation;
			}

			if (m_JobNo(self) == PC_KNIGHT && skillId == 9) { // Special logic Flashing Slash.
				if (CurrentKnightMultiSkillFlashingSlashRotation >= 2)
					CurrentKnightMultiSkillFlashingSlashRotation = 0; //++CurrentKnightMultiSkillFlashingSlashRotation % _countof(KnightFlashingSlash);
				skillId = KnightFlashingSlash[CurrentKnightMultiSkillFlashingSlashRotation];
				//CurrentKnightMultiSkillFlashingSlashRotation = ++CurrentKnightMultiSkillFlashingSlashRotation % _countof(KnightFlashingSlash);
				++CurrentKnightMultiSkillFlashingSlashRotation;
			}

			if (m_JobNo(self) == PC_KNIGHT && skillId == 13) { // Special logic Widening Wound.
				if (CurrentKnightMultiSkillWideningWoundRotation >= 3)
					CurrentKnightMultiSkillWideningWoundRotation = 0; //++CurrentKnightMultiSkillWideningWoundRotation % _countof(KnightSkillWideningWound);
				skillId = KnightSkillWideningWound[CurrentKnightMultiSkillWideningWoundRotation];
				//CurrentKnightMultiSkillWideningWoundRotation = ++CurrentKnightMultiSkillWideningWoundRotation % _countof(KnightSkillWideningWound);
				++CurrentKnightMultiSkillWideningWoundRotation;
			}

			if (m_JobNo(self) == PC_KNIGHT && skillId == 41 && strcmp((const char*)KMsg_SkillName(skillId), _XOR_("Surround Slash")) != 0) { // Special logic Powerful Widening Wound.
				if (CurrentKnightMultiSkillPowerfulWideningWoundRotation >= 3)
					CurrentKnightMultiSkillPowerfulWideningWoundRotation = 0; //++CurrentKnightMultiSkillPowerfulWideningWoundRotation % _countof(KnightSkillPowerfulWideningWound);
				
				if(bPowerfulWideningWoundLastHitOnly)
					CurrentKnightMultiSkillPowerfulWideningWoundRotation = 2; //++CurrentKnightMultiSkillPowerfulWideningWoundRotation % _countof(KnightSkillPowerfulWideningWound);

				skillId = KnightSkillPowerfulWideningWound[CurrentKnightMultiSkillPowerfulWideningWoundRotation];
				//CurrentKnightMultiSkillPowerfulWideningWoundRotation = ++CurrentKnightMultiSkillPowerfulWideningWoundRotation % _countof(KnightSkillPowerfulWideningWound);
				++CurrentKnightMultiSkillPowerfulWideningWoundRotation;
			}

			int skillPtr = KMacro_FindSkill(skillId);

			if (!skillPtr)
				continue;

			bool ready = false;

			DWORD skillData = 0;

			if (isGameTheHyperNetwork || isGameTiMo)
				skillData = *(DWORD*)(skillPtr + 1032); //good with xea and timo
			else if (isGameCurel)
				skillData = *(DWORD*)(skillPtr + 1020); //good with xea and timo
			else if (isGameOldEngine)
				skillData = *(DWORD*)(skillPtr + 980); //good with old engine
			else if (isGameBango)
				skillData = *(DWORD*)(skillPtr + 860); //good with bango

			//SkillCompare2A_.null()
			if (((unsigned __int8(__thiscall*)(DWORD))(*(DWORD*)(*(DWORD*)(skillData)+24)))(skillData)) //good with xea and timo
			{
				ready = true;
			}
			else
			{
				float skillRange = SkillCompare2(skillPtr); //good with xea and timo
				float rangeLimit = skillRange + 32.0f;
				float dist = DistanceBetweenEntity(self, target);

				if (!KGameSys_GetTransformSkillNumber(target) && !m_iDie(target) &&
					IsDeltaGreaterThanScaledMax2(dist, rangeLimit, 0.00000011920929))
				{
					if (m_JobNo(self) == PC_MAGE)
						dwActionAfterFindingNewTarget = 2; //rightclick
					//Log(false, _XOR_("Skill Range Ready [SkillRange = %f RangeLimit = %f]"), skillRange, rangeLimit);
					ready = true;
				}
			}

			if (m_JobNo(self) != PC_MAGE)
				dwActionAfterFindingNewTarget = 1; //leftclick
			else if (m_JobNo(self) == PC_MAGE)
				dwActionAfterFindingNewTarget = 2; //rightclick


			if (!ready)
				continue;

			//if (isGameTheHyperNetwork || isGameTiMo || isGameCurel) 
				//int skillLevel = KMainCharInfo_LearnSkillLevel(*(int*)(skillPtr + 252)*); //good with xea and timo
			//if (isGameOldEngine) 
				//int skillLevel = KMainCharInfo_LearnSkillLevel(*(int*)(skillPtr + 256)*); //good with xea and timo
			//else if (isGameBango) 
				//int skillLevel = KMainCharInfo_LearnSkillLevel(*(int*)(skillPtr + 224)*); //good with xea and timo

			int skillLevel = KMainCharInfo_LearnSkillLevel(skillId/**(int*)(skillPtr + 252)*/); //good with xea and timo

			int param = 0;

			if (isGameTheHyperNetwork || isGameTiMo) {
				param = skillLevel <= 6
					? *(int*)(skillPtr + 4 * skillLevel + 1044)
					: *(int*)(skillPtr + 1040); //both good with xea and timo
			}
			else if (isGameCurel) {
				param = skillLevel <= 6
					? *(int*)(skillPtr + 4 * skillLevel + 1032)
					: *(int*)(skillPtr + 1028); //both good with xea and timo
			}
			else if (isGameOldEngine) {
				param = skillLevel <= 6
					? *(int*)(skillPtr + 4 * skillLevel + 992)
					: *(int*)(skillPtr + 988); //both good with xea and timo
			}
			else if (isGameBango) {
				param = skillLevel <= 6
					? *(int*)(skillPtr + 4 * skillLevel + 872)
					: *(int*)(skillPtr + 4 * 3 + 856); //both good with xea and timo
			}

			//delay1
			float compare3 = !g_SkillAnimations[m_JobNo(self)][skillId] ? SkillCompare3(skillPtr) : g_SkillAnimations[m_JobNo(self)][skillId];
			//delay2
			float compare4 = !g_SkillCooldowns[m_JobNo(self)][skillId] ? KMacro_CSkill_EvaluateParameter(skillPtr, param) : g_SkillCooldowns[m_JobNo(self)][skillId];

			//Invalid skill.
			if (skillLevel == 0 || compare4 < 0.0f)
				continue;

			//Low mana
			if (SkillCompare1((DWORD)skillPtr) > *(DWORD*)KGameSys_m_nMP)
				continue;

			Log(false, _XOR_("Using Skill: [%d] Skill: %s [Compare0 = %f][Compare1 = %f][Compare2: %f][Compare3: %f][Compare4 = %f]\n"), skillId, KMsg_SkillName(skillId), SkillCompare0(skillPtr), SkillCompare1(skillPtr), SkillCompare2(skillPtr), compare3, compare4);
			cooldownsForSkills[skillId] = now + (DWORD)compare4;
			
			if (SetMonsterTargetId && target > 0) {
				ClearTarget();
				SetMonsterTargetId(target);             // Possibly sets target
			}

			if (m_JobNo(self) == PC_KNIGHT && skillId == 5) { // Transcendental blow
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
				}).detach();
			} else if (m_JobNo(self) == PC_KNIGHT && skillId == 9) { // Flashing slash
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
				}).detach();
			} else if (m_JobNo(self) == PC_KNIGHT && skillId == 38) { // Spin Slash
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
			} else if (m_JobNo(self) == PC_MAGE && skillId == 2) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 3) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 4) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 23) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 24) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 25) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 27) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 31) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 32) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 33) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3 + 100));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 37) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 41) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 42) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 43) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					if (SendStopMove)
						SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 0xFF, 0x01, 0xFF);
					SkillAOESendPacket(*(BYTE*)SkillAOEPacketId, _XOR_("bdd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master));
					isUsingPreSkillAnimation = false;
					/*if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)))
						doActionToClosestTarget();
					*/
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 44) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 45) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					if (SendStopMove)
						SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 0xFF, 0x01, 0xFF);
					SkillAOESendPacket(*(BYTE*)SkillAOEPacketId, _XOR_("bdd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master));
					isUsingPreSkillAnimation = false;
					/*if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)))
						doActionToClosestTarget();
					*/
				}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 46) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 47) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					if (SendStopMove)
						SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 0xFF, 0x01, 0xFF);
					SkillAOESendPacket(*(BYTE*)SkillAOEPacketId, _XOR_("bdd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master));
					isUsingPreSkillAnimation = false;
					/*if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)))
						doActionToClosestTarget();
					*/
				}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 48) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					if (SendStopMove)
						SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 0xFF, 0x01, 0xFF);
					SkillAOESendPacket(*(BYTE*)SkillAOEPacketId, _XOR_("bdd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master));
					isUsingPreSkillAnimation = false;
					/*if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)))
						doActionToClosestTarget();
					*/
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 36) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 40) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 65) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					std::thread([=]() {
						std::this_thread::sleep_for(std::chrono::milliseconds(4000));
						isStopMovementSkill = false;
						}).detach();
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 66) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
					isUsingPreSkillAnimation = false;
					std::thread([=]() {
						std::this_thread::sleep_for(std::chrono::milliseconds(5000));
						isStopMovementSkill = false;
						}).detach();
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 67) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 73) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 74) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 75) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_THIEF && skillId == 36) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
					isUsingPreSkillAnimation = false;
					std::thread([=]() {
						std::this_thread::sleep_for(std::chrono::milliseconds(4000));
						isStopMovementSkill = false;
						}).detach();
					}).detach();
			}
			else if (m_JobNo(self) == PC_THIEF && skillId == 28) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					isStopMovementSkill = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_THIEF && skillId == 32) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					std::thread([=]() {
						std::this_thread::sleep_for(std::chrono::milliseconds(4000));
						isStopMovementSkill = false;
						}).detach();
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 3) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 9) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 6) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 13) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					if (GetItemAmountByItemId(360) > 0)
						SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbdd"), skillId, GetEntityType(target), GetId(target), GetDBItemIdByItemId(360));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 14) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 16) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				ClearTarget();
				PreSkillFocusShotSendPacket(*(BYTE*)PreSkillFocusShotPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((dwNoChargeFocusShot == compare3 ? (DWORD)compare3 : dwNoChargeFocusShot)));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					isStopMovementSkill = false;
					/*if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)))
						doActionToClosestTarget();
					*/
				}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 19) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 23) {
				isUsingPreSkillAnimation = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 42) {
				isUsingPreSkillAnimation = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					if (SendStopMove)
						SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 0xFF, 0x01, 0xFF);
					SkillAOESendPacket(*(BYTE*)SkillAOEPacketId, _XOR_("bdd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master));
					isUsingPreSkillAnimation = false;
					/*if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)))
						doActionToClosestTarget();
					*/
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 47) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				ClearTarget();
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					if (SendStopMove)
						SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), 1, 0, 1);
					SkillAOESendPacket(*(BYTE*)SkillAOEPacketId, _XOR_("bdd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master));
					isUsingPreSkillAnimation = false;
					std::thread([=]() {
						std::this_thread::sleep_for(std::chrono::milliseconds(8000));
						isStopMovementSkill = false;
					}).detach();
					/*if (!isValidEntity((isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked)))
						doActionToClosestTarget();
					*/
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 51) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					isStopMovementSkill = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 49) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					isStopMovementSkill = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_ARCHER && skillId == 50) {
				isUsingPreSkillAnimation = true;
				isStopMovementSkill = true;
				PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetId(target));
				std::thread([=]() {
					std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
					SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
					isUsingPreSkillAnimation = false;
					isStopMovementSkill = false;
					}).detach();
			}
			else if (m_JobNo(self) == PC_KNIGHT && skillId == 93) {
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
			}
			else if (m_JobNo(self) == PC_THIEF && skillId == 91) {
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
			}
			else if (m_JobNo(self) == PC_THIEF && skillId == 93) {
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 91) {
				SkillAOE2SendPacket(*(BYTE*)SkillAOE2PacketId, _XOR_("bddd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master), getZServer(*(DWORD*)CGame_Character_m_Master));
			}
			else if (m_JobNo(self) == PC_MAGE && skillId == 93) {
				SkillAOE2SendPacket(*(BYTE*)SkillAOE2PacketId, _XOR_("bddd"), skillId, getXServer(*(DWORD*)CGame_Character_m_Master), getYServer(*(DWORD*)CGame_Character_m_Master), getZServer(*(DWORD*)CGame_Character_m_Master));
			}
			else {
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(target), GetId(target));
			}

			globalSkillCooldown = now;
			break;
		}
	}
}

void __cdecl AutoRebuff()
{
	int self = *(DWORD*)CGame_Character_m_Master;
	DWORD target = (isGameBango ? GetBangoTargetPointer(*(DWORD*)CGame_Character_m_Target_Clicked) : *(DWORD*)CGame_Character_m_Target_Clicked);
	if (!target || target == 0xFFFFFFFF)
		return;

	//Knight Skills
	std::vector<int> skills = { 10, 24 };
	//10 - Increasing Concentration
	//24 - Berserk
	int m_byGrade = *(BYTE*)KMainCharInfo_m_byGrade;
	int m_byJob = *(BYTE*)KMainCharInfo_m_byJob;
	//Grade = 1 = Wandering Knight
	//Nothing
	//Grade = 3 = Apprentice Knight [Lvl 30]
	//[Increasing Concentration]
	//Grade = 7 = Vagabond Swordsman [Lvl 50]
	//[Berserk]
	//Grade 11 = Commander [Lvl 50]
	//[Force of Defense][Call of Defense]
	//Grade 23 = God of Sword [lvl 70]
	//Nothing
	//Grade 43 = General [lvl 70]
	//[Perfect Defense]

	/*
	if (m_JobNo(self) == PC_KNIGHT) {
		//Wandering Knight [Lvl 1]
		if (m_byGrade == 1) {
			skills = { 10 };
			//10 - Increasing Concentration
		}

		//Apprentice Knight [lvl 30]
		if (m_byGrade == 3) {
			skills = { 10 };
			//10 - Increasing Concentration
		}

		//Vagabond Swordsman [lvl 50]
		if (m_byGrade == 7) {
			skills = { 10, 24 };
			//10 - Increasing Concentration
			//24 - Berserk
		}
		//Commander [lvl 50]
		if (m_byGrade == 11) {
			skills = { 18, 19, 10 };
			//18 - Force of Defense
			//19 - Call of Defense
			//10 - Increasing Concentration
		}

		//God of Sword [Lvl 70]
		if (m_byGrade == 23) {
			skills = { 10, 24 };
			//10 - Increasing Concentration
			//24 - Berserk
		}

		//General [Lvl 70]
		if (m_byGrade == 43) {
			skills = { 10, 18, 19, 40 };
			//10 - Increasing Concentration
			//18 - Force of Defense
			//19 - Call of Defense
			//40 - Perfect Defense
		}
	}
	else if (m_JobNo(self) == PC_THIEF) {
		//Wandering Thief [nothing]
		if (m_byGrade == 1) {
			skills = { };
		}

		//Thief Guild member [lvl 30]
		if (m_byGrade == 3) {
			skills = { };
		}

		//Hitman [lvl 50]
		if (m_byGrade == 7) {
			skills = { };
		}

		//I. Swordman [lvl 50]
		if (m_byGrade == 11) {
			skills = { 13, 20, 63 };
			//13 - Dance of Killing
			//20 - Counter attack 
			//63 - Counter offensive
		}

		//Dark Shadow [lvl 70]
		if (m_byGrade == 23) {
			skills = { };
		}

		//Unearthly Ghost [Lvl 70]
		if (m_byGrade == 43) {
			skills = { 13, 20, 63 };
			//13 - Dance of Killing
			//20 - Counter attack 
			//63 - Counter offensive
		}
	}
	else if (m_JobNo(self) == PC_ARCHER) {
		//Wandering Archer
		if (m_byGrade == 1) {
			skills = {  };
		}

		//Apprentice Archer
		if (m_byGrade == 3) {
			skills = { 10 };
			//10 - Muscle Solidation
		}

		//Expert Archer
		if (m_byGrade == 7) {
			skills = { 10, 24, 25, 26, 28, 29 };
			//10 - Muscle Solidation
			//24 - Lightning Resistance
			//25 - Ice Resistance
			//26 - Fire Resistance
			//28 - Curse Resistance
			//29 - Non-Attribution Resistance
		}

		//Imperial Commander
		if (m_byGrade == 11) {
			skills = { 10 };
			//10 - Muscle Solidation
		}

		//God of Bow
		if (m_byGrade == 23) {
			skills = { 10, 24, 25, 26, 28, 29 };
			//10 - Muscle Solidation
			//24 - Lightning Resistance
			//25 - Ice Resistance
			//26 - Fire Resistance
			//28 - Curse Resistance
			//29 - Non-Attribution Resistance
		}

		//Imperial General
		if (m_byGrade == 43) {
			skills = { 10 };
			//10 - Muscle Solidation
		}
	}
	else if (m_JobNo(self) == PC_MAGE) {
		// Scholar
		if (m_byGrade == 1) {
			skills = {  };
		}

		//Literary Man
		if (m_byGrade == 3) {
			skills = { 15, 26 };
			//15 - Meditation
			//26 - Speed Up
		}

		//Hermit
		if (m_byGrade == 7) {
			skills = { 15, 26, 38 };
			//15 - Meditation
			//26 - Speed Up
			//38 - Refining Weapon
		}

		//Chairperson of Joong-Bang
		if (m_byGrade == 11) {
			skills = { 15, 26, 39, 49, 50, 51, 52, 53, 76 };
			//15 - Meditation
			//26 - Speed Up
			//39 - Defense Improvement
			//49 - Blessing of Strength
			//50 - Blessing of Health
			//51 - Blessing of Agility
			//52 - Blessing of Intelligence
			//53 - Increase of Critical Hit
			//76 - Counter Damage
		}

		//Ascetic
		if (m_byGrade == 23) {
			skills = { 15, 26, 38 };
			//15 - Meditation
			//26 - Speed Up
			//38 - Refining Weapon
		}

		// Military Adviser
		if (m_byGrade == 43) {
			skills = { 15, 26, 39, 49, 50, 51, 52, 53, 76, 69, 72 };
			//15 - Meditation
			//26 - Speed Up
			//39 - Defense Improvement
			//49 - Blessing of Strength
			//50 - Blessing of Health
			//51 - Blessing of Agility
			//52 - Blessing of Intelligence
			//53 - Increase of Critical Hit
			//76 - Counter Damage
			//69 - Blessing [buff]
			//72 - Therapeutic touch
		}
	}
	*/

	skills = GetBuffs(m_JobNo(self), m_byGrade);
	DWORD now = GetTickCount();

	for (int i = 0; i < skills.size(); ++i)
	{
		int skillId = skills[i];
		int skillPtr = KMacro_FindSkill(skillId);

		if (!skillPtr)
			continue;

		bool ready = false;

		DWORD skillData = 0;

		if(isGameTheHyperNetwork || isGameTiMo)
			skillData = *(DWORD*)(skillPtr + 1032); //good with xea and timo
		else if (isGameCurel)
			skillData = *(DWORD*)(skillPtr + 1020); //good with xea and timo
		else if (isGameOldEngine)
			skillData = *(DWORD*)(skillPtr + 980); //good with old engine
		else if (isGameBango)
			skillData = *(DWORD*)(skillPtr + 860); //good with bango

		int skillLevel = 0;
		if (isGameTheHyperNetwork || isGameTiMo || isGameCurel)
			skillLevel = KMainCharInfo_LearnSkillLevel(*(int*)(skillPtr + 252)); //good with xea and timo
		else if (isGameOldEngine) 
			skillLevel = KMainCharInfo_LearnSkillLevel(*(int*)(skillPtr + 256)); //good with xea and timo
		else if (isGameBango) 
			skillLevel = KMainCharInfo_LearnSkillLevel(*(int*)(skillPtr + 224)); //good with xea and timo

		int param = 0;

		if (isGameTheHyperNetwork || isGameTiMo) {
			param = skillLevel <= 6
				? *(int*)(skillPtr + 4 * skillLevel + 1044)
				: *(int*)(skillPtr + 1040); //both good with xea and timo
		} else if (isGameCurel) {
			param = skillLevel <= 6
				? *(int*)(skillPtr + 4 * skillLevel + 1032)
				: *(int*)(skillPtr + 1028); //both good with xea and timo
		} else if (isGameOldEngine) {
			param = skillLevel <= 6
				? *(int*)(skillPtr + 4 * skillLevel + 992)
				: *(int*)(skillPtr + 988); //both good with xea and timo
		} else if (isGameBango) {
			param = skillLevel <= 6
				? *(int*)(skillPtr + 4 * skillLevel + 872)
				: *(int*)(skillPtr + 4 * 3 + 856); //both good with xea and timo
		}

		//delay1
		float compare3 = !g_SkillAnimations[m_JobNo(self)][skillId] ? SkillCompare3(skillPtr) : g_SkillAnimations[m_JobNo(self)][skillId];
		//delay2
		float compare4 = !g_SkillCooldowns[m_JobNo(self)][skillId] ? KMacro_CSkill_EvaluateParameter(skillPtr, param) : g_SkillCooldowns[m_JobNo(self)][skillId];

		if (i != (LastSkillIndexAutoReBuff % skills.size()))
			continue;

		if (cooldownsForSkills[skillId] > now || now < globalSkillCooldown + dwGlobalSkillsDelay || isUsingPreSkillAnimation)
			continue;

		if (skillLevel == 0 || compare4 < 0.0f) {
			LastSkillIndexAutoReBuff = ((i + 1) % skills.size());
			continue;
		}

		if (m_JobNo(self) == PC_MAGE && (skillId >= 17 && skillId <= 21) || skillId == 63) {
			//Cycle to find best Defensive Incantation 1-6
			DWORD DefensiveIncantationSkills[] = { 63, 21, 20, 19, 18, 17 };
			for (int skill = 0; skill < _countof(DefensiveIncantationSkills); skill++) {
				skillLevel = KMainCharInfo_LearnSkillLevel(DefensiveIncantationSkills[skill]); //good with xea and timo

				if (skillLevel == 0)
					continue;

				skillId = DefensiveIncantationSkills[skill];
				break;
			}
		}

		Log(false, _XOR_("Using Buff Skill: [%d] Skill: %s [Compare0 = %f][Compare1 = %f][Compare2: %f][Compare3: %f][Compare4 = %f]\n"), skillId, KMsg_SkillName(skillId), SkillCompare0(skillPtr), SkillCompare1(skillPtr), SkillCompare2(skillPtr), compare3, compare4);

		cooldownsForSkills[skillId] = now + (DWORD)compare4;

		if (m_JobNo(self) == PC_MAGE && skillId == 17) {
			isUsingPreSkillAnimation = true;
			ClearTarget();
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)900000; //30 minute cooldown.
			}).detach();
		} else if (m_JobNo(self) == PC_MAGE && skillId == 18) {
			isUsingPreSkillAnimation = true;
			ClearTarget();
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)900000; //30 minute cooldown.
			}).detach();
		} else if (m_JobNo(self) == PC_MAGE && skillId == 19) {
			isUsingPreSkillAnimation = true;
			ClearTarget();
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)900000; //30 minute cooldown.
			}).detach();
		} else if (m_JobNo(self) == PC_MAGE && skillId == 20) {
			isUsingPreSkillAnimation = true;
			ClearTarget();
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)900000; //30 minute cooldown.
			}).detach();
		} else if (m_JobNo(self) == PC_MAGE && skillId == 21) {
			isUsingPreSkillAnimation = true;
			ClearTarget();
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)900000; //30 minute cooldown.
			}).detach();
		} else if (m_JobNo(self) == PC_MAGE && skillId == 63) {
			isUsingPreSkillAnimation = true;
			ClearTarget();
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)900000; //30 minute cooldown.
			}).detach();
		} else if (m_JobNo(self) == PC_MAGE && skillId == 64) {
			SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
		} else if (m_JobNo(self) == PC_MAGE && skillId == 26) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		} else if (m_JobNo(self) == PC_MAGE && skillId == 38) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 39) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 49) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 50) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 51) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 52) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 53) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)1800000; //30 minute cooldown.
			}).detach();
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 69) {
			SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
		}
		else if (m_JobNo(self) == PC_MAGE && skillId == 72) {
			isUsingPreSkillAnimation = true;
			PreSkillSendPacket(*(BYTE*)PreSkillPacketId, _XOR_("bd"), skillId, GetMyPlayerId());
			std::thread([=]() {
				std::this_thread::sleep_for(std::chrono::milliseconds((DWORD)compare3));
				SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, GetEntityType(self), GetId(self));
				isUsingPreSkillAnimation = false;
				cooldownsForSkills[skillId] = now + (DWORD)compare4;
			}).detach();
		} else {
			SkillBuffPacket(*(BYTE*)SkillBuffPacketId, _XOR_("b"), skillId);
		}

		globalSkillCooldown = now;
		LastSkillIndexAutoReBuff = ((i + 1) % skills.size());

		break;
	}
}

void __cdecl AutoUseItems()
{
	for (auto& drop : useInventoryItems) {
		int& itemIndex = std::get<0>(drop);
		int& itemCooldown = std::get<1>(drop);
		int& itemLastUseDelay = std::get<2>(drop);

		if (itemIndex == 0 || itemCooldown == 0) continue;

		int TickCount = GetTickCount();
		if (TickCount - itemLastUseDelay >= (DWORD)itemCooldown)
		{
			DWORD databaseItemId = GetDBItemIdByItemId(itemIndex);

			if (databaseItemId != 0 && C2S_USE_ITEM_PACKETTYPE) {
#ifdef DEBUGMODE
				Log(false, _XOR_("Use item Packet Type: [%X]\n"), C2S_USE_ITEM_PACKETTYPE);
#endif
				UseItemPacket(C2S_USE_ITEM_PACKETTYPE, _XOR_("d"), databaseItemId);
				AddInfoMessage(255, _XOR_("[Use Item][%d]"), itemIndex);
			}

			itemLastUseDelay = TickCount;
			break;
		}
	}
}

void __cdecl AutoPimpItem()
{
	if (donePimping)
	{
		donePolish = false;
		donePimping = false;
	}

	int polishStoneIID = GetDBItemIdByItemId(481); //Polishing Stone

	int talismanIID = 0;

	if(!talismanIID)
		talismanIID = GetDBItemIdByItemId(218); //Attack Talisman

	if (!talismanIID)
		talismanIID = GetDBItemIdByItemId(219); //Magic Talisman

	if (!talismanIID)
		talismanIID = GetDBItemIdByItemId(220); //Talisman of Accaracy

	if (!talismanIID)
		talismanIID = GetDBItemIdByItemId(221); //Talsiman of Defense

	if (!talismanIID)
		talismanIID = GetDBItemIdByItemId(222); //Talisman of Evasion

	pimpItemIID = GetDBItemIdByItemId(pimpItemItemId);

	if (pimpItemIID == 0)
		return;

	if (!donePolish && polishStoneIID && talismanIID && pimpItemIID) {
		donePolish = true;
		std::thread([=]() {
			int polishStoneIID = GetDBItemIdByItemId(481);
			if (polishStoneIID) {
				//Polish Stone
				UseOnItemSendPacket(*(BYTE*)useOnItemPacketId, _XOR_("dd"), polishStoneIID, pimpItemIID);
				AddInfoMessage(0xFFFE, _XOR_("[Polished Item: %s with Polishing Stone]"), KMsg_Get(pimpItemItemId));
				donePolish2 = true;

				//Pimp Item
				std::thread([=]() {
					int talismanIID = 0;
					int talismanItemId = 0;
					if (!talismanIID) {
						talismanIID = GetDBItemIdByItemId(218); //Attack Talisman
						talismanItemId = 218;
					}
					if (!talismanIID) {
						talismanIID = GetDBItemIdByItemId(219); //Magic Talisman
						talismanItemId = 219;
					}
					if (!talismanIID) {
						talismanIID = GetDBItemIdByItemId(220); //Talisman of Accaracy
						talismanItemId = 220;
					}
					if (!talismanIID) {
						talismanIID = GetDBItemIdByItemId(221); //Talsiman of Defense
						talismanItemId = 221;
					}
					if (!talismanIID) {
						talismanIID = GetDBItemIdByItemId(222); //Talisman of Evasion
						talismanItemId = 222;
					}
					if (donePolish && donePolish2 && polishStoneIID && talismanIID && talismanItemId && pimpItemIID) {
						std::this_thread::sleep_for(std::chrono::milliseconds(dwAutoPimpDelay));
						UseOnItemSendPacket(*(BYTE*)useOnItemPacketId, _XOR_("dd"), talismanIID, pimpItemIID);
						AddInfoMessage(0xFF00, _XOR_("[Pimped Item: %s with %s]"), KMsg_Get(pimpItemItemId), KMsg_Get(talismanItemId));
						donePimping = true;
						donePolish = false;
						donePolish2 = false;
					}
				}).detach();
			}
		}).detach();
	}
}

double __cdecl DistanceBetweenEntity(int player, int target)
{
	float dx = getCharCurrentXPosition(player) - getCharCurrentXPosition(target);
	float dy = getCharCurrentYPosition(player) - getCharCurrentYPosition(target);
	return static_cast<double>(sqrtf(dx * dx + dy * dy));
}

int __cdecl DifferenceCoord(int x1, int x2)
{
	return x1 - x2;
}

int __cdecl DistanceCoord(int x1, int x2)
{
	int dx = x1 - x2;
	return abs(dx);
}

static double DistanceBetween3D(int x, int y, int z, int x2, int y2, int z2)
{
	return std::hypot(
		DifferenceCoord(x, x2),
		DifferenceCoord(y, y2),
		DifferenceCoord(z, z2)
	);
}

int __cdecl Distance(int x1, int x2, int y1, int y2)
{
	int dx = x1 - x2;
	int dy = y1 - y2;
	return (int)sqrt(static_cast<double>(dx * dx + dy * dy));
}

float __stdcall DistanceFloat(float a1, float a2, float a3, float a4)
{
	float dx = a1 - a3;
	float dy = a2 - a4;
	return sqrtf(dx * dx + dy * dy);
}

bool __cdecl IsDeltaGreaterThanScaledMax(float a1, float a2, float scale)
{
	float a1_; // [esp+8h] [ebp-10h]
	float a2_; // [esp+Ch] [ebp-Ch]
	float result; // [esp+14h] [ebp-4h]

	a1_ = fabsf(a1);
	a2_ = fabsf(a2);
	if (a2_ <= a1_)
		result = fabsf(a1);
	else
		result = fabsf(a2);
	return (float)(a1 - a2) > (float)(result * scale);
}

bool __cdecl IsDeltaGreaterThanScaledMax2(float a1, float a2, float scale)
{
	float a1_; // [esp+8h] [ebp-10h]
	float a2_; // [esp+Ch] [ebp-Ch]
	float result; // [esp+14h] [ebp-4h]

	a1_ = fabsf(a1);
	a2_ = fabsf(a2);
	if (a2_ <= a1_)
		result = fabsf(a1);
	else
		result = fabsf(a2);
	return (float)(a2 - a1) > (float)(result * scale);
}

int __cdecl GetEntityType(int a1)
{
	//Xea = 18136
	//Old Engine = 18117
	//Timo = 18228
	//Curel = 18120
	//Bango = 18109

	if(isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18136)) ? *(DWORD*)(a1 + 18136) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18120)) ? *(DWORD*)(a1 + 18120) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18117)) ? *(BYTE*)(a1 + 18117) : 0;
	else if(isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18228)) ? *(DWORD*)(a1 + 18228) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18109)) ? *(BYTE*)(a1 + 18109) : 0;
}

int __cdecl GetId(int a1)
{
	//xea 17476
	//Old Engine 17460
	//timo 17476
	//Curel 17460
	//bango 17456

	if(isGameTheHyperNetwork || isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 17476)) ? *(DWORD*)(a1 + 17476) : 0;
	else if (isGameOldEngine || isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 17460)) ? *(DWORD*)(a1 + 17460) : 0;
	else if(isGameBango)
		return !IsBadReadPtr((void*)(a1 + 17456)) ? *(DWORD*)(a1 + 17456) : 0;
}

int __cdecl GetMyPlayerId()
{
	if (!IsBadReadPtr((void*)CGame_Character_m_Master) ? *(DWORD*)CGame_Character_m_Master : 0)
		return GetId(!IsBadReadPtr((void*)CGame_Character_m_Master) ? *(DWORD*)CGame_Character_m_Master : 0);
	else
		return 0;
}
//up to here
int __cdecl GetName(int a1)
{
	//xea 17608
	//Old Engine 17592
	//timo 17700
	//Curel 17592
	//bango 17584
	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 17608)) ? *(DWORD*)(a1 + 17608) : 0;
	else if (isGameOldEngine || isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 17592)) ? *(DWORD*)(a1 + 17592) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 17700)) ? *(DWORD*)(a1 + 17700) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 17584)) ? *(DWORD*)(a1 + 17584) : 0;
}

int __cdecl getKMacroCode(int a1)
{
	//good with xea and timo
	//Find @ KGameSys::GetMonsterNameColor
	//xea 17468
	//Old Engine 17452
	//timo 17468
	//Curel 17452
	//bango 17448

	if(isGameTheHyperNetwork || isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 17468)) ? *(DWORD*)(a1 + 17468) : 0;
	else if (isGameOldEngine || isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 17452)) ? *(DWORD*)(a1 + 17452) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 17448)) ? *(DWORD*)(a1 + 17448) : 0;
}

int __cdecl GetMinHP(int a1)
{
	//xea 18268
	//old engine 18244
	//timo 18360
	//Curel 18252
	//bango 18236

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18268)) ? *(DWORD*)(a1 + 18268) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18244)) ? *(DWORD*)(a1 + 18244) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18360)) ? *(DWORD*)(a1 + 18360) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18252)) ? *(DWORD*)(a1 + 18252) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18236)) ? *(DWORD*)(a1 + 18236) : 0;
}

int __cdecl GetMaxHP(int a1)
{
	//xea 18272
	//Old engine 18248
	//timo 18364
	//Curel 18256
	//bango 18240

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18272)) ? *(DWORD*)(a1 + 18272) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18248)) ? *(DWORD*)(a1 + 18248) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18364)) ? *(DWORD*)(a1 + 18364) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18256)) ? *(DWORD*)(a1 + 18256) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18240)) ? *(DWORD*)(a1 + 18240) : 0;
}

int __cdecl GetLevel(int a1)
{
	//good with xea and timo
	//Find @ KGameSys::GetMonsterNameColor
	//pTarget->m_pKMacroCode->levelno

	//xea 88
	//old engine 88
	//timo 88
	//Curel 88
	//bango 76

	if(isGameTheHyperNetwork || isGameOldEngine || isGameTiMo || isGameCurel)
		return !IsBadReadPtr((void*)a1) ? *(DWORD*)(getKMacroCode(a1) + 88) : 0; //levelno
	else if (isGameBango)
		return !IsBadReadPtr((void*)a1) ? *(DWORD*)(getKMacroCode(a1) + 76) : 0; //levelno
}

int __cdecl GetSpeed(int a1)
{
	//xea 19444
	//old engine 19428
	//timo 19540
	//Curel 19428
	//bango 19412

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 19444)) ? *(DWORD*)(a1 + 19444) : 0;
	else if (isGameOldEngine || isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 19428)) ? *(DWORD*)(a1 + 19428) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 19540)) ? *(DWORD*)(a1 + 19540) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 19412)) ? *(DWORD*)(a1 + 19412) : 0;
}

void __cdecl SetSpeed(int a1, int newSpeed)
{
	//xea 19444
	//old engine 19428
	//timo 19540
	//Curel 19428
	//bango 19412

	if (isGameTheHyperNetwork && !IsBadReadPtr((void*)(a1 + 19444)))
		*(DWORD*)(a1 + 19444) = newSpeed;
	else if ((isGameOldEngine || isGameCurel) && !IsBadReadPtr((void*)(a1 + 19428)))
		*(DWORD*)(a1 + 19428) = newSpeed;
	else if (isGameTiMo && !IsBadReadPtr((void*)(a1 + 19540)))
		*(DWORD*)(a1 + 19540) = newSpeed;
	else if (isGameBango && !IsBadReadPtr((void*)(a1 + 19412)))
		*(DWORD*)(a1 + 19412) = newSpeed;
}

int __cdecl m_n64MState(int a1)
{
	//xea 18328
	//old engine 18304
	//timo 18416
	//Curel 18312
	//bango 18296

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18328)) ? *(DWORD*)(a1 + 18328) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18304)) ? *(DWORD*)(a1 + 18304) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18416)) ? *(DWORD*)(a1 + 18416) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18312)) ? *(DWORD*)(a1 + 18312) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18296)) ? *(DWORD*)(a1 + 18296) : 0;
}

int __cdecl m_n64MState2(int a1)
{
	//xea 18332
	//old engine 18308
	//timo 18420
	//Curel 18316
	//bango 18300

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18332)) ? *(DWORD*)(a1 + 18332) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18308)) ? *(DWORD*)(a1 + 18308) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18420)) ? *(DWORD*)(a1 + 18420) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18316)) ? *(DWORD*)(a1 + 18316) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18300)) ? *(DWORD*)(a1 + 18300) : 0;
}

int __cdecl m_iDie(int a1)
{
	//xea 18364
	//old engine 18340
	//timo 18452
	//Curel 18348
	//bango 18332

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18364)) ? *(DWORD*)(a1 + 18364) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18340)) ? *(DWORD*)(a1 + 18340) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18452)) ? *(DWORD*)(a1 + 18452) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18348)) ? *(DWORD*)(a1 + 18348) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18332)) ? *(DWORD*)(a1 + 18332) : 0;
}

int __cdecl m_JobNo(int a1)
{
	//xea 20672
	//old engine 20656
	//timo 20768
	//Curel 20656
	//bango 20608

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 20672)) ? *(DWORD*)(a1 + 20672) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 20656)) ? *(DWORD*)(a1 + 20656) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 20768)) ? *(DWORD*)(a1 + 20768) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 20656)) ? *(DWORD*)(a1 + 20656) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 20608)) ? *(DWORD*)(a1 + 20608) : 0;
}

float __cdecl getCharCurrentXPosition(int a1)
{
	//xea 18156
	//old engine 18156
	//timo 18248
	//Curel = 18140
	//bango 18124

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18156)) ? *(float*)(a1 + 18156) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18156)) ? *(float*)(a1 + 18156) : 0.0f;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18248)) ? *(float*)(a1 + 18248) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18140)) ? *(float*)(a1 + 18140) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18124)) ? *(float*)(a1 + 18124) : 0.0f;
}

float __cdecl getCharCurrentYPosition(int a1)
{
	//xea 18164
	//old engine 18164
	//timo 18256
	//Curel 18148
	//bango 18132

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18164)) ? *(float*)(a1 + 18164) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18164)) ? *(float*)(a1 + 18164) : 0.0f;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18256)) ? *(float*)(a1 + 18256) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18148)) ? *(float*)(a1 + 18148) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18132)) ? *(float*)(a1 + 18132) : 0.0f;
}

float __cdecl getCharCurrentZPosition(int a1)
{
	//xea 18160
	//old engine 18160
	//timo 18252
	//Curel 18144
	//bango 18128

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18160)) ? *(float*)(a1 + 18160) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18160)) ? *(float*)(a1 + 18160) : 0.0f;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18252)) ? *(float*)(a1 + 18252) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18144)) ? *(float*)(a1 + 18144) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18128)) ? *(float*)(a1 + 18128) : 0.0f;
}

float __cdecl getServerZPosition(int a1)
{
	//xea 18184
	//old engine 18160
	//timo 18276
	//Curel 18168
	//bango 18152

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(a1 + 18184)) ? *(float*)(a1 + 18184) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(a1 + 18160)) ? *(float*)(a1 + 18160) : 0.0f;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(a1 + 18276)) ? *(float*)(a1 + 18276) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(a1 + 18168)) ? *(float*)(a1 + 18168) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(a1 + 18152)) ? *(float*)(a1 + 18152) : 0.0f;
}

int __cdecl getXServer(int a1)
{
	if (!ToServer || isGameBango) {
		float v4; // [esp+1Ch] [ebp+8h]
		v4 = (double)((*(DWORD*)XSystem_m_originPatchX - 32) << 13) + (float)262144.0 + getCharCurrentXPosition(a1);
		return (int)(float)floor(v4);
	}

	return ToServer(getCharCurrentXPosition(a1), *(DWORD*)XSystem_m_originPatchX);
}

int __cdecl getYServer(int a1)
{
	if (!ToServer || isGameBango) {
		float v4; // [esp+1Ch] [ebp+8h]
		v4 = (double)((*(DWORD*)XSystem_m_originPatchY - 32) << 13) + (float)262144.0 + getCharCurrentYPosition(a1);
		return (int)(float)floor(v4);
	}

	return ToServer(getCharCurrentYPosition(a1), *(DWORD*)XSystem_m_originPatchY);
}

int __cdecl getZServer(int a1)
{
	return (int)(getServerZPosition(a1) * 10.0);
}

void GotoPosition(int x, int y, int z)
{
	double curX = getXServer(*(DWORD*)CGame_Character_m_Master);
	double curY = getYServer(*(DWORD*)CGame_Character_m_Master);
	double curZ = getZServer(*(DWORD*)CGame_Character_m_Master);

	const double step = 35.0;

	while (true)
	{
		double dx = x - curX;
		double dy = y - curY;
		double dz = z - curZ;

		double dist = std::sqrt(dx * dx + dy * dy + dz * dz);

		if (dist <= step || dist == 0.0)
			break;

		double moveX = (dx / dist) * step;
		double moveY = (dy / dist) * step;
		double moveZ = (dz / dist) * step;

		curX += moveX;
		curY += moveY;
		curZ += moveZ;

		if (SendStopMove)
			SendStopMove(*(BYTE*)StopMovePacketId, _XOR_("bbb"),
				(int)moveX, (int)moveY, (int)moveZ);
	}

	// final correction step (no re-reading server state)
	if (SendStopMove)
		SendStopMove((BYTE)((DWORD)(*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) > 0xFF ? ((*(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId) - 0x100) : *(BYTE*)MovePacketId + *(BYTE*)StopMovePacketId), _XOR_("bbb"), (int)(x - curX), (int)(y - curY), (int)(z - curZ));
}

float __cdecl SkillCompare1(int thisPtr)
{
	//MANA
	//xea: 1028
	//old engine: 976
	//timo 1028 too
	//curel 1016
	//bango (4 * CompareNumber) + 856

	if(isGameTheHyperNetwork || isGameTiMo)
		return !IsBadReadPtr((void*)(thisPtr + 1028)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1028)) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(thisPtr + 1016)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1016)) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(thisPtr + 976)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 976)) : 0.0f;
	else if(isGameBango)
		return !IsBadReadPtr((void*)(thisPtr + 856)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 856)) : 0.0f;
}

float __cdecl SkillCompare2(int thisPtr)
{
	//RANGE
	//xea: 1032
	//old engine: 980
	//timo 1032 too
	//curel 1020
	//bango (4 * CompareNumber) + 856

	if (isGameTheHyperNetwork || isGameTiMo)
		return !IsBadReadPtr((void*)(thisPtr + 1032)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1032)) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(thisPtr + 1020)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1020)) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(thisPtr + 980)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 980)) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(thisPtr + 860)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 860)) : 0.0f;
}

float __cdecl SkillCompare3(int thisPtr)
{
	//ANIMATION
	//xea: 1036
	//old engine: 984
	//timo 1036 too
	//curel 1024
	//bango (4 * CompareNumber) + 856

	if (isGameTheHyperNetwork || isGameTiMo)
		return !IsBadReadPtr((void*)(thisPtr + 1036)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1036)) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(thisPtr + 1024)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1024)) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(thisPtr + 984)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 984)) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(thisPtr + 864)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 864)) : 0.0f;
}

float __cdecl SkillCompare5(int thisPtr)
{
	//SKILL-TIME?
	// 
	//xea: 1040
	//old engine: 988
	//timo 1040 too
	//curel 1028
	//bango (4 * CompareNumber) + 856

	if (isGameTheHyperNetwork || isGameTiMo)
		return !IsBadReadPtr((void*)(thisPtr + 1040)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1040)) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(thisPtr + 1028)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1028)) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(thisPtr + 988)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 988)) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(thisPtr + 868)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 868)) : 0.0f;
}

float __cdecl SkillCompare0(int thisPtr)
{
	//UNKNOWN
	//xea: 1044
	//old engine: 992
	//timo 1044 too
	//curel 1032
	//bango (4 * CompareNumber) + 856

	if(isGameTheHyperNetwork || isGameTiMo)
		return !IsBadReadPtr((void*)(thisPtr + 1044)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1044)) : 0.0f;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(thisPtr + 1032)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 1032)) : 0.0f;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(thisPtr + 992)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 992)) : 0.0f;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(thisPtr + 872)) ? (float)KMacro_CSkill_EvaluateParameter(thisPtr, *(DWORD*)(thisPtr + 872)) : 0.0f;
}

BOOL __cdecl isValidEntity(int a1)
{
	if (!a1 || a1 == 0xFFFFFFFF)
		return 0;
	return GetEntityType(a1) == CK_MONSTER && GetMinHP(a1) > 0 && !KGameSys_GetTransformSkillNumber(a1);
}

BOOL __cdecl isValidEntityPlayer(int a1)
{
	if (!a1 || a1 == 0xFFFFFFFF)
		return 0;
	return GetEntityType(a1) == CK_PLAYER && !KGameSys_GetTransformSkillNumber(a1);
}

BYTE PreSkill() {
	//xea: 19437
	//old engine: 19421
	//timo: 19533
	//Curel 19421
	//bango: 19405

	if(isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19437)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19437) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19421)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19421) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19533)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19533) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19421)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19421) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19405)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19405) : 0;
}

BYTE Skill() {
	//Xea: 19436
	//old engine: 19420
	//TiMo: 19532
	//Curel 19420
	//Bango: 19404

	if (isGameTheHyperNetwork)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19436)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19436) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19420)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19420) : 0;
	else if (isGameTiMo)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19532)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19532) : 0;
	else if (isGameCurel)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19420)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19420) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 19404)) ? *(unsigned __int8*)(*(DWORD*)CGame_Character_m_Master + 19404) : 0;
}

int __cdecl SetMove(float x, float y, float z)
{
	Vector3 vPick;
	vPick.x = x;
	vPick.y = y;
	vPick.z = z;
	//Find at ReactBattleSystem::SetTarget or KGameSys::OnRButtonDown
	//CGame_Character::m_Master->SetMove(vPick);
	//xea and timo good

	if(isGameTheHyperNetwork || isGameTiMo || isGameCurel)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 160)) ? (*(int(__thiscall**)(DWORD, Vector3*))(**(DWORD**)CGame_Character_m_Master + 160))(*(DWORD*)CGame_Character_m_Master, &vPick) : 0;
	else if (isGameOldEngine)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 152)) ? (*(int(__thiscall**)(DWORD, Vector3*))(**(DWORD**)CGame_Character_m_Master + 152))(*(DWORD*)CGame_Character_m_Master, &vPick) : 0;
	else if (isGameBango)
		return !IsBadReadPtr((void*)(CGame_Character_m_Master + 152)) ? (*(int(__thiscall**)(DWORD, Vector3*))(**(DWORD**)CGame_Character_m_Master + 152))(*(DWORD*)CGame_Character_m_Master, &vPick) : 0;
}

int __cdecl ProcessMovement()
{
	float x; // [esp+4Ch] [ebp-10h]
	float y; // st7
	float z; // [esp+Ch] [ebp-50h]
	DWORD TickCount; // [esp+40h] [ebp-1Ch]
	int player; // [esp+54h] [ebp-8h]

	if (!KGameSys_InGamePlay())
		return 0;

	TickCount = GetTickCount();

	if (bStopTimeOnLastPoint && StopTimeOnLastPointTimer > TickCount)
		return 0;  //Is Not Moving
	if (StopTimeOnLastPointTimer > TickCount)
		return 1; //Is Moving
	if (isStopMovementSkill)
		return 0; //Is Not Moving
	if (!isFollowingPath)
		return 0;  //Is Not Moving
	if (movements.empty())
		return 0;  //Is Not Moving

	player = *(DWORD*)CGame_Character_m_Master;
	x = getCharCurrentXPosition(player);
	y = getCharCurrentYPosition(player);
	z = getCharCurrentZPosition(player);

	if (m_iDie(player)) //if player is dead.
		return 0;  //Is Not Moving

	// Ensure MovementPathCount is always within range
	if (MovementPathCount >= movements.size())
		MovementPathCount = 0;

	struct MovementStruct nextMovement = movements.at(MovementPathCount);
	float distance = DistanceFloat(x, y, nextMovement.x, nextMovement.y);

	x = nextMovement.x;
	y = nextMovement.y;
	SetMove(x, y, z);

	if (distance < 14.0 || (TickCount - StopTimeOnLastPointTimer) >= nextMovement.elapsed)
	{
		StopTimeOnLastPointTimer = 100 + TickCount;
		if (MovementPathCount + 1 < movements.size())
			++MovementPathCount;
		else
			MovementPathCount = 0;
#ifdef DEBUGMODE
		Log(false, _XOR_("Movement Path = %d\n"), MovementPathCount);
#endif
		return 1; //Is Moving
	}
	
	if ((MovementPathCount + 1) >= movements.size()) {
		DelayUseOnLastPointTimer = TickCount + dwDelayUseOnLastPoint;
		if (dwStopTimeOnLastPoint)
		{
			StopTimeOnLastPointTimer = TickCount + dwStopTimeOnLastPoint;
			bStopTimeOnLastPoint = 1;
			// Ensure MovementPathCount is always within range
			if ((MovementPathCount + 1) >= movements.size())
				MovementPathCount = 0;
			return 1; //Is Moving
		}
		else
		{
			StopTimeOnLastPointTimer = 100 + TickCount;
		}
		// Ensure MovementPathCount is always within range
		if ((MovementPathCount + 1) >= movements.size())
			MovementPathCount = 0;
		return 1; //Is Moving
	}

	return 1; //Is Moving
}

void RemoveCollisions(BOOL isCollisionsOff) {
	if (BaseAddressStart == 0 && BaseAddressEnd == 0) {
		PEB* peb;
		peb = (PEB*)__readfsdword(0x30);
		print_PE_section_info((HMODULE)peb->ImageBaseAddress);
	}

	if (boneFunctionAddress == 0) {
		boneFunctionAddress = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 1C 89 4D FC 8B 45 FC F3 0F 10 40 04 F3 0F 5C 05 ?? ?? ?? ?? F3 0F 11 45 F8 F3 0F 5A 45 F8"),
			0,
			FALSE
		);
		isGameInternational = true;
	}
	if (boneFunctionAddress == 0) {
		boneFunctionAddress = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 28 89 4D E4 D9 05 ?? ?? ?? ?? 8B 45 E4 D8 68 04 D9 5D FC D9 45 FC D9 E1 D9 5D E0 D9 45 E0 D9 5D F8 D9 05 ?? ?? ?? ?? 8B 4D E4"),
			0,
			FALSE
		);
		isGameInternational = false;
	}
	if (boneFunctionAddress) {
		if (!IsBadReadPtr((void*)(boneFunctionAddress + (isGameInternational ? 0xE4 : 0xB4))) && *(BYTE*)(boneFunctionAddress + (isGameInternational ? 0xE4 : 0xB4)) == 0xB8) { //B8 01 00 00 00

			//Change EB 12 to 90 90 to remove jump

			DWORD flOldProtect; // [esp+4h] [ebp-4h]
			VirtualProtect((void*)(boneFunctionAddress + (isGameInternational ? 0xE5 : 0xB5)), 5, 0x40u, &flOldProtect);
			if (isCollisionsOff)
				memcpy((LPVOID)(boneFunctionAddress + (isGameInternational ? 0xE5 : 0xB5)), (LPVOID)_XOR_("\x00"), 1);
			else
				memcpy((LPVOID)(boneFunctionAddress + (isGameInternational ? 0xE5 : 0xB5)), (LPVOID)_XOR_("\x01"), 1);
			VirtualProtect((void*)(boneFunctionAddress + (isGameInternational ? 0xE5 : 0xB5)), 5, flOldProtect, 0);
		}
	}
}

bool __cdecl isTeleportBlock()
{
	if (!bTeleportBlock)
		return 1;
	AddInfoMessage(255, _XOR_("[Teleport Attempt Blocked]"));
	return 0;
}

BOOL __cdecl OnRecvPacket0x45(int a1)
{
	if (isGameTheHyperNetwork || isGameTiMo || isGameCurel || isGameOldEngine) //works good for xea and timo
		return *(BYTE*)(a1 + 2) != 0x45 || isTeleportBlock();
	if (isGameBango) //fixed for bango
		return *(BYTE*)(a1 + 2) != 0x46 || isTeleportBlock();
	return 1;
}

bool __cdecl OnRecvHook(int a1, int a2)
{
	if (OnRecvPacket0x45(a2 - 3)) {
		if (isGameTheHyperNetwork || isGameTiMo || isGameCurel || isGameOldEngine) {
			if (OnRecvPacketHandler(a2 - 3))
				return ProcessSocketMsg(a1, a2) != 0;
		} else if (isGameBango) {
			if (OnRecvPacketHandlerBango(a2 - 3))
				return ProcessSocketMsg(a1, a2) != 0;
		}
	}

	*(BYTE*)(a2 - 3 + 2) = -1;
	return 1;
}

int __fastcall AutoChargeSpinRangeSpinSlash(DWORD* skillPtr, int target)
{
	double currentRange; // st7
	int myPlayerCurrentMana; // [esp+4h] [ebp-14h]
	int skillRange; // [esp+10h] [ebp-8h]
	int player; // [esp+14h] [ebp-4h]

	player = *(DWORD*)CGame_Character_m_Master;
	if (m_iDie(player) || GetMinHP(player) <= 0)
		return 0;
	myPlayerCurrentMana = *(DWORD*)KGameSys_m_nMP;
	if (SkillCompare1((DWORD)skillPtr) > myPlayerCurrentMana)
		return 0;
	if (target)
	{
		skillRange = dwAutoChargeRange;
		if (!dwAutoChargeRange)
			skillRange = SkillCompare2((DWORD)skillPtr);
		currentRange = DistanceBetweenEntity(player, target);
		if (static_cast<short>(currentRange) > (short)skillRange)
			return 0;
	}
	return 1;
}

BOOL __cdecl IsSkillReady(void* thisPtr)
{
	float v2; // [esp+8h] [ebp-1Ch]
	float v3; // [esp+18h] [ebp-Ch]

	v2 = KMacro_CSkill_GetDelayTime((DWORD)thisPtr);
	v3 = KMacro_CSkill_GetDelayAmount((DWORD)thisPtr); //game skill ready (not packets).
	return IsDeltaGreaterThanScaledMax(v3, 1.0, 0.00000011920929);
}

int __cdecl DoSpinSlashSkill(int skillId, int targetId)
{
	DWORD TickCount; // [esp+4h] [ebp-28h]
	float v5; // [esp+Ch] [ebp-20h]
	float v6; // [esp+10h] [ebp-1Ch]
	int target; // [esp+18h] [ebp-14h]
	DWORD* skillPtr; // [esp+28h] [ebp-4h]

	//38 = Spin Slash

	if (m_JobNo(*(DWORD*)CGame_Character_m_Master) != PC_KNIGHT || skillId != 38 || (!dwDivinePunishment && !*(BYTE*)KGameSys_m_byMortal))
		return 0;
	skillPtr = (DWORD*)KMacro_FindSkill(skillId);
	if (!skillPtr)
		return 0;
	TickCount = GetTickCount();
	if (SpinSlashCooldownTimer > TickCount)
		return 0;
	if (targetId)
	{
		target = CGame_Character_FindCharacter(targetId, 0);
		if (target && AutoChargeSpinRangeSpinSlash(skillPtr, target) && IsSkillReady(skillPtr))
		{
			Log(false, _XOR_("Doing Skill: [%s] on targetId: [%X]\n"), KMsg_SkillName(skillId), targetId);
			v6 = KMacro_CSkill_GetDelayTime((DWORD)skillPtr);
			SpinSlashCooldownTimer = TickCount + 1000 * (int)v6 + 100;
			SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("bbd"), skillId, 1, targetId);
			return 1;
		}
	}
	else if (AutoChargeSpinRangeSpinSlash(skillPtr, 0) && IsSkillReady(skillPtr))
	{
		Log(false, _XOR_("Doing Skill: [%s] on floor not target\n"), KMsg_SkillName(skillId));
		v5 = KMacro_CSkill_GetDelayTime((DWORD)skillPtr);
		SpinSlashCooldownTimer = TickCount + 1000 * (int)v5 + 100;
		SkillSendPacket(*(BYTE*)SkillPacketId, _XOR_("b"), skillId);
		return 1;
	}
	return 0;
}

int __cdecl KGuildSystem_AddToInfoMessage(int a1)
{
	return KGameSys_AddInfoMessage(a1, 15073034, -1);
}

void __stdcall sub_100056D0(int a1, int a2) {

}

void DetectGameType() {
	DWORD TheHyperNetworkMainFunctionAddress = FindPattern(
		(DWORD)BaseAddressStart,
		BaseAddressEnd,
		_XOR_("53 8B DC 83 EC 08 83 E4 F0 83 C4 04 55 8B 6B 04 89 6C 24 04 8B EC 81 EC B8 0D 00 00 A1 A8 8B 8D 00 33 C5"),
		0,
		FALSE
	);

	if (TheHyperNetworkMainFunctionAddress == 0x7C2F50) {
		isGameTheHyperNetwork = true;
	}
	else {
		DWORD CurelEngineMainFunctionAddress = FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("53 8B DC 83 EC 08 83 E4 F0 83 C4 04 55 8B 6B 04 89 6C 24 04 8B EC 81 EC B8 0D 00 00 A1 E8 E5 88 00 33 C5"),
			0,
			FALSE
		);
		if (CurelEngineMainFunctionAddress == 0x78D810) {
			isGameCurel = true;
		}
		else {
			DWORD OldGameEngineMainFunctionAddress = FindPattern(
				(DWORD)BaseAddressStart,
				BaseAddressEnd,
				_XOR_("53 8B DC 83 EC 08 83 E4 F0 83 C4 04 55 8B 6B 04 89 6C 24 04 8B EC 81 EC 68 0C 00 00 A1 D8 F5 83 00 89 45 FC"),
				0,
				FALSE
			);
			if (OldGameEngineMainFunctionAddress == 0x719D90) {
				isGameOldEngine = true;
			}
			else {
				DWORD TiMoMainFunctionAddress = FindPattern(
					(DWORD)BaseAddressStart,
					BaseAddressEnd,
					_XOR_("53 8B DC 83 EC 08 83 E4 F0 83 C4 04 55 8B 6B 04 89 6C 24 04 8B EC 81 EC B8 0D 00 00 A1 F8 ED 8F 00 33 C5"),
					0,
					FALSE
				);

				if (TiMoMainFunctionAddress == 0x7E0CF0) {
					isGameTiMo = true;
				}
				else {
					DWORD BangoFunctionAddress = FindPattern(
						(DWORD)BaseAddressStart,
						BaseAddressEnd,
						_XOR_("53 8B DC 83 EC 08 83 E4 F0 83 C4 04 55 8B 6B 04 89 6C 24 04 8B EC B8 88 11 00 00 E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 33 C5"),
						23,
						TRUE
					);
					if (BangoFunctionAddress == 0x1188)
						isGameBango = true;
				}
			}
		}
	}
}

void DoHooks()
{
	if (isGameTheHyperNetwork || isGameOldEngine || isGameTiMo || isGameCurel) {
		InventoryItemsArray = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("83 C2 01 89 55 F8 83 3D ?? ?? ?? ?? 00 75 0C"),
			8,
			TRUE
		);

		myPlayerCurrentHealthXorKey1 = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 0D ?? ?? ?? ?? 03 48 0C 51 8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ??"),
			12,
			TRUE
		);

		myPlayerCurrentHealthXorKey2 = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 0D ?? ?? ?? ?? 03 48 0C 51 8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ??"),
			18,
			TRUE
		);

		myPlayerCurrentHealthMax = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 0D ?? ?? ?? ?? 03 48 0C 51 8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ??"),
			2,
			TRUE
		);

		myPlayerCurrentManaMin = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 15 ?? ?? ?? ?? 03 51 10 52 A1 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 68 04 01 00 00 8D 8D E0 FE FF FF 51 E8 ?? ?? ?? ?? 83 C4 14"),
			11,
			TRUE
		);

		myPlayerCurrentManaMax = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 15 ?? ?? ?? ?? 03 51 10 52 A1 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 68 04 01 00 00 8D 8D E0 FE FF FF 51 E8 ?? ?? ?? ?? 83 C4 14"),
			2,
			TRUE
		);
	}

	if (isGameBango) {
		//fixed
		InventoryItemsArray = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("C7 85 6C FF FF FF ?? ?? ?? ?? 8B 85 6C FF FF FF 8B 8D 6C FF FF FF 8B 40 04 2B 01 99 B9 68 00 00 00 F7 F9 89 85 98 FE FF FF 8B 95 98 FE FF FF"),
			6,
			TRUE
		);

		//fixed
		myPlayerCurrentHealthXorKey1 = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ?? 89 95 C4 FE FF FF A1 ?? ?? ?? ?? 50"),
			2,
			TRUE
		);

		if (!myPlayerCurrentHealthXorKey1) {
			myPlayerCurrentHealthXorKey1 = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ?? 89 95 C8 FE FF FF A1 ?? ?? ?? ?? 50"),
				2,
				TRUE
			);
		}

		//fixed
		myPlayerCurrentHealthXorKey2 = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ?? 89 95 C4 FE FF FF A1 ?? ?? ?? ?? 50"),
			8,
			TRUE
		);

		if (!myPlayerCurrentHealthXorKey2) {
			myPlayerCurrentHealthXorKey2 = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ?? 89 95 C8 FE FF FF A1 ?? ?? ?? ?? 50"),
				8,
				TRUE
			);
		}

		//fixed
		myPlayerCurrentHealthMax = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ?? 89 95 C4 FE FF FF A1 ?? ?? ?? ?? 50"),
			19,
			TRUE
		);

		if (!myPlayerCurrentHealthMax) {
			myPlayerCurrentHealthMax = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ?? 89 95 C8 FE FF FF A1 ?? ?? ?? ?? 50"),
				19,
				TRUE
			);
		}

		//fixed
		myPlayerCurrentManaMin = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 0D ?? ?? ?? ?? 51 8B 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 F8 FE FF FF 50"),
			2,
			TRUE
		);

		//fixed
		myPlayerCurrentManaMax = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("8B 0D ?? ?? ?? ?? 51 8B 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 F8 FE FF FF 50"), 
			9,
			TRUE
		);
	}

#ifdef DEBUGMODE
	Log(true, _XOR_("InventoryItemsArray: [%X]\n"), InventoryItemsArray);
	Log(true, _XOR_("Detected myPlayerCurrentHealthXorKey1: [%X]\n"), myPlayerCurrentHealthXorKey1);
	Log(true, _XOR_("Detected myPlayerCurrentHealthXorKey2: [%X]\n"), myPlayerCurrentHealthXorKey2);
	Log(true, _XOR_("Detected myPlayerCurrentHealthMax: [%X]\n"), myPlayerCurrentHealthMax);

	Log(true, _XOR_("Detected myPlayerCurrentManaMin: [%X]\n"), myPlayerCurrentManaMin);
	Log(true, _XOR_("Detected myPlayerCurrentManaMax: [%X]\n"), myPlayerCurrentManaMax);

	Log(false, _XOR_("isGameTheHyperNetwork = %d isGameOldEngine = %d isGameTiMo = %d isGameBango = %d isGameCurel = %d"), isGameTheHyperNetwork, isGameOldEngine, isGameTiMo, isGameBango, isGameCurel);
#endif

	if (isGameBango) {
		OutputDebugString(_XOR_("PROXYDLL: isGameBango detected.\r\n"));
		KWindowCollector_CloseTop = reinterpret_cast<KWindowCollector_CloseTop_t>(0x9273F0); //fixed UI
		CControlEx_CProgress_SetTip = reinterpret_cast<CControlEx_CProgress_SetTip_t>(0); //missing
		XBaseModel_Create = reinterpret_cast<XBaseModel_Create_t>(0x992DC0); //fixed UI
		KGameSys_AddInfoMessage = reinterpret_cast<KGameSys_AddInfoMessage_t>(0xA781F0); //fixed UI
		HotKeysHook = reinterpret_cast<HotKeysHook_t>(0xA7C080); //fixed UI
		KGameSys_InGamePlay = reinterpret_cast<KGameSys_InGamePlay_t>(0xA83180); //fixed UI
		CEditor_Clear = reinterpret_cast<CEditor_Clear_t>(0xA31530); //fixed ui
		CEditor_Load = reinterpret_cast<CEditor_Load_t>(0xA32800); //fixed ui
		Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(0xA29540); //fixed ui
		ProcessSocketMsg = reinterpret_cast<ProcessSocketMsg_t>(0xAD2A30); //fixed ui
		KGameSys_AddChattingMessage = reinterpret_cast<KGameSys_AddChattingMessage_t>(0xA77EC0); //fixed ui
		KCommand_ProcessCommand = (bool(__cdecl*)(const char*))0; //missing (could find it, wait for release).
		KMacro_FindSkill = reinterpret_cast<KMacro_FindSkill_t>(0x979C10); //fixed ui
		CGame_Character_FindCharacter = reinterpret_cast<CGame_Character_FindCharacter_t>(0x9B4C00); //fixed ui
		KMacro_CSkill_GetDelayTime = reinterpret_cast<KMacro_CSkill_GetDelayTime_t>(0x97AB30); //fixed ui
		KMacro_CSkill_GetDelayAmount = reinterpret_cast<KMacro_CSkill_GetDelayAmount_t>(0x97AA10); //fixed ui
		KMacro_CSkill_EvaluateParameter = reinterpret_cast<KMacro_CSkill_EvaluateParameter_t>(0x978410); //fixed ui
		KGameSys_SelUID = reinterpret_cast<KGameSys_SelUID_t>(0xA948A0); //fixed ui
		KGameSys_GetTransformSkillNumber = reinterpret_cast<KGameSys_GetTransformSkillNumber_t>(0xA798D0); //fixed ui
		KMainCharInfo_LearnSkillLevel = reinterpret_cast<KMainCharInfo_LearnSkillLevel_t>(0xA85840); //fixed ui
		SetMonsterTargetId = reinterpret_cast<SetMonsterTargetId_t>(0); //missing
		CGame_Character_Reset_ComboSkill = reinterpret_cast<CGame_Character_Reset_ComboSkill_t>(0x9C19B0); //fixed ui
		CGame_Character_Reset_RangeSkill = reinterpret_cast<CGame_Character_Reset_RangeSkill_t>(0x9C1B00); //fixed ui
		CGame_Character_Reset_PileSkill = reinterpret_cast<CGame_Character_Reset_PileSkill_t>(0x9C1A80); //fixed ui
		KMacro_CSkill_SetPileCount = reinterpret_cast<KMacro_CSkill_SetPileCount_t>(0x98CE80); //fixed ui
		TreeClear = reinterpret_cast<TreeClear_t>(0xB317FA); //fixed ui
		IteratorInc = reinterpret_cast<IteratorInc_t>(0x8B0660); //fixed ui
		IteratorDeref = reinterpret_cast<IteratorDeref_t>(0); //missing
		ToServer = reinterpret_cast<ToServer_t>(0); //missing
		KGameSys_SetTip_InGuildWar = reinterpret_cast<KGameSys_SetTip_InGuildWar_t>(0); //missing
		KMacro_CSkill_SendSkill = reinterpret_cast<KMacro_CSkill_SendSkill_t>(0x986CF0); //fixed ui
		KGameSys_SetActionMacro = reinterpret_cast<KGameSys_SetActionMacro_t>(0xA991F0); //fixed ui
		CGameTarget_CollideBox = reinterpret_cast<CGameTarget_CollideBox_t>(0x9B25C0); //fixed ui
		CGame_Character_CheckKeyState = reinterpret_cast<CGame_Character_CheckKeyState_t>(0xA8ACC0); //fixed ui
		UseTabKey = reinterpret_cast<UseTabKey_t>(0); //missing???
		KMacro_FindItem = reinterpret_cast<KMacro_FindItem_t>(0x978FA0); //fixed ui
		XEngine_CollidePoint = reinterpret_cast<XEngine_CollidePoint_t>(0x959F30); //fixed ui
		KBattle_UI_DrawOnCharacter = reinterpret_cast<KBattle_UI_DrawOnCharacter_t>(0xA08740); //fixed ui
		KGameSysOnLButtonDown = reinterpret_cast<KGameSysOnLButtonDown_t>(0xA8AE20); //fixed ui
		KGameSysOnRButtonDown = reinterpret_cast<KGameSysOnRButtonDown_t>(0xA91C60); //fixed ui
		KMainCharInfo_FindItemFromIID = reinterpret_cast<KMainCharInfo_FindItemFromIID_t>(0xA81270); //fixed ui
		KMsg_Get = reinterpret_cast<KMsg_Get_t>(0x97AD00); //fixed ui
		KMsg_Get_Prefix = reinterpret_cast<KMsg_Get_Prefix_t>(0x97A4C0); //fixed ui
		KMacro_CItem_IsUseable = reinterpret_cast<KMacro_CItem_IsUseable_t>(0x97BA40); //fixed ui
		KMsg_SkillName = reinterpret_cast<KMsg_SkillName_t>(0x98D1F0); //fixed ui
		KWindowCollector_Load = reinterpret_cast<KWindowCollector_Load_t>(0xA873D0); //fixed ui
		HellRelated = reinterpret_cast<HellRelated_t>(0); //missing??
		KGameSys_SetHellTime = reinterpret_cast<KGameSys_SetHellTime_t>(0xA4A380); //fixed ui
		KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(0xA4A3C0); //fixed ui

		KGameSys_m_pChattingControl = 0xC748B8; //fixed ui
		CMyD3DApplication_g_pMyD3DApp = 0xC77900; //fixed ui
		KMainCharInfo_m_byJob = 0xC7368E; //fixed ui
		KMainCharInfo_m_byGrade = 0xC25098; //fixed ui
		KGameSys_m_byMortal = 0xC746C2; //fixed ui
		KGameSys_m_nMP = 0xC7480C; //fixed ui
		CGame_Character_m_Master = 0xC60BD0; //fixed ui
		CGame_Character_m_Target_Clicked = 0xC250A0; //fixed ui
		EntityIDs = 0xC60F20; //fixed ui
		EntityIDsEnd = 0xC60F24; //fixed ui
		XSystem_m_originPatchX = 0xC24CFC; //fixed ui
		XSystem_m_originPatchY = 0xC24D00; //fixed ui
		CGame_Character_m_byUseComboSkill = 0xC60BE8; //fixed ui
		KGameSys_m_nSelUID = 0xC250A0; //fixed ui
		CGame_Character_m_bSkillCast = 0xC60BDA; //fixed ui
		CGame_Character_m_bComboSkill = 0xC60BE4; //fixed ui
		KGameSys_m_bGamePlay = 0xC74858; //fixed ui (get from Send_Rest)
		TabKeyRange = 0x0; //missing
		KSetting_op_m_nParty_Refusal = 0xC250DD; //fixed ui
		KSetting_op_m_nTrade_Refusal = 0xC250DC; //fixed ui
		KSetting_op_m_nPVP_Refusal = 0xC250DE; //fixed ui
		KGameSys_m_bTarget = 0xC747D8; //fixed ui (get from KGameSys::ChkObjectCrash_Point)
		XEngine_m_nAction = 0xC5D3B4; //fixed ui (get from CGameMonster::CollidePoint)
		BattleIndicator = 0xC74DD8; //fixed ui

		bSetFrame = 0xC7634C; //fixed ui
		AttackPacketId = 0xA985CA; //fixed ui
		PreSkillPacketId = 0x9C5990; //fixed ui
		PreSkillFocusShotPacketId = 0x9C5990; //fixed ui
		SkillPacketId = 0x9C624C; //fixed ui
		SkillAOEPacketId = 0; //fixed ui
		SkillAOE2PacketId = 0; //fixed ui
		SkillBuffPacketId = 0; //fixed ui
		MovePacketId = 0;
		StopMovePacketId = 0;
		useOnItemPacketId = 0;
		itemPickupPacketId = 0xA991A4; //fixed ui
		itemPickUpPacketAppender = 0; //missing

		// Function: KWindowCollector_CloseTop at 0x9273f0
		KWindowCollector_CloseTop = reinterpret_cast<KWindowCollector_CloseTop_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 68 89 4D B8 A1 ?? ?? ?? ?? 83 E0 00 8B 0D ?? ?? ?? ?? 81 E1 ?? ?? ?? ?? 89 45 B0 89 4D B4 8B 55 B0 0B 55 B4 75 22 A1 ?? ?? ?? ?? 83 E0 00 8B 0D ?? ?? ?? ?? 81 E1 ?? ?? ?? ?? 89 45 A8 89 4D AC 8B 55 A8 0B 55 AC 74 23 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 DC 83 7D DC 00 74 0D 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 11 8B 45 FC 8B 10 8B 4D FC 8B 82 FC 00 00 00 FF D0 90 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04"), 0, FALSE));

		// Function CControlEx_CProgress_SetTip missing address, skipping.
		// Function: XBaseModel_Create at 0x992dc0
		XBaseModel_Create = reinterpret_cast<XBaseModel_Create_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 81 EC 90 00 00 00 56 57 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 31 B9 01 00 00 00 6B D1 00 8B 45 FC 0F BE 4C 10 24 85 C9 74 1D 8B 55 FC 83 C2 24 52 E8 ?? ?? ?? ?? 83 C4 04 0F B6 C0 85 C0 75 07 33 C0 E9 E2 03 00 00 6A 5B 8B 4D 08 51 E8 ?? ?? ?? ?? 83 C4 08 89 45 E4 83 7D E4 00 0F 84 A5 02 00 00 8B 55 E4 83 C2 01 89 55 E4 8B 45 E4 0F BE 08 83 F9 61 0F 85 9A 01 00 00 E8 ?? ?? ?? ?? 89 45 F4 8B 55 08 89 55 D4 8B 45 F4 05 7C 44 00 00 89 45 E0"), 0, FALSE));

		// Function: KGameSys_AddInfoMessage at 0xa781f0
		KGameSys_AddInfoMessage = reinterpret_cast<KGameSys_AddInfoMessage_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 83 7D 10 64 75 1F 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 8B 45 08 50 8B 4D FC E8 ?? ?? ?? ?? 90 EB 21 83 3D ?? ?? ?? ?? 00 74 18 8B 4D 10 51 8B 55 0C 52 8B 45 08 50 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 8B E5 5D C3"), 0, FALSE));

		// Function: HotKeysHook at 0xa7c080
		HotKeysHook = reinterpret_cast<HotKeysHook_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 81 EC 28 02 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC FF 15 ?? ?? ?? ?? 2B 05 ?? ?? ?? ?? 3D D0 07 00 00 73 07 E9 34 02 00 00 EB 0B FF 15 ?? ?? ?? ?? A3 ?? ?? ?? ??"), 0, FALSE));
		if(!HotKeysHook)
			HotKeysHook = reinterpret_cast<HotKeysHook_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 81 EC 28 02 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 90 E8 ?? ?? ?? ?? 2B 05 ?? ?? ?? ?? 3D D0 07 00 00 73 07 E9 34 02 00 00 EB 0B 90 E8 ?? ?? ?? ?? A3 ?? ?? ?? ??"), 0, FALSE));

		// Global: KGameSys_m_bGamePlay at 0xc74858 (offset 4)
		KGameSys_m_bGamePlay = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 0C 89 4D F8 83 3D ?? ?? ?? ?? 00 74 60 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 85 C0"),
			11,  // offset to global
			TRUE // extract global variable
		);

		// Convert the address to little-endian byte sequence
		uint8_t byte1 = KGameSys_m_bGamePlay & 0xFF;
		uint8_t byte2 = (KGameSys_m_bGamePlay >> 8) & 0xFF;
		uint8_t byte3 = (KGameSys_m_bGamePlay >> 16) & 0xFF;
		uint8_t byte4 = (KGameSys_m_bGamePlay >> 24) & 0xFF;

		// Create the exact pattern using the global address bytes
		char exactPattern[64];
		sprintf_s(exactPattern, sizeof(exactPattern),
			_XOR_("55 8B EC A1 %02X %02X %02X %02X 5D C3"),
			byte1, byte2, byte3, byte4);

		// Now search using the exact pattern
		KGameSys_InGamePlay = reinterpret_cast<KGameSys_InGamePlay_t>(
			FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				exactPattern,
				0,
				FALSE)
		);

		// Function: CEditor_Clear at 0xa31530
		CEditor_Clear = reinterpret_cast<CEditor_Clear_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 20 89 4D FC C7 45 F8 00 00 00 00 EB 09 8B 45 F8 83 C0 01 89 45 F8 8B 4D FC 8B 55 F8 3B 51 64 7D 47 8B 45 F8 C1 E0 04 8B 4D FC 8B 51 60 83 3C 02 00 74 33 8B 45 F8 C1 E0 04 8B 4D FC 8B 51 60 8B 04 02 89 45 EC 6A 02 8B 4D EC 51 E8 ?? ?? ?? ?? 83 C4 08 8B 55 F8 C1 E2 04 8B 45 FC 8B 48 60 C7 04 11 00 00 00 00 EB A5 8B 55 FC 83 7A 60 00 74 21 8B 45 FC 8B 48 60 89 4D E8 6A 10 8B 55 E8 52 E8 ?? ?? ?? ?? 83 C4 08 8B 45 FC C7 40 60 00 00 00 00 8B 4D FC"), 0, FALSE));

		// Function: CEditor_Load at 0xa32800
		CEditor_Load = reinterpret_cast<CEditor_Load_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 2C A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 4D E4 8B 45 08 89 45 F0 8B 4D F0 83 C1 01 89 4D E0 8B 55 F0 8A 02 88 45 F7 83 45 F0 01 80 7D F7 00 75 EE 8B 4D F0 2B 4D E0 89 4D DC 8B 55 DC 89 55 D8 8B 45 D8 8D 44 00 02 E8 ?? ?? ?? ?? 89 65 D4 8B 4D D4 89 4D E8 8B 55 E8 89 55 F8 C7 45 EC 00 00 00 00 8B 45 08 0F BE 08 85 C9 0F 84 8A 00 00 00 8B 55 08 0F BE 02 25 80 00 00 00 74 59 B9 01 00 00 00 C1 E1 00 8B 55 08 0F BE 04 0A 85 C0 74 46 B9 01 00 00 00 6B D1 00 8B 45 08 0F BE 0C 10"), 0, FALSE));

		// Function: Control_CContext_SetFocus at 0xa29540
		Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 7D 08 00 74 18 A1 ?? ?? ?? ?? 83 E0 01 75 0E 8B 0D ?? ?? ?? ?? 51 FF 15 ?? ?? ?? ?? 90 8B 15 ?? ?? ?? ?? 3B 55 08 74 57"), 0, FALSE));
		if(!Control_CContext_SetFocus)
			Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 7D 08 00 74 18 A1 ?? ?? ?? ?? 83 E0 01 75 0E 8B 0D ?? ?? ?? ?? 51 90 E8 ?? ?? ?? ?? 90 8B 15 ?? ?? ?? ?? 3B 55 08 74 57"), 0, FALSE));

		// Function: ProcessSocketMsg at 0xad2a30
		ProcessSocketMsg = reinterpret_cast<ProcessSocketMsg_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 3C 8D 45 08 50 8D 4D E8 51 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? C7 45 C8 00 00 00 00 C7 45 F4 ?? ?? ?? ?? 8B 55 F4 89 55 C4 8B 45 F4 8B 08 89 4D E4 8B 55 E4 89 55 E0 8B 45 E8 3B 45 E0 75 09 C7 45 F0 01 00 00 00 EB 07 C7 45 F0 00 00 00 00 8A 4D F0 88 4D FF 0F B6 55 FF 85 D2 75 09 C7 45 EC 01 00 00 00 EB 07 C7 45 EC 00 00 00 00 8A 45 EC 88 45 FE 0F B6 4D FE 85 C9 74 4F 8B 55 E8 83 C2 08 89 55 DC 8B 45 DC 89 45 D8 8B 4D D8 89 4D D4 8B 55 D4 89 55 D0 8B 45 D0 89 45 CC 8B 4D CC 8B 51 04"), 0, FALSE));

		// Function: KGameSys_AddChattingMessage at 0xa77ec0
		KGameSys_AddChattingMessage = reinterpret_cast<KGameSys_AddChattingMessage_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 19 8B 45 10 50 8B 4D 0C 51 0F B6 55 08 52 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 5D C3"), 0, FALSE));

		// Function: KMacro_FindSkill at 0x979c10
		KMacro_FindSkill = reinterpret_cast<KMacro_FindSkill_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 0F B6 05 ?? ?? ?? ?? 89 45 FC 83 7D 08 02 72 2A 83 7D 08 0B 74 24 81 7D 08 C8 00 00 00 74 1B 81 7D 08 C9 00 00 00 74 12 81 7D 08 CA 00 00 00 74 09 81 7D 08 CB 00 00 00 75 07 C7 45 FC 00 00 00 00 8B 4D FC C1 E1 10 0B 4D 08 51 6A 04 E8 ?? ?? ?? ?? 83 C4 08 8B E5 5D C3"), 0, FALSE));

		// Function: CGame_Character_FindCharacter at 0x9b4c00
		CGame_Character_FindCharacter = reinterpret_cast<CGame_Character_FindCharacter_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 40 C7 45 F8 00 00 00 00 0F B6 45 0C 85 C0 75 09 C7 45 F8 ?? ?? ?? ?? EB 07 C7 45 F8 ?? ?? ?? ?? 8B 4D 08 89 4D E4 8B 55 F8 89 55 E8 8B 45 E8 89 45 C0 8D 4D E4 51 8B 4D F8 E8 ?? ?? ?? ?? 89 45 E0 8B 55 E0 89 55 EC 8B 45 F8 89 45 DC 8B 4D DC 89 4D D8 8B 55 D8 89 55 D4 8B 45 D4 8B 08 89 4D D0 8B 55 D0 89 55 CC 8B 45 EC 3B 45 CC 75 09 C7 45 F4 01 00 00 00 EB 07 C7 45 F4 00 00 00 00 8A 4D F4 88 4D FF 0F B6 55 FF 85 D2 75 09 C7 45 F0 01 00 00 00 EB 07 C7 45 F0 00 00 00 00 8A 45 F0 88 45 FE"), 0, FALSE));

		// Function: KMacro_CSkill_GetDelayTime at 0x97ab30
		KMacro_CSkill_GetDelayTime = reinterpret_cast<KMacro_CSkill_GetDelayTime_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 2C 89 4D FC 8B 45 FC 8B 88 E0 00 00 00 51 E8 ?? ?? ?? ?? 83 C4 04 89 45 F8 8B 55 F8 89 15 ?? ?? ?? ?? 83 7D F8 06 0F 8F 98 00 00 00 8B 45 FC 83 B8 E0 00 00 00 65 7C 4C 8B 4D FC 83 B9 E0 00 00 00 70 7F 40 51 89 65 F4 8B 55 F4 8B 45 F8 8B 4D FC 8B 84 81 6C 03 00 00 89 02 8B 4D F4 89 4D D8 8B 4D FC E8 ?? ?? ?? ?? D9 5D EC F3 0F 10 45 EC F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 45 E8 D9 45 E8 EB 60 EB 3E 51 89 65 F0 8B 55 F0 8B 45 F8 8B 4D FC 8B 84 81 68 03 00 00 89 02 8B 4D F0 89 4D D4 8B 4D FC E8 ?? ?? ?? ?? D9 5D E4"), 0, FALSE));

		// Function: KMacro_CSkill_GetDelayAmount at 0x97aa10
		KMacro_CSkill_GetDelayAmount = reinterpret_cast<KMacro_CSkill_GetDelayAmount_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 28 89 4D FC 8B 45 FC 83 B8 14 01 00 00 00 74 15 8B 4D FC F3 0F 10 81 10 01 00 00 F3 0F 11 45 F4 E9 D1 00 00 00 8B 55 FC 8B 82 E0 00 00 00 50 E8 ?? ?? ?? ?? 83 C4 04 89 45 F8 8B 4D F8 89 0D ?? ?? ?? ?? 83 7D F8 06 0F 8F 8E 00 00 00 8B 55 FC 83 BA E0 00 00 00 65 7C 47 8B 45 FC 83 B8 E0 00 00 00 70 7F 3B 51 89 65 F0 8B 4D F0 8B 55 F8 8B 45 FC 8B 94 90 6C 03 00 00 89 11 8B 45 F0 89 45 DC 8B 4D FC E8 ?? ?? ?? ?? D9 5D E8 F3 0F 10 45 E8 F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 45 F4 EB 39 51 89 65 EC 8B 4D EC 8B 55 F8 8B 45 FC 8B 94 90 68 03 00 00 89 11"), 0, FALSE));

		// Function: KMacro_CSkill_EvaluateParameter at 0x978410
		KMacro_CSkill_EvaluateParameter = reinterpret_cast<KMacro_CSkill_EvaluateParameter_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 81 EC 18 01 00 00 89 4D FC 8B 45 08 8B 10 8B 4D 08 8B 42 18 FF D0 88 45 F3 0F B6 4D F3 85 C9 74 0B D9 05 ?? ?? ?? ?? E9 A1 06 00 00 8B 55 08 8B 02 8B 4D 08 8B 50 14 FF D2 88 45 FB 0F B6 45 FB 85 C0 0F 84 AD 02 00 00 8D 8D ?? ?? ?? ?? 51 8D 4D 08 E8 ?? ?? ?? ?? 89 45 D0 8B 55 D0 8B 02 8B 4D D0 8B 10 8B 09 8B 02 FF D0 89 45 C0 8B 4D C0 89 4D BC 8B 55 BC 52 E8 ?? ?? ?? ?? 83 C4 04 89 45 B8 8B 45 B8 89 45 CC 83 7D CC 05 0F 87 5E 02 00 00 8B 4D CC FF 24 8D ?? ?? ?? ??"), 0, FALSE));

		// Function: KGameSys_SelUID at 0xa948a0
		KGameSys_SelUID = reinterpret_cast<KGameSys_SelUID_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 81 EC 48 01 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 8B 45 08 A3 ?? ?? ?? ?? 8B 4D 0C 89 0D ?? ?? ?? ?? 8B 55 10 89 15 ?? ?? ?? ?? 83 7D 0C FF 75 2C 6A 00 68 ?? ?? ?? ?? 6A FF 6A 00 6A FF 68 ?? ?? ?? ?? 51 0F 57 C0 F3 0F 11 04 24 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 E9 58 08 00 00 83 7D 0C 09 0F 84 4E 08 00 00 6A 00 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 08 89 85 ?? ?? ?? ?? 83 BD ?? ?? ?? ?? 00 0F 84 2D 08 00 00 8B 8D ?? ?? ?? ?? 8B 91 B0 44 00 00 52 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 0C 8B 85 ?? ?? ?? ?? 0F B6 88 BD 46 00 00 83 F9 01 0F 85 45 02 00 00 8B 95 ?? ?? ?? ?? 89 95 ?? ?? ?? ??"), 0, FALSE));

		// Function: KGameSys_GetTransformSkillNumber at 0xa798d0
		KGameSys_GetTransformSkillNumber = reinterpret_cast<KGameSys_GetTransformSkillNumber_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 7D 08 00 75 04 33 C0 EB 2B 8B 45 08 0F B6 88 BD 46 00 00 83 F9 01 74 04 33 C0 EB 18 8B 55 08 0F B6 82 80 4D 00 00 83 F8 04 75 07 B8 01 00 00 00 EB 02 33 C0 5D C3"), 0, FALSE));

		// Function: KMainCharInfo_LearnSkillLevel at 0xa85840
		KMainCharInfo_LearnSkillLevel = reinterpret_cast<KMainCharInfo_LearnSkillLevel_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 3C C7 45 F4 ?? ?? ?? ?? 8B 45 F4 89 45 C8 8B 4D F4 8B 11 89 55 E4 8B 45 E4 89 45 F8 EB 09 8B 4D F8 83 C1 02 89 4D F8 C7 45 F0 ?? ?? ?? ?? 8B 55 F0 89 55 C4 8B 45 F0 8B 48 04 89 4D E0 8B 55 E0 89 55 DC 8B 45 F8 3B 45 DC 75 09 C7 45 EC 01 00 00 00 EB 07 C7 45 EC 00 00 00 00 8A 4D EC 88 4D FF 0F B6 55 FF 85 D2 75 09 C7 45 E8 01 00 00 00 EB 07 C7 45 E8 00 00 00 00 8A 45 E8 88 45 FE 0F B6 4D FE 85 C9 74 31 8B 55 F8 89 55 D8 8B 45 D8 89 45 D4 8B 4D D4 0F B6 11 3B 55 08 75 15"), 0, FALSE));

		// Function SetMonsterTargetId missing address, skipping.
		// Function: CGame_Character_Reset_ComboSkill at 0x9c19b0
		CGame_Character_Reset_ComboSkill = reinterpret_cast<CGame_Character_Reset_ComboSkill_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 15 A1 ?? ?? ?? ?? 83 B8 0C 9F 00 00 00 74 07 33 C0 E9 A6 00 00 00 83 7D 08 00 74 13 0F B6 0D ?? ?? ?? ?? 3B 4D 08 75 07 33 C0 E9 8D 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 C6 05 ?? ?? ?? ?? 00 C6 05 ?? ?? ?? ?? 00 C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C6 05 ?? ?? ?? ?? 00 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 83 7D 08 FF 74 3A 8B 15 ?? ?? ?? ?? 0F B6 82 CC 4B 00 00 3B 45 08 74 28 8B 0D ?? ?? ?? ?? 0F B6 91 CC 4B 00 00 85 D2 74 11 6A 00 68 ?? ?? ?? ?? 6A 1A E8 ?? ?? ?? ?? 83 C4 0C E8 ?? ?? ?? ?? 90 B8 01 00 00 00 5D C3"), 0, FALSE));

		// Function: CGame_Character_Reset_RangeSkill at 0x9c1b00
		CGame_Character_Reset_RangeSkill = reinterpret_cast<CGame_Character_Reset_RangeSkill_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC A1 ?? ?? ?? ?? C6 80 A4 4C 00 00 00 8B 0D ?? ?? ?? ?? C6 81 A5 4C 00 00 00 8B 15 ?? ?? ?? ?? 0F 57 C0 F3 0F 11 82 A8 4C 00 00 A1 ?? ?? ?? ?? 0F 57 C0 F3 0F 11 80 B0 4C 00 00 5D C3"), 0, FALSE));

		// Function: CGame_Character_Reset_PileSkill at 0x9c1a80
		CGame_Character_Reset_PileSkill = reinterpret_cast<CGame_Character_Reset_PileSkill_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC C6 05 ?? ?? ?? ?? 00 6A 01 E8 ?? ?? ?? ?? 83 C4 04 5D C3"), 0, FALSE));

		// Function: KMacro_CSkill_SetPileCount at 0x98ce80
		KMacro_CSkill_SetPileCount = reinterpret_cast<KMacro_CSkill_SetPileCount_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 89 4D FC 8B 45 FC 8B 4D 08 89 88 1C 01 00 00 8B 55 FC 8B 45 FC 8B 8A 20 01 00 00 3B 88 1C 01 00 00 7D 12 8B 55 FC 8B 45 FC 8B 88 20 01 00 00 89 8A 1C 01 00 00 8B E5 5D C2 04 00"), 0, FALSE));

		// Function: TreeClear at 0xb317fa
		TreeClear = reinterpret_cast<TreeClear_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("33 C0 50 50 50 50 50 E8 ?? ?? ?? ?? 83 C4 14 C3"), 0, FALSE));

		// Function: IteratorInc at 0x8b0660
		IteratorInc = reinterpret_cast<IteratorInc_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 10 89 4D FC 8B 45 FC 8B 08 8B 51 08 0F BE 42 0D 85 C0 74 37 8B 4D FC 8B 11 8B 42 04 89 45 F8 8B 4D F8 0F BE 51 0D 85 D2 75 17 8B 45 FC 8B 4D F8 8B 10 3B 51 08 75 0A 8B 45 FC 8B 4D F8 89 08 EB D3 8B 55 FC 8B 45 F8 89 02 EB 30 8B 4D FC 8B 11 8B 42 08 89 45 F4 8B 4D F4 8B 11 0F BE 42 0D 85 C0 75 0A 8B 4D F4 8B 11 89 55 F4 EB E9 8B 45 F4 89 45 F0 8B 4D F0 8B 55 FC 89 0A 8B 45 FC"), 0, FALSE));

		// Function IteratorDeref missing address, skipping.
		// Function ToServer missing address, skipping.
		// Function KGameSys_SetTip_InGuildWar missing address, skipping.
		// Function: KMacro_CSkill_SendSkill at 0x986cf0
		KMacro_CSkill_SendSkill = reinterpret_cast<KMacro_CSkill_SendSkill_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC ?? 89 4D FC 8B 45 FC 0F B6 88 F6 00 00 00 83 F9 03 75 31 8B 55 FC 83 BA E0 00 00 00 06 75 25 A1 ?? ?? ?? ?? 8B 88 68 47 00 00 83 E1 10"), 0, FALSE));

		// Function: KGameSys_SetActionMacro at 0xa991f0
		KGameSys_SetActionMacro = reinterpret_cast<KGameSys_SetActionMacro_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 50 8B 45 08 50 8B 0D ?? ?? ?? ?? 81 C1 8C 00 00 00 E8 ?? ?? ?? ?? 90 83 7D 0C 00 74 28 8B 0D ?? ?? ?? ?? 8B 55 0C 8B 42 74 89 81 00 01 00 00 8B 4D 0C 8B 51 74 52 68 ?? ?? ?? ?? 6A 01 E8 ?? ?? ?? ?? 83 C4 0C 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 5D C3"), 0, FALSE));

		// Function: CGameTarget_CollideBox at 0x9b25c0
		CGameTarget_CollideBox = reinterpret_cast<CGameTarget_CollideBox_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 34 89 4D FC 8B 45 FC 8B 88 78 47 00 00 81 E1 ?? ?? ?? ?? 8B 90 7C 47 00 00 83 E2 00 89 4D F4 89 55 F8 8B 45 F4 0B 45 F8 0F 85 94 00 00 00 8B 4D FC 8B 91 78 47 00 00 83 E2 00 8B 81 7C 47 00 00 25 00 00 01 00 89 55 EC 89 45 F0 8B 4D EC 0B 4D F0 75 6F 8B 55 FC 8B 82 48 47 00 00 83 E0 00 8B 8A 4C 47 00 00 81 E1 ?? ?? ?? ?? 89 45 E4 89 4D E8 8B 55 E4 0B 55 E8 75 49 8B 45 FC 8B 88 68 47 00 00 83 E1 10 8B 90 6C 47 00 00 83 E2 00 89 4D DC 89 55 E0 8B 45 DC 0B 45 E0 75 26 8B 4D FC 8B 91 68 47 00 00 81 E2 00 08 00 00 8B 81 6C 47 00 00 83 E0 00 89 55 D4"), 0, FALSE));

		// Function: CGame_Character_CheckKeyState at 0xa8acc0
		CGame_Character_CheckKeyState = reinterpret_cast<CGame_Character_CheckKeyState_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 0C 83 3D ?? ?? ?? ?? 00 75 07 33 C0 E9 15 01 00 00 83 7D 08 1B 75 45 E8 ?? ?? ?? ?? 85 C0 74 0A B8 01 00 00 00 E9 FC 00 00 00 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 85 C0 75 1F 6A 00 6A 00 6A 00 6A 00 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 14 B8 01 00 00 00 E9 CC 00 00 00 EB 68 83 7D 08 0D 75 62 E8 ?? ?? ?? ?? 89 45 FC 83 7D FC 00 74 21 83 7D FC 00 74 1B 8B 45 FC 8B 10 8B 4D FC 8B 82 90 00 00 00 FF D0 85 C0 74 07 33 C0 E9 95 00 00 00 83 7D 08 0D 75 26 83 7D FC 00 74 1A"), 0, FALSE));

		// Function UseTabKey missing address, skipping.
		// Function: KMacro_FindItem at 0x978fa0
		KMacro_FindItem = reinterpret_cast<KMacro_FindItem_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 8B 45 08 50 6A 02 E8 ?? ?? ?? ?? 83 C4 08 5D C3"), 0, FALSE));

		// Function: XEngine_CollidePoint at 0x959f30
		XEngine_CollidePoint = reinterpret_cast<XEngine_CollidePoint_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 54 A1 ?? ?? ?? ?? 33 C5 89 45 FC A1 ?? ?? ?? ?? 25 00 01 00 00 74 0A 0F 57 C0 F3 0F 11 45 E0 EB 0D F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 45 E0 F3 0F 10 45 E0 F3 0F 11 05 ?? ?? ?? ?? 8B 4D 0C F3 0F 10 01 F3 0F 59 05 ?? ?? ?? ?? F3 0F 11 45 D8 8B 55 0C F3 0F 10 42 04 F3 0F 59 05 ?? ?? ?? ?? F3 0F 11 45 D4 8B 45 0C F3 0F 10 40 08 F3 0F 59 05 ?? ?? ?? ?? F3 0F 11 45 D0 F3 0F 10 45 D8 F3 0F 11 45 F0 F3 0F 10 45 D4 F3 0F 11 45 F4 F3 0F 10 45 D0 F3 0F 11 45 F8 8B 4D F0 89 0D ?? ?? ?? ?? 8B 55 F4 89 15 ?? ?? ?? ?? 8B 45 F8 A3 ?? ?? ?? ?? 8B 4D 08 F3 0F 10 01 F3 0F 58 05 ?? ?? ?? ?? F3 0F 11 45 CC 8B 55 08 F3 0F 10 42 04 F3 0F 58 05 ?? ?? ?? ?? F3 0F 11 45 C8 8B 45 08 F3 0F 10 40 08"), 0, FALSE));

		// Function: KBattle_UI_DrawOnCharacter at 0xa08740
		KBattle_UI_DrawOnCharacter = reinterpret_cast<KBattle_UI_DrawOnCharacter_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 08 89 4D FC C7 45 F8 00 00 00 00 8B 45 FC 8B 88 AC 10 00 00 83 C1 01 8B 55 FC 89 8A AC 10 00 00 8B 45 0C 99 33 C2 2B C2 89 45 0C 8B 45 FC 83 B8 AC 10 00 00 1E 7C 0D 8B 4D FC C7 81 AC 10 00 00 00 00 00 00 8B 55 FC 6B 82 AC 10 00 00 30 8B 4D FC 8D 54 01 3C 52 8B 45 0C 50 8B 4D FC E8 ?? ?? ?? ?? 8B 4D FC 6B 91 AC 10 00 00 30 8B 4D FC 89 44 11 50 83 7D 08 05 74 1E 83 7D 08 06 74 18 83 7D 08 07 74 12 83 7D 08 08 74 0C 83 7D 08 09 74 06 83 7D 08 0D 75 1E 8B 55 08 8B 45 FC 8B 0C 90 8B 81 94 00 00 00 99"), 0, FALSE));

		// Function: KGameSysOnLButtonDown at 0xa8ae20
		KGameSysOnLButtonDown = reinterpret_cast<KGameSysOnLButtonDown_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 81 EC 58 01 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC A1 ?? ?? ?? ?? 25 00 00 10 00"), 0, FALSE));

		// Function: KGameSysOnRButtonDown at 0xa91c60
		KGameSysOnRButtonDown = reinterpret_cast<KGameSysOnRButtonDown_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 48 83 3D ?? ?? ?? ?? 00 74 14 A1 ?? ?? ?? ?? 83 B8 E4 00 00 00 00 74 06 83 7D 08 00 75 07 33 C0 E9 86 02 00 00 83 3D ?? ?? ?? ?? 00 75 41 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 26 83 7D 08 00 74 20 8B 4D 08 8B 91 30 44 00 00 52 8B 4D FC E8 ?? ?? ?? ?? 8B 45 FC 8B 10 8B 4D FC 8B 42 0C FF D0 90 E9 3A 02 00 00 83 3D ?? ?? ?? ?? 00 0F 84 2D 02 00 00 8B 0D ?? ?? ?? ?? 83 B9 9C 47 00 00 00 0F 85 1A 02 00 00 6A FF 6A FF 6A FF E8 ?? ?? ?? ?? 83 C4 0C C6 05 ?? ?? ?? ?? 00 83 7D 08 00 0F 84 31 01 00 00 8B 55 08 0F B6 82 BD 46 00 00 83 F8 01"), 0, FALSE));

		// Function: KMainCharInfo_FindItemFromIID at 0xa81270
		KMainCharInfo_FindItemFromIID = reinterpret_cast<KMainCharInfo_FindItemFromIID_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 3C C7 45 F4 ?? ?? ?? ?? 8B 45 F4 89 45 C8 8B 4D F4 8B 11 89 55 E4 8B 45 E4 89 45 F8 EB 09 8B 4D F8 83 C1 68 89 4D F8 C7 45 F0 ?? ?? ?? ?? 8B 55 F0 89 55 C4 8B 45 F0 8B 48 04 89 4D E0 8B 55 E0 89 55 DC 8B 45 F8 3B 45 DC 75 09 C7 45 EC 01 00 00 00 EB 07 C7 45 EC 00 00 00 00 8A 4D EC 88 4D FF 0F B6 55 FF 85 D2 75 09 C7 45 E8 01 00 00 00 EB 07 C7 45 E8 00 00 00 00 8A 45 E8 88 45 FE 0F B6 4D FE 85 C9 74 2D 8B 55 F8 89 55 D8 8B 45 D8 89 45 D4 8B 4D D4 8B 51 1C 3B 55 08 75 11"), 0, FALSE));

		// Function: KMsg_Get at 0x97ad00
		KMsg_Get = reinterpret_cast<KMsg_Get_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 04 8B 88 E4 00 00 00 51 6A 02 E8 ?? ?? ?? ?? 83 C4 08 5D C3"), 0, FALSE));

		// Function: KMsg_Get_Prefix at 0x97a4c0
		KMsg_Get_Prefix = reinterpret_cast<KMsg_Get_Prefix_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 40 8B 45 0C 50 0F B6 4D 08 51 E8 ?? ?? ?? ?? 83 C4 08 89 45 E8 C7 45 EC ?? ?? ?? ?? 8B 55 EC 89 55 C0 8D 45 E8 50 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 89 45 E4 8B 4D E4 89 4D F0 C7 45 E0 ?? ?? ?? ?? 8B 55 E0 89 55 DC 8B 45 DC 89 45 D8 8B 4D D8 8B 11 89 55 D4 8B 45 D4 89 45 D0 8B 4D F0 3B 4D D0 75 09 C7 45 F8 01 00 00 00 EB 07 C7 45 F8 00 00 00 00 8A 55 F8 88 55 FF 0F B6 45 FF 85 C0 75 09 C7 45 F4 01 00 00 00 EB 07 C7 45 F4 00 00 00 00 8A 4D F4 88 4D FE 0F B6 55 FE 85 D2 74 22 8B 45 F0"), 0, FALSE));

		// Function: KMacro_CItem_IsUseable at 0x97ba40
		KMacro_CItem_IsUseable = reinterpret_cast<KMacro_CItem_IsUseable_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 89 4D FC 8B 45 FC 8B 80 64 01 00 00 83 E0 02 8B E5 5D C3"), 0, FALSE));

		// Function: KMsg_SkillName at 0x98d1f0
		KMsg_SkillName = reinterpret_cast<KMsg_SkillName_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 75 07 B8 ?? ?? ?? ?? EB 08 8B 4D FC E8 ?? ?? ?? ?? 8B E5 5D C3"), 0, FALSE));

		// Function: KWindowCollector_Load at 0xa873d0
		KWindowCollector_Load = reinterpret_cast<KWindowCollector_Load_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 48 83 7D 08 00 74 13 8B 45 08 50 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 0C C7 45 F8 00 00 00 00 83 7D 0C 00 74 12 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 F8 EB 0F 8B 4D 08 51 E8 ?? ?? ?? ?? 83 C4 04 89 45 F8 83 7D F8 00 75 07 33 C0 E9 10 01 00 00 C7 45 F4 ?? ?? ?? ?? 8B 55 F4 83 C2 01 89 55 E8 8B 45 F4 8A 08 88 4D FF 83 45 F4 01 80 7D FF 00 75 EE 8B 55 F4 2B 55 E8 89 55 E4 8B 45 E4 89 45 E0 8B 4D E0 89 4D DC 8B 55 DC 52 68 ?? ?? ?? ?? 8B 4D F8 81 C1 8C 00 00 00"), 0, FALSE));

		// Function HellRelated missing address, skipping.
		// Function: KGameSys_SetHellTime at 0xa4a380
		KGameSys_SetHellTime = reinterpret_cast<KGameSys_SetHellTime_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 0F B6 45 0C A2 ?? ?? ?? ?? 69 4D 08 E8 03 00 00 89 0D ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 5D C3"), 0, FALSE));

		// Function: KGameSys_RefreshHellTime at 0xa4a3c0
		KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 89 4D FC 8B 45 FC C6 80 A8 01 00 00 01 FF 15 ?? ?? ?? ?? A3 ?? ?? ?? ?? 8B E5 5D C3"), 0, FALSE));
		if(!KGameSys_RefreshHellTime)
			KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 89 4D FC 8B 45 FC C6 80 A8 01 00 00 01 90 E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? 8B E5 5D C3"), 0, FALSE));


		// Global: KGameSys_m_pChattingControl at 0xc748b8 (offset 5)
		KGameSys_m_pChattingControl = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 11 0F B6 45 08 50 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 5D C3"),
			5,  // offset to global
			TRUE // extract global variable
		);

		// Global: CMyD3DApplication_g_pMyD3DApp at 0xc77900 (offset 7)
		CMyD3DApplication_g_pMyD3DApp = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 1C A1 ?? ?? ?? ?? 89 45 F4 8B 4D F4 C7 81 E0 03 00 00 00 00 00 00 8B 55 F4 0F 57 C0 F3 0F 11 82 EC 03 00 00 83 3D ?? ?? ?? ?? FF 74 1C 6A 01 A1 ?? ?? ?? ?? 50 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? ?? ?? ?? ?? 0F B6 4D 08 89 4D FC 8B 55 FC 83 EA 01 89 55 FC 83 7D FC 03 0F 87 12 01 00 00 8B 45 FC FF 24 85 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 89 4D F0 8B 55 F0 C7 82 E0 03 00 00 01 00 00 00 8B 45 F0 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 80 EC 03 00 00 6A 00 68 ?? ?? ?? ?? B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? E9 C4 00 00 00 8B 0D ?? ?? ?? ?? 89 4D EC 8B 55 EC C7 82 E0 03 00 00 01 00 00 00 8B 45 EC F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 80 EC 03 00 00 6A 00 68 ?? ?? ?? ?? B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? E9 80 00 00 00 8B 0D ?? ?? ?? ?? 89 4D E8 8B 55 E8 C7 82 E0 03 00 00 01 00 00 00 8B 45 E8 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 80 EC 03 00 00 6A 00 68 ?? ?? ?? ?? B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? EB 3F 8B 0D ?? ?? ?? ?? 89 4D E4 8B 55 E4 C7 82 E0 03 00 00 01 00 00 00 8B 45 E4 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 80 EC 03 00 00 6A 00 68 ?? ?? ?? ?? B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? 0F B6 4D 0C 89 4D F8 8B 55 F8 83 EA 5F 89 55 F8 83 7D F8 04 0F 87 8A 00 00 00 8B 45 F8 FF 24 85 ?? ?? ?? ?? 68 02 04 00 00 E8 ?? ?? ?? ?? 83 C4 04 50 6A 01 E8 ?? ?? ?? ?? 83 C4 08 EB 66 68 03 04 00 00 E8 ?? ?? ?? ?? 83 C4 04 50 6A 01 E8 ?? ?? ?? ?? 83 C4 08 EB 4C 68 04 04 00 00 E8 ?? ?? ?? ?? 83 C4 04 50 6A 01 E8 ?? ?? ?? ?? 83 C4 08 EB 32 68 05 04 00 00 E8 ?? ?? ?? ?? 83 C4 04 50 6A 01 E8 ?? ?? ?? ?? 83 C4 08 EB 18 68 06 04 00 00 E8 ?? ?? ?? ?? 83 C4 04 50 6A 01 E8 ?? ?? ?? ?? 83 C4 08 8A 4D 08 88 0D ?? ?? ?? ?? 8B E5 5D C3"),
			7,  // offset to global
			TRUE // extract global variable
		);

		// Global: KMainCharInfo_m_byJob at 0xc7368e (offset 7)
		KMainCharInfo_m_byJob = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 51 0F B6 05 ?? ?? ?? ?? 89 45 FC 83 7D 08 02 72 2A 83 7D 08 0B 74 24 81 7D 08 C8 00 00 00 74 1B 81 7D 08 C9 00 00 00 74 12 81 7D 08 CA 00 00 00 74 09 81 7D 08 CB 00 00 00 75 07 C7 45 FC 00 00 00 00 8B 4D FC C1 E1 10 0B 4D 08 51 6A 04 E8 ?? ?? ?? ?? 83 C4 08 8B E5 5D C3"),
			7,  // offset to global
			TRUE // extract global variable
		);

		// Global: KMainCharInfo_m_byGrade at 0xc25098 (offset 141)
		KMainCharInfo_m_byGrade = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC 3C 01 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 8D ?? ?? ?? ?? B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 0D ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 83 C4 04 89 85 ?? ?? ?? ?? 83 BD ?? ?? ?? ?? 00 74 50 8B 8D ?? ?? ?? ?? 83 C1 14 E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 8B 95 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 05 ?? ?? ?? ?? 50 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 0F 84 A5 00 00 00 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? 89 8D ?? ?? ?? ?? 8B 95 ?? ?? ?? ?? 83 C2 01 89 95 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 8A 08 88 8D ?? ?? ?? ?? 83 85 ?? ?? ?? ?? 01 80 BD ?? ?? ?? ?? 00 75 E2 8B 95 ?? ?? ?? ?? 2B 95 ?? ?? ?? ?? 89 95 ?? ?? ?? ?? 74 48 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 E8 ?? ?? ?? ?? 85 C0 74 17 E8 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 0F B6 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? 33 15 ?? ?? ?? ?? 89 95 ?? ?? ?? ?? A1 ?? ?? ?? ?? 50 8B 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 68 04 01 00 00 8D 95 ?? ?? ?? ?? 52 E8 ?? ?? ?? ?? 83 C4 14 8D 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 51 8B 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 14 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 68 04 01 00 00 8D 85 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 10 8D 8D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 0F B7 05 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 68 04 01 00 00 8D 8D ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 83 C4 14 8D 95 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 05 ?? ?? ?? ?? 50 0F B7 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 68 04 01 00 00 8D 95 ?? ?? ?? ?? 52 E8 ?? ?? ?? ?? 83 C4 14 8D 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 05 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 05 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 05 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B7 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 0F B7 88 F6 27 00 00 85 C9 74 0C C7 85 ?? ?? ?? ?? 01 00 00 00 EB 0A C7 85 ?? ?? ?? ?? 00 00 00 00 8A 95 ?? ?? ?? ?? 88 95 ?? ?? ?? ?? 0F B6 85 ?? ?? ?? ?? 85 C0 74 1D 8B 8D ?? ?? ?? ?? 81 C1 D0 27 00 00 E8 ?? ?? ?? ?? C7 85 ?? ?? ?? ?? 00 00 00 00 EB 15 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? C7 85 ?? ?? ?? ?? 00 00 00 00 8B 4D FC 33 CD E8 ?? ?? ?? ?? 8B E5 5D C3"),
			141,  // offset to global
			TRUE // extract global variable
		);

		// Global: KGameSys_m_byMortal at 0xc746c2 (offset 353)
		KGameSys_m_byMortal = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC D0 00 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 4D A8 8B 4D A8 E8 ?? ?? ?? ?? 90 8B 45 A8 83 78 58 00 0F 84 A9 06 00 00"),
			353,  // offset to global
			TRUE // extract global variable
		);

		// Global: KGameSys_m_nMP at 0xc7480c (offset 124)
		KGameSys_m_nMP = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 28 83 3D ?? ?? ?? ?? 00 7F 0A C7 05 ?? ?? ?? ?? 01 00 00 00 83 3D ?? ?? ?? ?? 00 7F 0A C7 05 ?? ?? ?? ?? 01 00 00 00 83 3D ?? ?? ?? ?? 00 7F 1C 7C 09 83 3D ?? ?? ?? ?? 00 77 11 33 C0 C7 05 ?? ?? ?? ?? 01 00 00 00 A3 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 33 0D ?? ?? ?? ?? 89 4D F8 8B 55 F8 F3 0F 2A C2 F3 0F 2A 0D ?? ?? ?? ?? F3 0F 5E C1 F3 0F 11 45 EC F3 0F 2A 05 ?? ?? ?? ?? F3 0F 2A 0D ?? ?? ?? ?? F3 0F 5E C1 F3 0F 11 45 F0 8B 15 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? F3 0F 11 45 F4 E8 ?? ?? ?? ?? F3 0F 10 4D F4 F3 0F 5E C8 F3 0F 11 4D E8 A1 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 89 45 E0 89 4D E4 8B 15 ?? ?? ?? ?? A1 ?? ?? ?? ?? 89 55 D8 89 45 DC 83 3D ?? ?? ?? ?? 00 75 02 EB 68 83 3D ?? ?? ?? ?? 00 74 38 51 F3 0F 10 45 F0 F3 0F 11 04 24 51 F3 0F 10 45 EC F3 0F 11 04 24 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 51 F3 0F 10 45 E8 F3 0F 11 04 24 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 11 8B 4D FC 8B 11 8B 4D FC 8B 82 FC 00 00 00 FF D0 90 8B E5 5D C3"),
			124,  // offset to global
			TRUE // extract global variable
		);

		// Global: CGame_Character_m_Master at 0xc60bd0 (offset 5)
		CGame_Character_m_Master = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 15 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 6A 00 E8 ?? ?? ?? ?? 83 C4 04 5D C3"),
			5,  // offset to global
			TRUE // extract global variable
		);

		// Global: CGame_Character_m_Target_Clicked at 0xc250a0 (offset 11)
		CGame_Character_m_Target_Clicked = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 E4 F8 83 EC 70 83 3D ?? ?? ?? ?? 00 0F 84 73 02 00 00 83 3D ?? ?? ?? ?? 09 0F 85 66 02 00 00 A1 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 04 89 04 24 83 3C 24 00 75 0A B8 01 00 00 00 E9 47 02 00 00 8B 0D ?? ?? ?? ?? 8B 14 24 F3 0F 10 81 CC 46 00 00 F3 0F 5C 82 58 04 00 00 F3 0F 11 44 24 14 F3 0F 5A 44 24 14 0F 54 05 ?? ?? ?? ?? F2 0F 5A C0 F3 0F 11 44 24 18 F3 0F 10 44 24 18 F3 0F 11 44 24 1C F3 0F 10 44 24 1C F3 0F 11 44 24 10 A1 ?? ?? ?? ?? 8B 0C 24 F3 0F 10 80 D4 46 00 00 F3 0F 5C 81 60 04 00 00 F3 0F 11 44 24 20 F3 0F 5A 44 24 20 0F 54 05 ?? ?? ?? ?? F2 0F 5A C0 F3 0F 11 44 24 24 F3 0F 10 44 24 24 F3 0F 11 44 24 28 F3 0F 10 44 24 28 F3 0F 11 44 24 0C F3 0F 10 44 24 0C F3 0F 59 44 24 0C F3 0F 10 4C 24 10 F3 0F 59 4C 24 10 F3 0F 58 C8 F3 0F 5A C1 E8 ?? ?? ?? ?? F2 0F 5A C0 F3 0F 11 44 24 2C F3 0F 10 05 ?? ?? ?? ?? 0F 2F 44 24 2C 0F 86 35 01 00 00 8B 15 ?? ?? ?? ?? 89 54 24 30 8B 04 24 F3 0F 10 80 58 04 00 00 F3 0F 11 44 24 04 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 44 24 50 8B 4C 24 30 83 E9 20 C1 E1 0D F3 0F 2A C1 F3 0F 58 05 ?? ?? ?? ?? F3 0F 58 44 24 04 F3 0F 11 44 24 04 F3 0F 5A 44 24 04 F2 0F 11 44 24 60 DD 44 24 60 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 5C 24 34 F3 0F 10 44 24 34 F3 0F 2C D0 89 54 24 38 8B 44 24 38 C1 F8 05 89 44 24 4C 8B 0D ?? ?? ?? ?? 89 4C 24 3C 8B 14 24 F3 0F 10 82 60 04 00 00 F3 0F 11 44 24 08 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 44 24 54 8B 44 24 3C 83 E8 20 C1 E0 0D F3 0F 2A C0 F3 0F 58 05 ?? ?? ?? ?? F3 0F 58 44 24 08 F3 0F 11 44 24 08 F3 0F 5A 44 24 08 F2 0F 11 44 24 68 DD 44 24 68 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 5C 24 40 F3 0F 10 44 24 40 F3 0F 2C C8 89 4C 24 44 8B 54 24 44 C1 FA 05 89 54 24 48 8B 44 24 48 50 8B 4C 24 50 51 8B 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 6A 1D E8 ?? ?? ?? ?? 83 C4 14 B8 01 00 00 00 EB 37 EB 33 A1 ?? ?? ?? ?? 8B 88 78 47 00 00 81 E1 00 02 00 00 8B 90 7C 47 00 00 83 E2 00 89 4C 24 58 89 54 24 5C 8B 44 24 58 0B 44 24 5C 74 07 B8 01 00 00 00 EB 02 33 C0 8B E5 5D C3"),
			11,  // offset to global
			TRUE // extract global variable
		);

		KGameSys_m_nSelUID = CGame_Character_m_Target_Clicked;

		// Global: EntityIDs at 0xc60f20 (offset 4)
		EntityIDs = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC 68 01 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 4D A0 8B 45 A0 8B 48 0C 89 4D 80 8B 55 A0 8B 42 04 89 45 EC 8B 4D A0 8B 51 08 89 55 F0 8B 45 A0 8B 48 04 8B 55 A0 03 4A 0C 89 4D F4 8B 45 A0 8B 48 08 8B 55 A0 03 4A 10 89 4D F8 A1 ?? ?? ?? ?? 3B 45 A0 74 1F"),
			192,  // offset to global
			TRUE // extract global variable
		);

		if (EntityIDs)
			EntityIDsEnd = EntityIDs + 8;

		// Global EntityIDsEnd at 0xc60f24 - no xrefs found; attempting pattern at containing function
		// cannot find containing function for 0xc60f24, skipping.

		// Global: XSystem_m_originPatchX at 0xc24cfc (offset 15)
		XSystem_m_originPatchX = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 20 89 4D FC F3 0F 2A 45 0C A1 ?? ?? ?? ?? C1 E0 0D F3 0F 2A C8 F3 0F 5C C1 F3 0F 11 45 EC F3 0F 10 45 EC 8B 4D FC F3 0F 2A 89 A0 01 00 00 F3 0F 5C C1 F3 0F 11 45 F4 F3 0F 2A 45 10 8B 15 ?? ?? ?? ?? C1 E2 0D F3 0F 2A CA F3 0F 5C C1 F3 0F 11 45 E8 F3 0F 10 45 E8 8B 45 FC F3 0F 2A 88 A4 01 00 00 F3 0F 5C C1 F3 0F 11 45 F0 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 45 F8 83 3D ?? ?? ?? ?? 00 74 0D F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 45 F8 F3 0F 10 05 ?? ?? ?? ?? F3 0F 59 45 F8 F3 0F 59 45 F4 8B 4D FC 0F B6 91 CD 01 00 00 F3 0F 2A CA F3 0F 59 C1 F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 45 F4 F3 0F 10 45 F0 0F 57 05 ?? ?? ?? ?? F3 0F 10 0D ?? ?? ?? ?? F3 0F 59 4D F8 F3 0F 59 C1 8B 45 FC 0F B6 88 CD 01 00 00 F3 0F 2A C9 F3 0F 59 C1 F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 45 F0 F3 0F 2C 55 F4 89 55 E0 F3 0F 2C 45 F0 89 45 E4 8B 4D 08 8B 55 E0 8B 45 E4 89 11 89 41 04 8B 45 08 8B E5 5D C2 0C 00"),
			15,  // offset to global
			TRUE // extract global variable
		);

		// Global: XSystem_m_originPatchY at 0xc24d00 (offset 67)
		XSystem_m_originPatchY = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 20 89 4D FC F3 0F 2A 45 0C A1 ?? ?? ?? ?? C1 E0 0D F3 0F 2A C8 F3 0F 5C C1 F3 0F 11 45 EC F3 0F 10 45 EC 8B 4D FC F3 0F 2A 89 A0 01 00 00 F3 0F 5C C1 F3 0F 11 45 F4 F3 0F 2A 45 10 8B 15 ?? ?? ?? ?? C1 E2 0D F3 0F 2A CA F3 0F 5C C1 F3 0F 11 45 E8 F3 0F 10 45 E8 8B 45 FC F3 0F 2A 88 A4 01 00 00 F3 0F 5C C1 F3 0F 11 45 F0 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 45 F8 83 3D ?? ?? ?? ?? 00 74 0D F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 45 F8 F3 0F 10 05 ?? ?? ?? ?? F3 0F 59 45 F8 F3 0F 59 45 F4 8B 4D FC 0F B6 91 CD 01 00 00 F3 0F 2A CA F3 0F 59 C1 F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 45 F4 F3 0F 10 45 F0 0F 57 05 ?? ?? ?? ?? F3 0F 10 0D ?? ?? ?? ?? F3 0F 59 4D F8 F3 0F 59 C1 8B 45 FC 0F B6 88 CD 01 00 00 F3 0F 2A C9 F3 0F 59 C1 F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 45 F0 F3 0F 2C 55 F4 89 55 E0 F3 0F 2C 45 F0 89 45 E4 8B 4D 08 8B 55 E0 8B 45 E4 89 11 89 41 04 8B 45 08 8B E5 5D C2 0C 00"),
			67,  // offset to global
			TRUE // extract global variable
		);

		// Global: CGame_Character_m_byUseComboSkill at 0xc60be8 (offset 42)
		CGame_Character_m_byUseComboSkill = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 15 A1 ?? ?? ?? ?? 83 B8 0C 9F 00 00 00 74 07 33 C0 E9 A6 00 00 00 83 7D 08 00 74 13 0F B6 0D ?? ?? ?? ?? 3B 4D 08 75 07 33 C0 E9 8D 00 00 00 C7 05 ?? ?? ?? ?? 00 00 00 00 C6 05 ?? ?? ?? ?? 00 C6 05 ?? ?? ?? ?? 00 C7 05 ?? ?? ?? ?? 00 00 00 00 C7 05 ?? ?? ?? ?? ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 00 00 00 00 C6 05 ?? ?? ?? ?? 00 E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 83 7D 08 FF 74 3A 8B 15 ?? ?? ?? ?? 0F B6 82 CC 4B 00 00 3B 45 08 74 28 8B 0D ?? ?? ?? ?? 0F B6 91 CC 4B 00 00 85 D2 74 11 6A 00 68 ?? ?? ?? ?? 6A 1A E8 ?? ?? ?? ?? 83 C4 0C E8 ?? ?? ?? ?? 90 B8 01 00 00 00 5D C3"),
			42,  // offset to global
			TRUE // extract global variable
		);

		// Global: CGame_Character_m_bSkillCast at 0xc60bda (offset 37)
		CGame_Character_m_bSkillCast = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 68 ?? ?? ?? ?? 6A 06 E8 ?? ?? ?? ?? 83 C4 08 A1 ?? ?? ?? ?? 0F B6 88 CC 4B 00 00 85 C9 7E 1E 0F B6 15 ?? ?? ?? ?? 85 D2 75 13 68 ?? ?? ?? ?? 6A 06 E8 ?? ?? ?? ?? 83 C4 08 33 C0 EB 2A 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 0F B6 C0 85 C0 74 13 68 ?? ?? ?? ?? 6A 06 E8 ?? ?? ?? ?? 83 C4 08 33 C0 EB 05 B8 01 00 00 00 5D C3"),
			37,  // offset to global
			TRUE // extract global variable
		);

		// Global: CGame_Character_m_bComboSkill at 0xc60be4 (offset 5)
		CGame_Character_m_bComboSkill = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 08 83 3D ?? ?? ?? ?? 00 74 37 A1 ?? ?? ?? ?? 89 45 FC 8B 4D FC 89 4D F8"),
			8,  // offset to global
			TRUE // extract global variable
		);

		// Global TabKeyRange missing address, skipping.
		// Global KSetting_op_m_nParty_Refusal at 0xc250dd - no xrefs found; attempting pattern at containing function
		// cannot find containing function for 0xc250dd, skipping.

		// Global: KSetting_op_m_nTrade_Refusal at 0xc250dc (offset 624)
		KSetting_op_m_nTrade_Refusal = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC 8C 00 00 00 89 4D FC 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 08 8B 45 FC 8B 88 28 44 00 00 8B 51 74 89 55 D0 83 7D D0 00 75 05 E9 97 06 00 00"),
			624,  // offset to global
			TRUE // extract global variable
		);

		if (KSetting_op_m_nTrade_Refusal) {
			KSetting_op_m_nParty_Refusal = KSetting_op_m_nTrade_Refusal + 1;
			KSetting_op_m_nPVP_Refusal = KSetting_op_m_nTrade_Refusal + 2;
		}

		// Global KSetting_op_m_nPVP_Refusal at 0xc250de - no xrefs found; attempting pattern at containing function
		// cannot find containing function for 0xc250de, skipping.

		// Global: KGameSys_m_bTarget at 0xc747d8 (offset 267)
		KGameSys_m_bTarget = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 34 A1 ?? ?? ?? ?? 33 C5 89 45 FC 83 7D 08 00 75 07 33 C0 E9 4A 01 00 00 A1 ?? ?? ?? ?? 05 CC 46 00 00 8B 08 89 4D E4 8B 50 04 89 55 E8 8B 40 08 89 45 EC 8B 0D ?? ?? ?? ?? 81 C1 CC 46 00 00 89 4D DC 8B 55 08 81 C2 CC 46 00 00 89 55 E0 8B 45 E0 8B 4D DC F3 0F 10 00 F3 0F 5C 01 F3 0F 11 45 D8 8B 55 E0 8B 45 DC F3 0F 10 42 04 F3 0F 5C 40 04 F3 0F 11 45 D4 8B 4D E0 8B 55 DC F3 0F 10 41 08 F3 0F 5C 42 08 F3 0F 11 45 D0 F3 0F 10 45 D8 F3 0F 11 45 F0 F3 0F 10 45 D4 F3 0F 11 45 F4 F3 0F 10 45 D0 F3 0F 11 45 F8 A1 ?? ?? ?? ?? 8B 88 28 44 00 00 F3 0F 2A 81 8C 00 00 00 F3 0F 58 45 E8 F3 0F 11 45 E8 8B 55 08 8B 82 28 44 00 00 F3 0F 2A 80 8C 00 00 00 F3 0F 58 45 F4 F3 0F 11 45 F4 C7 05 ?? ?? ?? ?? A0 00 00 00 8D 4D F0 51 8D 55 E4 52 E8 ?? ?? ?? ?? 83 C4 08 89 45 CC 83 7D CC 00 75 1B 83 3D ?? ?? ?? ?? 00 74 50 8B 45 08 8B 88 28 44 00 00 81 79 18 7F 01 00 00 75 3E C7 05 ?? ?? ?? ?? 00 00 00 00 C6 05 ?? ?? ?? ?? 00 6A 00 6A FE E8 ?? ?? ?? ?? 83 C4 08 6A FF 68 FA D2 00 00 68 70 03 00 00 E8 ?? ?? ?? ?? 83 C4 04 50 E8 ?? ?? ?? ?? 83 C4 0C 33 C0 EB 05 B8 01 00 00 00 8B 4D FC 33 CD E8 ?? ?? ?? ?? 8B E5 5D C3"),
			267,  // offset to global
			TRUE // extract global variable
		);

		// Global: XEngine_m_nAction at 0xc5d3b4 (offset 5)
		XEngine_m_nAction = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC C7 05 ?? ?? ?? ?? 04 00 00 00 68 FF 03 00 00 B8 04 00 00 00 6B C8 00 8B 91 ?? ?? ?? ?? B8 04 00 00 00 6B C8 00 8B 12 8B 89 ?? ?? ?? ?? 8B 42 10 FF D0 90 5D C3"),
			5,  // offset to global
			TRUE // extract global variable
		);

		// Global: bSetFrame at 0xc7634c (offset 499)
		bSetFrame = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC 28 01 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 8D ?? ?? ?? ?? 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 08 C7 05 ?? ?? ?? ?? 00 00 00 00 8B 85 ?? ?? ?? ?? C6 80 74 04 00 00 00 E8 ?? ?? ?? ?? 90 8B 0D ?? ?? ?? ?? 83 E1 01 74 1F 8B 15 ?? ?? ?? ?? 83 E2 FE 89 15 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? C7 80 68 03 00 00 00 00 00 00 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 8B 8D ?? ?? ?? ?? 8B 91 F0 00 00 00 8B 85 ?? ?? ?? ?? 8B 88 F0 00 00 00 8B 12 51 8B 82 A4 00 00 00 FF D0 85 C0 0F 8C 7F 08 00 00 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 08 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 75 0D 6A 01 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 74 09 83 3D ?? ?? ?? ?? 01 75 0E 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 EB 0C 8B 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 E8 ?? ?? ?? ?? B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 75 0B B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 8B 8D ?? ?? ?? ?? 83 B9 00 04 00 00 00 74 20 8B 95 ?? ?? ?? ?? 8B 82 00 04 00 00 8B 8D ?? ?? ?? ?? 8B 10 8B 89 00 04 00 00 8B 42 04 FF D0 90 8B 8D ?? ?? ?? ?? 83 B9 08 04 00 00 00 74 12 8B 95 ?? ?? ?? ?? 8B 8A 08 04 00 00 E8 ?? ?? ?? ?? 90 8B 85 ?? ?? ?? ?? 83 B8 0C 04 00 00 00 74 12 8B 8D ?? ?? ?? ?? 8B 89 0C 04 00 00 E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 75 39 8B 15 ?? ?? ?? ?? 89 95 ?? ?? ?? ?? 83 BD ?? ?? ?? ?? 00 74 0D B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 EB 0B B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 E8 ?? ?? ?? ?? 90 E8 ?? ?? ?? ?? 90 E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 0F 84 F6 06 00 00 6A 00 8B 85 ?? ?? ?? ?? 05 D2 02 00 00 50 68 ?? ?? ?? ?? 51 0F 57 C0 F3 0F 11 04 24 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 8B 8D ?? ?? ?? ?? 8B 89 58 03 00 00 E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 0F 84 94 00 00 00 8B 95 ?? ?? ?? ?? F3 0F 5A 82 64 03 00 00 83 EC 08 F2 0F 11 04 24 8B 85 ?? ?? ?? ?? F3 0F 5A 80 60 03 00 00 83 EC 08 F2 0F 11 04 24 8B 8D ?? ?? ?? ?? F3 0F 5A 81 5C 03 00 00 83 EC 08 F2 0F 11 04 24 68 ?? ?? ?? ?? 8D 95 ?? ?? ?? ?? 52 E8 ?? ?? ?? ?? 83 C4 20 6A 00 8D 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 8B 8D ?? ?? ?? ?? 8B 89 58 03 00 00 E8 ?? ?? ?? ?? 90 EB 42 6A 00 8B 95 ?? ?? ?? ?? 81 C2 78 02 00 00 52 68 ?? ?? ?? ?? 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 8B 85 ?? ?? ?? ?? 8B 88 58 03 00 00 E8 ?? ?? ?? ?? 90 8B 0D ?? ?? ?? ?? 51 8B 15 ?? ?? ?? ?? 52 A1 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8D 8D ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 83 C4 14 6A 00 8D 95 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 8B 85 ?? ?? ?? ?? 8B 88 58 03 00 00 E8 ?? ?? ?? ?? F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 68 ?? ?? ?? ?? 8D 8D ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 83 C4 40 6A 00 8D 95 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 8B 85 ?? ?? ?? ?? 8B 88 58 03 00 00 E8 ?? ?? ?? ?? C7 85 ?? ?? ?? ?? 00 00 00 00 C7 85 ?? ?? ?? ?? 00 00 00 00 8D 8D ?? ?? ?? ?? 51 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 EB 0C 8D 8D ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 C7 85 ?? ?? ?? ?? ?? ?? ?? ?? 8B 95 ?? ?? ?? ?? 89 95 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? 8B 11 89 95 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? 3B 8D ?? ?? ?? ?? 75 0C C7 85 ?? ?? ?? ?? 01 00 00 00 EB 0A C7 85 ?? ?? ?? ?? 00 00 00 00 8A 95 ?? ?? ?? ?? 88 95 ?? ?? ?? ?? 0F B6 85 ?? ?? ?? ?? 85 C0 75 0C C7 85 ?? ?? ?? ?? 01 00 00 00 EB 0A C7 85 ?? ?? ?? ?? 00 00 00 00 8A 8D ?? ?? ?? ?? 88 8D ?? ?? ?? ?? 0F B6 95 ?? ?? ?? ?? 85 D2 0F 84 84 00 00 00 8B 85 ?? ?? ?? ?? 83 C0 10 89 85 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? 89 8D ?? ?? ?? ?? 8B 95 ?? ?? ?? ?? 8B 42 04 0F B6 88 BD 46 00 00 85 C9 75 11 8B 95 ?? ?? ?? ?? 83 C2 01 89 95 ?? ?? ?? ?? EB 3F 8B 85 ?? ?? ?? ?? 83 C0 10 89 85 ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? 89 8D ?? ?? ?? ?? 8B 95 ?? ?? ?? ?? 8B 42 04 0F B6 88 BD 46 00 00 83 F9 01 75 0F 8B 95 ?? ?? ?? ?? 83 C2 01 89 95 ?? ?? ?? ?? E9 C8 FE FF FF 8B 85 ?? ?? ?? ?? 83 B8 6C 03 00 00 00 74 0C C7 85 ?? ?? ?? ?? ?? ?? ?? ?? EB 0A C7 85 ?? ?? ?? ?? ?? ?? ?? ?? 8B 8D ?? ?? ?? ?? 51 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 8B 95 ?? ?? ?? ?? 52 8B 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8D 8D ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 83 C4 1C 6A 00 8D 95 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 8B 85 ?? ?? ?? ?? 8B 88 58 03 00 00 E8 ?? ?? ?? ?? 90 83 3D ?? ?? ?? ?? 00 0F 84 AE 02 00 00 F3 0F 10 05 ?? ?? ?? ?? F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 85 ?? ?? ?? ?? D9 85 ?? ?? ?? ?? 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 9D ?? ?? ?? ?? F3 0F 10 05 ?? ?? ?? ?? F3 0F 5E 05 ?? ?? ?? ?? F3 0F 11 85 ?? ?? ?? ?? D9 85 ?? ?? ?? ?? 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 9D ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? F3 0F 10 81 D0 46 00 00 F3 0F 11 85 ?? ?? ?? ?? F3 0F 10 85 ?? ?? ?? ?? F3 0F 59 05 ?? ?? ?? ?? F3 0F 11 85 ?? ?? ?? ?? F3 0F 5A 85 ?? ?? ?? ?? F2 0F 11 85 ?? ?? ?? ?? DD 85 ?? ?? ?? ?? 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 9D ?? ?? ?? ?? F3 0F 10 85 ?? ?? ?? ?? F3 0F 2C D0 89 95 ?? ?? ?? ?? A1 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? F3 0F 10 81 D4 46 00 00 F3 0F 11 85 ?? ?? ?? ?? F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 85 ?? ?? ?? ?? 8B 95 ?? ?? ?? ?? 83 EA 20 C1 E2 0D F3 0F 2A C2 F3 0F 58 05 ?? ?? ?? ?? F3 0F 58 85 ?? ?? ?? ?? F3 0F 11 85 ?? ?? ?? ?? F3 0F 5A 85 ?? ?? ?? ?? F2 0F 11 85 ?? ?? ?? ?? DD 85 ?? ?? ?? ?? 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 9D ?? ?? ?? ?? F3 0F 10 85 ?? ?? ?? ?? F3 0F 2C C0 89 85 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 89 8D ?? ?? ?? ?? 8B 15 ?? ?? ?? ?? F3 0F 10 82 CC 46 00 00 F3 0F 11 85 ?? ?? ?? ?? F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 85 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 83 E8 20 C1 E0 0D F3 0F 2A C0 F3 0F 58 05 ?? ?? ?? ?? F3 0F 58 85 ?? ?? ?? ?? F3 0F 11 85 ?? ?? ?? ?? F3 0F 5A 85 ?? ?? ?? ?? F2 0F 11 85 ?? ?? ?? ?? DD 85 ?? ?? ?? ?? 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 9D ?? ?? ?? ?? F3 0F 10 85 ?? ?? ?? ?? F3 0F 2C C8 89 8D ?? ?? ?? ?? F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 F3 0F 10 85 ?? ?? ?? ?? F3 0F 2C D0 83 C2 20 52 F3 0F 10 85 ?? ?? ?? ?? F3 0F 2C C0 83 C0 20 50 8B 8D ?? ?? ?? ?? 51 8B 95 ?? ?? ?? ?? 52 8B 85 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 8D 8D ?? ?? ?? ?? 51 E8 ?? ?? ?? ?? 83 C4 34 6A 00 8D 95 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 51 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 04 24 8B 85 ?? ?? ?? ?? 8B 88 58 03 00 00 E8 ?? ?? ?? ?? 90 8B 8D ?? ?? ?? ?? 8B 91 F0 00 00 00 8B 85 ?? ?? ?? ?? 8B 88 F0 00 00 00 8B 12 51 8B 82 A8 00 00 00 FF D0 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 08 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 08 33 C0 8B 4D FC 33 CD E8 ?? ?? ?? ?? 8B E5 5D C3"),
			499,  // offset to global
			TRUE // extract global variable
		);

		// Packet: AttackPacketId at 0xa985ca (offset 2985)
		AttackPacketId = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 E4 F8 81 EC ?? ?? 00 00 83 3D ?? ?? ?? ?? 00 75 07 33 C0 E9 ?? ?? ?? ?? 83 3D ?? ?? ?? ?? 00 0F 84 ?? ?? 00 00 6A 00 A1 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 08 89 44 24 04 ?? ?? 24 04 00 0F 84 EA 00 00 00"),
			2465,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: PreSkillPacketId at 0x9c5990 (offset 12543)
		PreSkillPacketId = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 E4 F8 81 EC E0 07 00 00 A1 ?? ?? ?? ?? 33 C4 89 84 24 DC 07 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E A1 ?? ?? ?? ?? 83 B8 9C 47 00 00 00 74 05"),
			12544,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: PreSkillFocusShotPacketId at 0x9c5990 (offset 12543)
		PreSkillFocusShotPacketId = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 E4 F8 81 EC E0 07 00 00 A1 ?? ?? ?? ?? 33 C4 89 84 24 DC 07 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E A1 ?? ?? ?? ?? 83 B8 9C 47 00 00 00 74 05"),
			12544,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: SkillPacketId at 0x9c624c (offset 14779)
		SkillPacketId = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 E4 F8 81 EC E0 07 00 00 A1 ?? ?? ?? ?? 33 C4 89 84 24 DC 07 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E A1 ?? ?? ?? ?? 83 B8 9C 47 00 00 00 74 05"),
			14787,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: SkillBuffPacketId at 0x9c624c (offset 14779)
		SkillBuffPacketId = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 E4 F8 81 EC E0 07 00 00 A1 ?? ?? ?? ?? 33 C4 89 84 24 DC 07 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E A1 ?? ?? ?? ?? 83 B8 9C 47 00 00 00 74 05"),
			14787,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: itemPickupPacketId at 0xa991a4 (offset 579)
		itemPickupPacketId = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 E4 F8 83 EC 70 83 3D ?? ?? ?? ?? 00 0F 84 73 02 00 00 83 3D ?? ?? ?? ?? 09 0F 85 66 02 00 00 A1 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 04 89 04 24 83 3C 24 00 75 0A B8 01 00 00 00 E9 47 02 00 00 8B 0D ?? ?? ?? ?? 8B 14 24 F3 0F 10 81 CC 46 00 00 F3 0F 5C 82 58 04 00 00 F3 0F 11 44 24 14 F3 0F 5A 44 24 14 0F 54 05 ?? ?? ?? ?? F2 0F 5A C0 F3 0F 11 44 24 18 F3 0F 10 44 24 18 F3 0F 11 44 24 1C F3 0F 10 44 24 1C F3 0F 11 44 24 10 A1 ?? ?? ?? ?? 8B 0C 24 F3 0F 10 80 D4 46 00 00 F3 0F 5C 81 60 04 00 00 F3 0F 11 44 24 20 F3 0F 5A 44 24 20 0F 54 05 ?? ?? ?? ?? F2 0F 5A C0 F3 0F 11 44 24 24 F3 0F 10 44 24 24 F3 0F 11 44 24 28 F3 0F 10 44 24 28 F3 0F 11 44 24 0C F3 0F 10 44 24 0C F3 0F 59 44 24 0C F3 0F 10 4C 24 10 F3 0F 59 4C 24 10 F3 0F 58 C8 F3 0F 5A C1 E8 ?? ?? ?? ?? F2 0F 5A C0 F3 0F 11 44 24 2C F3 0F 10 05 ?? ?? ?? ?? 0F 2F 44 24 2C 0F 86 35 01 00 00 8B 15 ?? ?? ?? ?? 89 54 24 30 8B 04 24 F3 0F 10 80 58 04 00 00 F3 0F 11 44 24 04 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 44 24 50 8B 4C 24 30 83 E9 20 C1 E1 0D F3 0F 2A C1 F3 0F 58 05 ?? ?? ?? ?? F3 0F 58 44 24 04 F3 0F 11 44 24 04 F3 0F 5A 44 24 04 F2 0F 11 44 24 60 DD 44 24 60 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 5C 24 34 F3 0F 10 44 24 34 F3 0F 2C D0 89 54 24 38 8B 44 24 38 C1 F8 05 89 44 24 4C 8B 0D ?? ?? ?? ?? 89 4C 24 3C 8B 14 24 F3 0F 10 82 60 04 00 00 F3 0F 11 44 24 08 F3 0F 10 05 ?? ?? ?? ?? F3 0F 11 44 24 54 8B 44 24 3C 83 E8 20 C1 E0 0D F3 0F 2A C0 F3 0F 58 05 ?? ?? ?? ?? F3 0F 58 44 24 08 F3 0F 11 44 24 08 F3 0F 5A 44 24 08 F2 0F 11 44 24 68 DD 44 24 68 83 EC 08 DD 1C 24 E8 ?? ?? ?? ?? 83 C4 08 D9 5C 24 40 F3 0F 10 44 24 40 F3 0F 2C C8 89 4C 24 44 8B 54 24 44 C1 FA 05 89 54 24 48 8B 44 24 48 50 8B 4C 24 50 51 8B 15 ?? ?? ?? ?? 52 68 ?? ?? ?? ?? 6A 1D E8 ?? ?? ?? ?? 83 C4 14 B8 01 00 00 00 EB 37 EB 33 A1 ?? ?? ?? ?? 8B 88 78 47 00 00 81 E1 00 02 00 00 8B 90 7C 47 00 00 83 E2 00 89 4C 24 58 89 54 24 5C 8B 44 24 58 0B 44 24 5C 74 07 B8 01 00 00 00 EB 02 33 C0 8B E5 5D C3"),
			580,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: CGame_Character_CheckKeyState_Hook at 0xac5e36 (offset 2214)
		DWORD CGame_Character_CheckKeyState_Function = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC D0 07 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 8D ?? ?? ?? ?? C7 85 ?? ?? ?? ?? 00 00 00 00 8B 45 0C 89 85 ?? ?? ?? ?? 83 BD ?? ?? ?? ?? 1C 77 39 83 BD ?? ?? ?? ?? 1C 0F 84 CE 01 00 00 83 BD ?? ?? ?? ?? 01 0F 84 C5 00 00 00 83 BD ?? ?? ?? ?? 07 0F 84 DC 00 00 00 83 BD ?? ?? ?? ?? 08 0F 84 DA 00 00 00 E9 63 2B 00 00 81 BD ?? ?? ?? ?? 0D 01 00 00 77 43 81 BD ?? ?? ?? ?? 0D 01 00 00 0F 84 CF 00 00 00 8B 8D ?? ?? ?? ?? 83 E9 20 89 8D ?? ?? ?? ?? 81 BD ?? ?? ?? ?? E4 00 00 00 0F 87 28 2B 00 00 8B 95 ?? ?? ?? ?? 0F B6 82 ?? ?? ?? ?? FF 24 85 ?? ?? ?? ?? 81 BD ?? ?? ?? ?? 82 02 00 00 77 46 81 BD ?? ?? ?? ?? 82 02 00 00 0F 84 0E 01 00 00 8B 8D ?? ?? ?? ?? 81 E9 0E 01 00 00 89 8D ?? ?? ?? ?? 81 BD ?? ?? ?? ?? FC 00 00 00 0F 87 D6 2A 00 00 8B 95 ?? ?? ?? ?? 0F B6 82 ?? ?? ?? ?? FF 24 85 ?? ?? ?? ?? E9 BD 2A 00 00 6A 00 68 E8 03 00 00 6A 02 8B 4D 08"),
			2214,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: KGameSys_OnLButtonDown_Hook at 0xac7fd6 (offset 10822)
		DWORD KGameSys_OnLButtonDown_Hook = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC D0 07 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 8D ?? ?? ?? ?? C7 85 ?? ?? ?? ?? 00 00 00 00 8B 45 0C 89 85 ?? ?? ?? ?? 83 BD ?? ?? ?? ?? 1C 77 39 83 BD ?? ?? ?? ?? 1C 0F 84 CE 01 00 00 83 BD ?? ?? ?? ?? 01 0F 84 C5 00 00 00 83 BD ?? ?? ?? ?? 07 0F 84 DC 00 00 00 83 BD ?? ?? ?? ?? 08 0F 84 DA 00 00 00 E9 63 2B 00 00 81 BD ?? ?? ?? ?? 0D 01 00 00 77 43 81 BD ?? ?? ?? ?? 0D 01 00 00 0F 84 CF 00 00 00 8B 8D ?? ?? ?? ?? 83 E9 20 89 8D ?? ?? ?? ?? 81 BD ?? ?? ?? ?? E4 00 00 00 0F 87 28 2B 00 00 8B 95 ?? ?? ?? ?? 0F B6 82 ?? ?? ?? ?? FF 24 85 ?? ?? ?? ?? 81 BD ?? ?? ?? ?? 82 02 00 00 77 46 81 BD ?? ?? ?? ?? 82 02 00 00 0F 84 0E 01 00 00 8B 8D ?? ?? ?? ?? 81 E9 0E 01 00 00 89 8D ?? ?? ?? ?? 81 BD ?? ?? ?? ?? FC 00 00 00 0F 87 D6 2A 00 00 8B 95 ?? ?? ?? ?? 0F B6 82 ?? ?? ?? ?? FF 24 85 ?? ?? ?? ?? E9 BD 2A 00 00 6A 00 68 E8 03 00 00 6A 02 8B 4D 08"),
			10822,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: KGameSys_OnRButtonDown_Hook at 0x985bc0 (offset 0)
		DWORD KGameSys_OnRButtonDown_Hook = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 51 89 4D FC E8 ?? ?? ?? ?? 90 8B 45 FC 83 B8 CC 00 00 00 00 74 16 6A 00 8B 4D FC 8B 91 D4 00 00 00 52 E8 ?? ?? ?? ?? 83 C4 08 EB 09 8B 4D FC E8 ?? ?? ?? ?? 90 8B E5 5D C3"),
			0,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: KGuildSystem_DisConnect_InGuild_Hook at 0xaa97a8 (offset 712)
		DWORD KGuildSystem_DisConnect_InGuild_Hook = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC DC 00 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC C7 45 A8 00 00 00 00 C6 45 C3 00 8D 45 C3 50 8D 4D A8 51 68 ?? ?? ?? ?? 8B 55 08 52 E8 ?? ?? ?? ?? 83 C4 10 89 45 08 8D 4D DC E8 ?? ?? ?? ?? 8B 45 A8 89 45 A4 8B 4D A4 89 4D B8 8B 55 B8 83 C2 01 89 95 ?? ?? ?? ?? 8B 45 B8 8A 08 88 4D C2 83 45 B8 01 80 7D C2 00 75 EE 8B 55 B8 2B 95 ?? ?? ?? ?? 89 95 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 89 45 84 8B 4D 84 89 4D 80 8B 55 80 52 8B 45 A4 50 8D 4D DC E8 ?? ?? ?? ?? 89 85 ?? ?? ?? ?? C6 45 F4 06 8A 4D C3 88 4D F5"),
			712,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: GuildSystem::Banish_InGuild_Hook at 0xab8539 (offset 377)
		DWORD KGuildSystem_Banish_InGuild_Hook = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC E8 00 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC C7 45 B4 00 00 00 00 8D 45 B4 50 68 ?? ?? ?? ?? 8B 4D 08 51 E8 ?? ?? ?? ?? 83 C4 0C 89 45 08 C7 45 B0 ?? ?? ?? ?? 8B 55 B0 89 95 ?? ?? ?? ?? 8B 45 B0 8B 08 89 8D ?? ?? ?? ?? 8B 95 ?? ?? ?? ?? 89 55 D4 EB 09 8B 45 D4 83 C0 20 89 45 D4 C7 45 AC ?? ?? ?? ?? 8B 4D AC 89 8D ?? ?? ?? ?? 8B 55 AC 8B 42 04 89 45 98 8B 4D 98 89 4D 94 8B 55 D4 3B 55 94 75 09 C7 45 A8 01 00 00 00 EB 07 C7 45 A8 00 00 00 00 8A 45 A8 88 45 E3 0F B6 4D E3 85 C9 75 09 C7 45 A4 01 00 00 00 EB 07 C7 45 A4 00 00 00 00 8A 55 A4"),
			377,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Packet: KSetting_Load_Window_Resolution_Width_Hook at 0xab1264 (offset 212)
		DWORD KSetting_Load_Window_Resolution_Width_Hook = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 0C 68 ?? ?? ?? ?? A1 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? A3 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? FF 15"),
			212,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		if(!KSetting_Load_Window_Resolution_Width_Hook)
			KSetting_Load_Window_Resolution_Width_Hook = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 0C 68 ?? ?? ?? ?? A1 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 90 E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 90 E8"),
				212,  // offset to packet instruction (inst start)
				FALSE // extract packet instruction
			);

		// Packet: KSetting_Load_Window_Resolution_Height_Hook at 0xab127a (offset 234)
		DWORD KSetting_Load_Window_Resolution_Height_Hook = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 0C 68 ?? ?? ?? ?? A1 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? A3 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? FF 15"),
			234,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		if(!KSetting_Load_Window_Resolution_Height_Hook) 
			KSetting_Load_Window_Resolution_Height_Hook = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 0C 68 ?? ?? ?? ?? A1 ?? ?? ?? ?? 50 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 90 E8 ?? ?? ?? ?? A3 ?? ?? ?? ?? 68 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 51 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 90 E8"),
				234,  // offset to packet instruction (inst start)
				FALSE // extract packet instruction
			);

		// Global: NoMobCollisionFunction at 0x9b25c0 (offset 0)
		DWORD NoMobCollisionFunction = FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 34 89 4D FC 8B 45 FC 8B 88 78 47 00 00 81 E1 ?? ?? ?? ?? 8B 90 7C 47 00 00 83 E2 00 89 4D F4 89 55 F8 8B 45 F4 0B 45 F8 0F 85 94 00 00 00 8B 4D FC 8B 91 78 47 00 00 83 E2 00 8B 81 7C 47 00 00 25 00 00 01 00 89 55 EC 89 45 F0 8B 4D EC 0B 4D F0 75 6F 8B 55 FC 8B 82 48 47 00 00 83 E0 00 8B 8A 4C 47 00 00 81 E1 ?? ?? ?? ?? 89 45 E4 89 4D E8 8B 55 E4 0B 55 E8 75 49 8B 45 FC 8B 88 68 47 00 00 83 E1 10 8B 90 6C 47 00 00 83 E2 00 89 4D DC 89 55 E0 8B 45 DC 0B 45 E0 75 26 8B 4D FC 8B 91 68 47 00 00 81 E2 00 08 00 00 8B 81 6C 47 00 00 83 E0 00 89 55 D4"), 0, FALSE);

		// Global: ZoomAddress at 0xbd0f38 (offset 8620)
		ZoomAddress = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC D0 07 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 8D ?? ?? ?? ?? C7 85 ?? ?? ?? ?? 00 00 00 00 8B 45 0C"),
			8620,  // offset to global
			TRUE // extract global variable
		);

		// Packet: TwiceAsFastGetTickCountHook at 0x927e9f (offset 95)
		DWORD TwiceAsFastGetTickCountHook = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 30 89 4D F8 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 08 6A 71 6A 00 FF 15 ?? ?? ?? ?? 89 45 F4 C7 45 D4 00 00 00 00 6A 00 6A 00 6A 00 6A 00 8D 45 D0 50 FF 15 ?? ?? ?? ?? 90"),
			95,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		if(!TwiceAsFastGetTickCountHook)
			TwiceAsFastGetTickCountHook = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 30 89 4D F8 68 ?? ?? ?? ?? 6A 04 E8 ?? ?? ?? ?? 83 C4 08 6A 71 6A 00 90 E8 ?? ?? ?? ?? 89 45 F4 C7 45 D4 00 00 00 00 6A 00 6A 00 6A 00 6A 00 8D 45 D0 50 90 E8 ?? ?? ?? ?? 90"),
				95,  // offset to packet instruction (inst start)
				FALSE // extract packet instruction
			);

		// Packet: OnRecvHook at 0xae11a8 (offset 168)
		DWORD OnRecvFunction = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC B8 ?? ?? 00 00 E8 ?? ?? ?? ?? A1 ?? ?? ?? ?? 33 C5 89 45 FC 56 57 8B 45 08 0F B7 08 83 E9 02 51 8B 55 08 83 C2 02"),
			168,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

		// Function: XBaseModel_Create_Function at 0x992dc0
		DWORD XBaseModel_Create_Function = FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 81 EC 90 00 00 00 56 57 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 31 B9 01 00 00 00 6B D1 00 8B 45 FC 0F BE 4C 10 24 85 C9"), 0, FALSE);

		if(CGame_Character_CheckKeyState_Function)
			OverwriteJump(0xE8, (LPVOID)CGame_Character_CheckKeyState_Function, (int)CGame_Character_CheckKeyState_Hook, 5); //fixed ui
		//OverwriteJump(0xE8, (LPVOID)0x6467FA, (int)ClearTarget, 5); //missing

		if(KGameSys_OnLButtonDown_Hook)
			OverwriteJump(0xE8, (LPVOID)KGameSys_OnLButtonDown_Hook, (int)KGameSys_OnLButtonDownHook, 5); //fixed ui

		if (KGameSys_OnRButtonDown_Hook) {
			DWORD KGameSys_OnRButtonDown_Hook_Pointer = PointerFindPattern((DWORD)BaseAddressStart, BaseAddressEnd, reinterpret_cast<BYTE*>(&KGameSys_OnRButtonDown_Hook), _XOR_("xxxx"), 0, false);
			if (KGameSys_OnRButtonDown_Hook_Pointer) {
				OverwriteMemory((LPVOID)KGameSys_OnRButtonDown_Hook_Pointer, (int)KGameSys_OnRButtonDownHook); //fixed ui
#ifdef DEBUGMODE
				Log(false, _XOR_("OnRButtonDownHook [%X][%X]"), KGameSys_OnRButtonDown_Hook, KGameSys_OnRButtonDown_Hook_Pointer);
#endif
			}
		}

		//KGuildSystem::GetMyGuildClass
		if(KGuildSystem_DisConnect_InGuild_Hook)
			OverwriteJump(0xE8, (LPVOID)KGuildSystem_DisConnect_InGuild_Hook, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::DisConnect_InGuild  fixed ui
		//OverwriteJump(0xE8, (LPVOID)0x6EDAF0, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Secession_InGuild already good in this engine
		if(KGuildSystem_Banish_InGuild_Hook)
			OverwriteJump(0xE8, (LPVOID)KGuildSystem_Banish_InGuild_Hook, (int)KGuildSystem_AddToInfoMessage, 5); //GuildSystem::Banish_InGuild     fixed ui

		BYTE val = 0xEB;
		if(KSetting_Load_Window_Resolution_Width_Hook)
			MemMove((LPVOID)KSetting_Load_Window_Resolution_Width_Hook, &val, 1); //window resolution width  fixed ui
		if(KSetting_Load_Window_Resolution_Height_Hook)
			MemMove((LPVOID)KSetting_Load_Window_Resolution_Height_Hook, &val, 1); //window resolution height fixed ui

		if (NoMobCollisionFunction) {
			DWORD NoMobCollisionFunction_Pointer = PointerFindPattern((DWORD)BaseAddressStart, BaseAddressEnd, (PBYTE)reinterpret_cast<BYTE*>(&NoMobCollisionFunction), _XOR_("xxxx"), 0, false);
			while (NoMobCollisionFunction_Pointer) {
				OverwriteMemory((LPVOID)NoMobCollisionFunction_Pointer, (int)NoMobCollision); //fixed ui
#ifdef DEBUGMODE
				Log(false, _XOR_("No Mob Collision = [%X][%X]"), NoMobCollisionFunction, NoMobCollisionFunction_Pointer);
#endif
				NoMobCollisionFunction_Pointer = PointerFindPattern((DWORD)NoMobCollisionFunction_Pointer+1, BaseAddressEnd, (PBYTE)reinterpret_cast<BYTE*>(&NoMobCollisionFunction), _XOR_("xxxx"), 0, false);
			}
			/*
			OverwriteMemory((LPVOID)0xBA6910, (int)NoMobCollision); //fixed ui
			OverwriteMemory((LPVOID)0xBA69F8, (int)NoMobCollision); //fixed ui
			OverwriteMemory((LPVOID)0xBA6ACC, (int)NoMobCollision); //fixed ui
			OverwriteMemory((LPVOID)0xBABF94, (int)NoMobCollision); //fixed ui
			OverwriteMemory((LPVOID)0xBAE9F0, (int)NoMobCollision); //fixed ui
			*/
		}

		//9B5540

		//MemMove((LPVOID)0x9B59CE, &val, 1); //Patch something with Target Clicked == this, Don't need i guess?  fixed ui
		if (ZoomAddress) {
			//ZoomAddress = 0xBD0F38; //fixed ui
			ZoomValue = 179.625f;
			DWORD zoomDistance;
			std::memcpy(&zoomDistance, &ZoomValue, sizeof(ZoomValue));
			MemMove((LPVOID)ZoomAddress, &zoomDistance, 4);
		}

		//OverwriteMemory((LPVOID)0x833724, (int)sub_100056D0); //Check this out if it's important.
		if(TwiceAsFastGetTickCountHook)
			OverwriteJump(0xE8, (LPVOID)TwiceAsFastGetTickCountHook, (int)TwiceAsFastGetTickCount, 5u); //fixed ui

		if(OnRecvFunction)
			OverwriteJump(0xE8, (LPVOID)OnRecvFunction, (int)OnRecvHook, 5u); //fixed ui

#ifdef DEBUGMODE
		Log(false, _XOR_("KWindowCollector_CloseTop: [%X]"), KWindowCollector_CloseTop);
		Log(false, _XOR_("XBaseModel_Create: [%X]"), XBaseModel_Create);
		Log(false, _XOR_("KGameSys_AddInfoMessage: [%X]"), KGameSys_AddInfoMessage);
		Log(false, _XOR_("HotKeysHook: [%X]"), HotKeysHook);
		Log(false, _XOR_("KGameSys_m_bGamePlay: [%X]"), KGameSys_m_bGamePlay);
		Log(false, _XOR_("KGameSys_InGamePlay: [%X]"), KGameSys_InGamePlay);
		Log(false, _XOR_("CEditor_Clear: [%X]"), CEditor_Clear);
		Log(false, _XOR_("CEditor_Load: [%X]"), CEditor_Load);
		Log(false, _XOR_("Control_CContext_SetFocus: [%X]"), Control_CContext_SetFocus);
		Log(false, _XOR_("ProcessSocketMsg: [%X]"), ProcessSocketMsg);
		Log(false, _XOR_("KGameSys_AddChattingMessage: [%X]"), KGameSys_AddChattingMessage);
		Log(false, _XOR_("KMacro_FindSkill: [%X]"), KMacro_FindSkill);
		Log(false, _XOR_("CGame_Character_FindCharacter: [%X]"), CGame_Character_FindCharacter);
		Log(false, _XOR_("KMacro_CSkill_GetDelayTime: [%X]"), KMacro_CSkill_GetDelayTime);
		Log(false, _XOR_("KMacro_CSkill_GetDelayAmount: [%X]"), KMacro_CSkill_GetDelayAmount);
		Log(false, _XOR_("KMacro_CSkill_EvaluateParameter: [%X]"), KMacro_CSkill_EvaluateParameter);
		Log(false, _XOR_("KGameSys_SelUID: [%X]"), KGameSys_SelUID);
		Log(false, _XOR_("KGameSys_GetTransformSkillNumber: [%X]"), KGameSys_GetTransformSkillNumber);
		Log(false, _XOR_("KMainCharInfo_LearnSkillLevel: [%X]"), KMainCharInfo_LearnSkillLevel);
		Log(false, _XOR_("CGame_Character_Reset_ComboSkill: [%X]"), CGame_Character_Reset_ComboSkill);
		Log(false, _XOR_("CGame_Character_Reset_RangeSkill: [%X]"), CGame_Character_Reset_RangeSkill);
		Log(false, _XOR_("CGame_Character_Reset_PileSkill: [%X]"), CGame_Character_Reset_PileSkill);
		Log(false, _XOR_("KMacro_CSkill_SetPileCount: [%X]"), KMacro_CSkill_SetPileCount);
		Log(false, _XOR_("TreeClear: [%X]"), TreeClear);
		Log(false, _XOR_("IteratorInc: [%X]"), IteratorInc);
		Log(false, _XOR_("KMacro_CSkill_SendSkill: [%X]"), KMacro_CSkill_SendSkill);
		Log(false, _XOR_("KGameSys_SetActionMacro: [%X]"), KGameSys_SetActionMacro);
		Log(false, _XOR_("CGameTarget_CollideBox: [%X]"), CGameTarget_CollideBox);
		Log(false, _XOR_("CGame_Character_CheckKeyState: [%X]"), CGame_Character_CheckKeyState);
		Log(false, _XOR_("KMacro_FindItem: [%X]"), KMacro_FindItem);
		Log(false, _XOR_("XEngine_CollidePoint: [%X]"), XEngine_CollidePoint);
		Log(false, _XOR_("KBattle_UI_DrawOnCharacter: [%X]"), KBattle_UI_DrawOnCharacter);
		Log(false, _XOR_("KGameSysOnLButtonDown: [%X]"), KGameSysOnLButtonDown);
		Log(false, _XOR_("KGameSysOnRButtonDown: [%X]"), KGameSysOnRButtonDown);
		Log(false, _XOR_("KMainCharInfo_FindItemFromIID: [%X]"), KMainCharInfo_FindItemFromIID);
		Log(false, _XOR_("KMsg_Get: [%X]"), KMsg_Get);
		Log(false, _XOR_("KMsg_Get_Prefix: [%X]"), KMsg_Get_Prefix);
		Log(false, _XOR_("KMacro_CItem_IsUseable: [%X]"), KMacro_CItem_IsUseable);
		Log(false, _XOR_("KMsg_SkillName: [%X]"), KMsg_SkillName);
		Log(false, _XOR_("KWindowCollector_Load: [%X]"), KWindowCollector_Load);
		Log(false, _XOR_("KGameSys_SetHellTime: [%X]"), KGameSys_SetHellTime);
		Log(false, _XOR_("KGameSys_RefreshHellTime: [%X]"), KGameSys_RefreshHellTime);
		Log(false, _XOR_("KGameSys_m_pChattingControl: [%X]"), KGameSys_m_pChattingControl);
		Log(false, _XOR_("CMyD3DApplication_g_pMyD3DApp: [%X]"), CMyD3DApplication_g_pMyD3DApp);
		Log(false, _XOR_("KMainCharInfo_m_byJob: [%X]"), KMainCharInfo_m_byJob);
		Log(false, _XOR_("KMainCharInfo_m_byGrade: [%X]"), KMainCharInfo_m_byGrade);
		Log(false, _XOR_("KGameSys_m_byMortal: [%X]"), KGameSys_m_byMortal);
		Log(false, _XOR_("KGameSys_m_nMP: [%X]"), KGameSys_m_nMP);
		Log(false, _XOR_("CGame_Character_m_Master: [%X]"), CGame_Character_m_Master);
		Log(false, _XOR_("CGame_Character_m_Target_Clicked: [%X]"), CGame_Character_m_Target_Clicked);
		Log(false, _XOR_("EntityIDs: [%X]"), EntityIDs);
		Log(false, _XOR_("EntityIDsEnd: [%X]"), EntityIDsEnd);
		Log(false, _XOR_("XSystem_m_originPatchX: [%X]"), XSystem_m_originPatchX);
		Log(false, _XOR_("XSystem_m_originPatchY: [%X]"), XSystem_m_originPatchY);
		Log(false, _XOR_("CGame_Character_m_byUseComboSkill: [%X]"), CGame_Character_m_byUseComboSkill);
		Log(false, _XOR_("CGame_Character_m_bSkillCast: [%X]"), CGame_Character_m_bSkillCast);
		Log(false, _XOR_("CGame_Character_m_bComboSkill: [%X]"), CGame_Character_m_bComboSkill);
		Log(false, _XOR_("KSetting_op_m_nTrade_Refusal: [%X]"), KSetting_op_m_nTrade_Refusal);
		Log(false, _XOR_("KSetting_op_m_nParty_Refusal: [%X]"), KSetting_op_m_nParty_Refusal);
		Log(false, _XOR_("KSetting_op_m_nPVP_Refusal: [%X]"), KSetting_op_m_nPVP_Refusal);
		Log(false, _XOR_("KGameSys_m_bTarget: [%X]"), KGameSys_m_bTarget);
		Log(false, _XOR_("XEngine_m_nAction: [%X]"), XEngine_m_nAction);
		Log(false, _XOR_("bSetFrame: [%X]"), bSetFrame);
		Log(false, _XOR_("AttackPacketId: [%X]"), AttackPacketId);
		Log(false, _XOR_("PreSkillPacketId: [%X]"), PreSkillPacketId);
		Log(false, _XOR_("SkillPacketId: [%X]"), SkillPacketId);
		Log(false, _XOR_("itemPickupPacketId: [%X]"), itemPickupPacketId);
		Log(false, _XOR_("CGame_Character_CheckKeyState_Hook: [%X]"), CGame_Character_CheckKeyState_Function);
		Log(false, _XOR_("KGameSys_OnLButtonDown_Hook: [%X]"), KGameSys_OnLButtonDown_Hook);
		Log(false, _XOR_("KGameSys_OnRButtonDown_Hook: [%X]"), KGameSys_OnRButtonDown_Hook);
		Log(false, _XOR_("KGuildSystem_DisConnect_InGuild_Hook: [%X]"), KGuildSystem_DisConnect_InGuild_Hook);
		Log(false, _XOR_("KGuildSystem_Banish_InGuild_Hook: [%X]"), KGuildSystem_Banish_InGuild_Hook);
		Log(false, _XOR_("KSetting_Load_Window_Resolution_Width_Hook: [%X]"), KSetting_Load_Window_Resolution_Width_Hook);
		Log(false, _XOR_("KSetting_Load_Window_Resolution_Height_Hook: [%X]"), KSetting_Load_Window_Resolution_Height_Hook);
		Log(false, _XOR_("NoMobCollisionFunction: [%X]"), NoMobCollisionFunction);
		Log(false, _XOR_("ZoomAddress: [%X]"), ZoomAddress);
		Log(false, _XOR_("TwiceAsFastGetTickCountHook: [%X]"), TwiceAsFastGetTickCountHook);
		Log(false, _XOR_("OnRecvFunction: [%X]"), OnRecvFunction);
		Log(false, _XOR_("XBaseModel_Create_Function: [%X]"), XBaseModel_Create_Function);
#endif

		if (XBaseModel_Create_Function) {
			std::vector<uintptr_t> xrefs = FindFunctionXRefs(XBaseModel_Create_Function, BaseAddressStart, BaseAddressEnd);

			for (auto it = xrefs.begin(); it != xrefs.end(); ++it) {
				uintptr_t value = *it;
				OverwriteJump(0xE8, (LPVOID)value, (int)HideObjectsHook, 5u); //fixed ui
#ifdef DEBUGMODE
				Log(false, _XOR_("[HideObjects] XBaseModel: [%X]"), value);
#endif
			}
			/*
			OverwriteJump(0xE8, (LPVOID)0x994AD5, (int)HideObjectsHook, 5u); //fixed ui
			OverwriteJump(0xE8, (LPVOID)0xAFBEAF, (int)HideObjectsHook, 5u); //fixed ui
			OverwriteJump(0xE8, (LPVOID)0xB0A384, (int)HideObjectsHook, 5u); //fixed ui
			OverwriteJump(0xE8, (LPVOID)0xB159C5, (int)HideObjectsHook, 5u); //fixed ui
			*/
		}


		if (!CHyperView_SetText)
		{
			CHyperView_SetText = (void(__thiscall*)(int, const char*, const char*))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 08 89 4D F8 8B 45 08 50 8B 4D F8 8B 51 70 8B 45 F8 8B 12 8B 48 70 8B 42 44 FF D0 89 45 FC 83 7D FC 00 74 12 8B 4D 0C 51 8B 55 FC 8B 02 8B 4D FC 8B 50 58 FF D2 90 8B E5 5D C2 08 00"),
				0,
				FALSE);
#ifdef DEBUGMODE
			Log(false, _XOR_("CHyperView_SetText: [%X]\n"), CHyperView_SetText);
#endif
		}

		if (!KWindowCollector_Find)
		{
			KWindowCollector_Find = (int(__cdecl*)(const char*))FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 3C C7 45 F0 ?? ?? ?? ?? 8B 45 F0 89 45 C8 8B 4D F0 8B 11 89 55 E0 8B 45 E0 89 45 F8 EB 09 8B 4D F8 83 C1 04 89 4D F8 C7 45 EC ?? ?? ?? ?? 8B 55 EC 89 55 C4 8B 45 EC 8B 48 04 89 4D DC 8B 55 DC 89 55 D8 8B 45 F8 3B 45 D8 75 09 C7 45 E8 01 00 00 00 EB 07 C7 45 E8 00 00 00 00 8A 4D E8 88 4D FF 0F B6 55 FF 85 D2 75 09 C7 45 E4 01 00 00 00 EB 07 C7 45 E4 00 00 00 00 8A 45 E4 88 45 FE 0F B6 4D FE 85 C9 74 49 8B 55 F8 89 55 D4 8B 45 D4 89 45 D0 8B 4D D0 8B 11 89 55 F4 83 7D F4 00 74 2A 8B 4D F4 81 C1 6C 01 00 00 E8 ?? ?? ?? ?? 89 45 CC 8B 45 CC 50 8B 4D 08 51 E8 ?? ?? ?? ?? 83 C4 08 85 C0 75 05 8B 45 F4 EB 07 E9 4E FF FF FF 33 C0 8B E5 5D C3"), 0, FALSE);
#ifdef DEBUGMODE
			Log(false, _XOR_("KWindowCollector_Find: [%X]\n"), KWindowCollector_Find);
#endif
		}

		if (!KWindowCollector_CloseReservation)
		{
			KWindowCollector_CloseReservation = (bool(__cdecl*)(const char*))FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 83 EC 3C C7 45 F0 ?? ?? ?? ?? 8B 45 F0 89 45 C8 8B 4D F0 8B 11 89 55 E0 8B 45 E0 89 45 F8 EB 09 8B 4D F8 83 C1 04 89 4D F8 C7 45 EC ?? ?? ?? ?? 8B 55 EC 89 55 C4 8B 45 EC 8B 48 04 89 4D DC 8B 55 DC 89 55 D8 8B 45 F8 3B 45 D8 75 09 C7 45 E8 01 00 00 00 EB 07 C7 45 E8 00 00 00 00 8A 4D E8 88 4D FF 0F B6 55 FF 85 D2 75 09 C7 45 E4 01 00 00 00 EB 07 C7 45 E4 00 00 00 00 8A 45 E4 88 45 FE 0F B6 4D FE 85 C9 74 50 8B 55 F8 89 55 D4 8B 45 D4 89 45 D0 8B 4D D0 8B 11 89 55 F4 83 7D F4 00 74 31 8B 4D F4 81 C1 6C 01 00 00 E8 ?? ?? ?? ?? 89 45 CC 8B 45 CC 50 8B 4D 08 51 E8 ?? ?? ?? ?? 83 C4 08 85 C0 75 0C 8B 55 F4 52 E8 ?? ?? ?? ?? 83 C4 04 E9 47 FF FF FF 8B E5 5D C3"), 0, FALSE);
#ifdef DEBUGMODE
			Log(false, _XOR_("KWindowCollector_CloseReservation: [%X]\n"), KWindowCollector_CloseReservation);
#endif
		}

		if (!KHyperView_FindElement)
		{
			KHyperView_FindElement = (int(__thiscall*)(int, const char*))FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 89 4D FC 8B 45 FC 83 78 70 00 74 19 8B 4D 08 51 8B 55 FC 8B 42 70 8B 4D FC 8B 10 8B 49 70 8B 42 44 FF D0 EB 02 33 C0 8B E5 5D C2 04 00"), 0, FALSE);
#ifdef DEBUGMODE
			Log(false, _XOR_("KHyperView_FindElement: [%X]\n"), KHyperView_FindElement);
#endif
		}

		if (!Send_Skill) {
			Send_Skill = (bool(__cdecl*)(unsigned char bySkill, bool bGubun))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 E4 F8 81 EC E0 07 00 00 A1 ?? ?? ?? ?? 33 C4 89 84 24 DC 07 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E A1"),
				0,
				FALSE
			);
#ifdef DEBUGMODE
			Log(false, _XOR_("Send_Skill: [%X]\n"), Send_Skill);
#endif
		}

		if (!Send_Item) {
			Send_Item = (bool(__cdecl*)(int fmax))FindPattern(BaseAddressStart, BaseAddressEnd, _XOR_("55 8B EC 51 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 6A B9 01 00 00 00 85 C9 74 02 EB 1D F3 0F 5A 05 ?? ?? ?? ?? 83 EC 08 F2 0F 11 04 24 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 0C 8B 55 FC 89 15 ?? ?? ?? ?? 6A 00 8B 45 FC 05 58 04 00 00 83 EC 0C 8B CC 8B 10 89 11 8B 50 04 89 51 04 8B 40 08 89 41 08 6A 00 E8 ?? ?? ?? ?? 83 C4 14 C6 05 ?? ?? ?? ?? 01 B8 01 00 00 00 EB 33 EB 2F 0F B6 0D ?? ?? ?? ?? 85 C9 74 24 C6 05 ?? ?? ?? ?? 00 6A 08 68 ?? ?? ?? ?? 68 C0 00 00 00 E8 ?? ?? ?? ?? 83 C4 04 50 E8 ?? ?? ?? ?? 83 C4 0C 33 C0 8B E5 5D C3"), 0, FALSE);
#ifdef DEBUGMODE
			Log(false, _XOR_("Send_Item: [%X]\n"), Send_Item);
#endif
		}

		OutputDebugString(_XOR_("PROXYDLL: Bango hooks done.\r\n"));
	}

	if (isGameTheHyperNetwork) {
		OutputDebugString(_XOR_("PROXYDLL: isGameTheHyperNetwork detected.\r\n"));
		KWindowCollector_CloseTop = reinterpret_cast<KWindowCollector_CloseTop_t>(0x4802F0);
		CControlEx_CProgress_SetTip = reinterpret_cast<CControlEx_CProgress_SetTip_t>(0x5C4FC0);
		XBaseModel_Create = reinterpret_cast<XBaseModel_Create_t>(0x50ABA0);
		KGameSys_AddInfoMessage = reinterpret_cast<KGameSys_AddInfoMessage_t>(0x6CC8C0);
		HotKeysHook = reinterpret_cast<HotKeysHook_t>(0x6CB3D0);
		KGameSys_InGamePlay = reinterpret_cast<KGameSys_InGamePlay_t>(0x6D2390);
		CEditor_Clear = reinterpret_cast<CEditor_Clear_t>(0x749470);
		CEditor_Load = reinterpret_cast<CEditor_Load_t>(0x74A560);
		Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(0x747B10);
		ProcessSocketMsg = reinterpret_cast<ProcessSocketMsg_t>(0x65C8A0);
		KGameSys_AddChattingMessage = reinterpret_cast<KGameSys_AddChattingMessage_t>(0x6CC890);
		KCommand_ProcessCommand = (bool(__cdecl*)(const char*))0x6E4620;
		KMacro_FindSkill = reinterpret_cast<KMacro_FindSkill_t>(0x4D5950);
		CGame_Character_FindCharacter = reinterpret_cast<CGame_Character_FindCharacter_t>(0x428430);
		KMacro_CSkill_GetDelayTime = reinterpret_cast<KMacro_CSkill_GetDelayTime_t>(0x4DA680);
		KMacro_CSkill_GetDelayAmount = reinterpret_cast<KMacro_CSkill_GetDelayAmount_t>(0x4DA570);
		KMacro_CSkill_EvaluateParameter = reinterpret_cast<KMacro_CSkill_EvaluateParameter_t>(0x4D5A90);
		KGameSys_SelUID = reinterpret_cast<KGameSys_SelUID_t>(0x6C95D0);
		KGameSys_GetTransformSkillNumber = reinterpret_cast<KGameSys_GetTransformSkillNumber_t>(0x6C45F0);
		KMainCharInfo_LearnSkillLevel = reinterpret_cast<KMainCharInfo_LearnSkillLevel_t>(0x69BB90);
		SetMonsterTargetId = reinterpret_cast<SetMonsterTargetId_t>(0x433850);
		CGame_Character_Reset_ComboSkill = reinterpret_cast<CGame_Character_Reset_ComboSkill_t>(0x42DCF0);
		CGame_Character_Reset_RangeSkill = reinterpret_cast<CGame_Character_Reset_RangeSkill_t>(0x42DDD0);
		CGame_Character_Reset_PileSkill = reinterpret_cast<CGame_Character_Reset_PileSkill_t>(0x42DDB0);
		KMacro_CSkill_SetPileCount = reinterpret_cast<KMacro_CSkill_SetPileCount_t>(0x4DA8C0);
		TreeClear = reinterpret_cast<TreeClear_t>(0x7E6910);
		IteratorInc = reinterpret_cast<IteratorInc_t>(0x797D40);
		IteratorDeref = reinterpret_cast<IteratorDeref_t>(0x4ED920);
		ToServer = reinterpret_cast<ToServer_t>(0x42AB40);
		KGameSys_SetTip_InGuildWar = reinterpret_cast<KGameSys_SetTip_InGuildWar_t>(0x433730);
		KMacro_CSkill_SendSkill = reinterpret_cast<KMacro_CSkill_SendSkill_t>(0x4DA090);
		KGameSys_SetActionMacro = reinterpret_cast<KGameSys_SetActionMacro_t>(0x6CA290);
		CGameTarget_CollideBox = reinterpret_cast<CGameTarget_CollideBox_t>(0x41C3F0);
		CGame_Character_CheckKeyState = reinterpret_cast<CGame_Character_CheckKeyState_t>(0x6CBCD0);
		UseTabKey = reinterpret_cast<UseTabKey_t>(0x433480);
		KMacro_FindItem = reinterpret_cast<KMacro_FindItem_t>(0x4D5910);
		XEngine_CollidePoint = reinterpret_cast<XEngine_CollidePoint_t>(0x497B30);
		KBattle_UI_DrawOnCharacter = reinterpret_cast<KBattle_UI_DrawOnCharacter_t>(0x7850B0);
		KGameSysOnLButtonDown = reinterpret_cast<KGameSysOnLButtonDown_t>(0x6D1970);
		KGameSysOnRButtonDown = reinterpret_cast<KGameSysOnRButtonDown_t>(0x6C9FC0);
		KMainCharInfo_FindItemFromIID = reinterpret_cast<KMainCharInfo_FindItemFromIID_t>(0x696150);
		KMsg_Get = reinterpret_cast<KMsg_Get_t>(0x4B2550);
		KMsg_Get_Prefix = reinterpret_cast<KMsg_Get_Prefix_t>(0x4B25C0);
		KMacro_CItem_IsUseable = reinterpret_cast<KMacro_CItem_IsUseable_t>(0x4B3C90);
		KMsg_SkillName = reinterpret_cast<KMsg_SkillName_t>(0x4B2B80);
		KWindowCollector_Load = reinterpret_cast<KWindowCollector_Load_t>(0x6C0310);
		HellRelated = reinterpret_cast<HellRelated_t>(0x656E60);
		KGameSys_SetHellTime = reinterpret_cast<KGameSys_SetHellTime_t>(0x689D60);
		KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(0x689D20);

		KGameSys_m_pChattingControl = 0x9C961C;
		CMyD3DApplication_g_pMyD3DApp = 0x9E9AD0;
		KMainCharInfo_m_byJob = 0x9C948D;
		KMainCharInfo_m_byGrade = 0x8CE1E8;
		KGameSys_m_byMortal = 0x9C94C2;
		KGameSys_m_nMP = 0x9C9668;
		CGame_Character_m_Master = 0x8E05E4;
		CGame_Character_m_Target_Clicked = 0x8E0610;
		EntityIDs = 0x8E0614;
		EntityIDsEnd = 0x8E0618;
		XSystem_m_originPatchX = 0x8B42F8;
		XSystem_m_originPatchY = 0x8B42FC;
		CGame_Character_m_byUseComboSkill  = 0x8E05FC;
		KGameSys_m_nSelUID = 0x8CE1FC;
		CGame_Character_m_bSkillCast = 0x8E05EE;
		CGame_Character_m_bComboSkill = 0x8E05F8;
		KGameSys_m_bGamePlay = 0x9C96A0;
		TabKeyRange = 0x8E066C; //FLOAT VALUE for Tab key
		KSetting_op_m_nParty_Refusal = 0x8CE1D9;
		KSetting_op_m_nTrade_Refusal = 0x8CE1D8;
		KSetting_op_m_nPVP_Refusal = 0x8CE1DA;
		KGameSys_m_bTarget = 0x9C95FC;
		XEngine_m_nAction = 0x8ED0B8;
		BattleIndicator = 0x9C9990;

		bSetFrame = 0x9CB5A4;
		AttackPacketId = 0x6C55B9;
		PreSkillPacketId = 0x430EC2;
		PreSkillFocusShotPacketId = 0x431BCA;
		SkillPacketId = 0x4314C5;
		SkillAOEPacketId = 0x4315EE;
		SkillAOE2PacketId = 0x43157C;
		SkillBuffPacketId = 0x431CC7;
		MovePacketId = 0x42D150;
		StopMovePacketId = 0x42D153;
		useOnItemPacketId = 0x5992DB;
		itemPickupPacketId = 0x6C82BA;
		itemPickUpPacketAppender = 0x6C82A0;

		OverwriteJump(0xE8, (LPVOID)0x7CB636, (int)CGame_Character_CheckKeyState_Hook, 5);
		OverwriteJump(0xE8, (LPVOID)0x6467FA, (int)ClearTarget, 5);
		OverwriteJump(0xE8, (LPVOID)0x7CD3AF, (int)KGameSys_OnLButtonDownHook, 5);

		//KGuildSystem::GetMyGuildClass
		OverwriteJump(0xE8, (LPVOID)0x6ED11C, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::DisConnect_InGuild
		OverwriteJump(0xE8, (LPVOID)0x6EDAF0, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Secession_InGuild
		OverwriteJump(0xE8, (LPVOID)0x6ED6D0, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Banish_InGuild

		BYTE val = 0xEB;
		MemMove((LPVOID)0x6E87F1, &val, 1); //window resolution width
		MemMove((LPVOID)0x6E8807, &val, 1); //window resolution height
		OverwriteMemory((LPVOID)0x837584, (int)NoMobCollision);
		OverwriteMemory((LPVOID)0x833754, (int)NoMobCollision);
		OverwriteMemory((LPVOID)0x83364C, (int)NoMobCollision);
		OverwriteMemory((LPVOID)0x832D94, (int)NoMobCollision);
		OverwriteMemory((LPVOID)0x856B40, (int)KGameSys_OnRButtonDownHook);
		MemMove((LPVOID)0x41EF49, &val, 1); //Patch something with Target Clicked == this
		ZoomAddress = 0x880B6C;
		ZoomValue = 179.625f;
		DWORD zoomDistance;
		std::memcpy(&zoomDistance, &ZoomValue, sizeof(ZoomValue));
		MemMove((LPVOID)ZoomAddress, &zoomDistance, 4);

		//OverwriteMemory((LPVOID)0x833724, (int)sub_100056D0); //Check this out if it's important.

		OverwriteJump(0xE8, (LPVOID)0x48068E, (int)TwiceAsFastGetTickCount, 5u);
		OverwriteJump(0xE8, (LPVOID)0x63DD5C, (int)OnRecvHook, 5u);
		OverwriteJump(0xE8, (LPVOID)0x4BA8C0, (int)HideObjectsHook, 5u);
		OverwriteJump(0xE8, (LPVOID)0x52E6F4, (int)HideObjectsHook, 5u);
		OverwriteJump(0xE8, (LPVOID)0x5360AA, (int)HideObjectsHook, 5u);
		OverwriteJump(0xE8, (LPVOID)0x50B236, (int)HideObjectsHook, 5u);
		OverwriteJump(0xE8, (LPVOID)0x66821E, (int)HideObjectsHook, 5u);

		OutputDebugString(_XOR_("PROXYDLL: TheHyperNetwork hooks done.\r\n"));
	}

	if (isGameCurel) {
		OutputDebugString(_XOR_("PROXYDLL: Curel detected.\r\n"));
		KWindowCollector_CloseTop = reinterpret_cast<KWindowCollector_CloseTop_t>(0x466FB0); //fixed
		CControlEx_CProgress_SetTip = reinterpret_cast<CControlEx_CProgress_SetTip_t>(0); //not found
		XBaseModel_Create = reinterpret_cast<XBaseModel_Create_t>(0x4F4210); //fixed
		KGameSys_AddInfoMessage = reinterpret_cast<KGameSys_AddInfoMessage_t>(0x6989C0); //fixed
		HotKeysHook = reinterpret_cast<HotKeysHook_t>(0x697510); //fixed
		KGameSys_InGamePlay = reinterpret_cast<KGameSys_InGamePlay_t>(0x69E410); //fixed
		CEditor_Clear = reinterpret_cast<CEditor_Clear_t>(0x715050); //fixed
		CEditor_Load = reinterpret_cast<CEditor_Load_t>(0x716140); //fixed
		Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(0x713730); //fixed
		ProcessSocketMsg = reinterpret_cast<ProcessSocketMsg_t>(0x62DCD0); //fixed
		KGameSys_AddChattingMessage = reinterpret_cast<KGameSys_AddChattingMessage_t>(0x698990); //fixed
		KCommand_ProcessCommand = (bool(__cdecl*)(const char*))0x6B0850; //fixed
		KMacro_FindSkill = reinterpret_cast<KMacro_FindSkill_t>(0x4BBB00); //fixed
		CGame_Character_FindCharacter = reinterpret_cast<CGame_Character_FindCharacter_t>(0x40E000); //fixed
		KMacro_CSkill_GetDelayTime = reinterpret_cast<KMacro_CSkill_GetDelayTime_t>(0x4C05E0); //fixed
		KMacro_CSkill_GetDelayAmount = reinterpret_cast<KMacro_CSkill_GetDelayAmount_t>(0x4C04D0); //fixed
		KMacro_CSkill_EvaluateParameter = reinterpret_cast<KMacro_CSkill_EvaluateParameter_t>(0x4BBC40); //fixed
		KGameSys_SelUID = reinterpret_cast<KGameSys_SelUID_t>(0x695710); //fixed
		KGameSys_GetTransformSkillNumber = reinterpret_cast<KGameSys_GetTransformSkillNumber_t>(0x690760); //fixed
		KMainCharInfo_LearnSkillLevel = reinterpret_cast<KMainCharInfo_LearnSkillLevel_t>(0x669290); //fixed
		SetMonsterTargetId = reinterpret_cast<SetMonsterTargetId_t>(0x41A390); //fixed
		CGame_Character_Reset_ComboSkill = reinterpret_cast<CGame_Character_Reset_ComboSkill_t>(0x4149E0); //fixed
		CGame_Character_Reset_RangeSkill = reinterpret_cast<CGame_Character_Reset_RangeSkill_t>(0x414AC0); //fixed
		CGame_Character_Reset_PileSkill = reinterpret_cast<CGame_Character_Reset_PileSkill_t>(0x414AA0); //fixed
		KMacro_CSkill_SetPileCount = reinterpret_cast<KMacro_CSkill_SetPileCount_t>(0x4C0820); //fixed
		TreeClear = reinterpret_cast<TreeClear_t>(0x7B0E20); //fixed
		IteratorInc = reinterpret_cast<IteratorInc_t>(0x479F30); //fixed
		IteratorDeref = reinterpret_cast<IteratorDeref_t>(0x54E8C0); //fixed
		ToServer = reinterpret_cast<ToServer_t>(0x410A90); //fixed
		KGameSys_SetTip_InGuildWar = reinterpret_cast<KGameSys_SetTip_InGuildWar_t>(0x41A260); //fixed
		KMacro_CSkill_SendSkill = reinterpret_cast<KMacro_CSkill_SendSkill_t>(0x4BFFF0); //fixed
		KGameSys_SetActionMacro = reinterpret_cast<KGameSys_SetActionMacro_t>(0x6963D0); //fixed
		CGameTarget_CollideBox = reinterpret_cast<CGameTarget_CollideBox_t>(0x401920); //fixed
		CGame_Character_CheckKeyState = reinterpret_cast<CGame_Character_CheckKeyState_t>(0x697E10); //fixed
		UseTabKey = reinterpret_cast<UseTabKey_t>(0x419FA0); //fixed
		KMacro_FindItem = reinterpret_cast<KMacro_FindItem_t>(0x4BBAC0); //fixed
		XEngine_CollidePoint = reinterpret_cast<XEngine_CollidePoint_t>(0x47FAB0); //fixed
		KBattle_UI_DrawOnCharacter = reinterpret_cast<KBattle_UI_DrawOnCharacter_t>(0x7528E0); //fixed
		KGameSysOnLButtonDown = reinterpret_cast<KGameSysOnLButtonDown_t>(0x69D9F0); //fixed
		KGameSysOnRButtonDown = reinterpret_cast<KGameSysOnRButtonDown_t>(0x696100); //fixed
		KMainCharInfo_FindItemFromIID = reinterpret_cast<KMainCharInfo_FindItemFromIID_t>(0x663730); //fixed
		KMsg_Get = reinterpret_cast<KMsg_Get_t>(0x49A320); //fixed
		KMsg_Get_Prefix = reinterpret_cast<KMsg_Get_Prefix_t>(0x49A390); //fixed
		KMacro_CItem_IsUseable = reinterpret_cast<KMacro_CItem_IsUseable_t>(0x49B9A0); //fixed
		KMsg_SkillName = reinterpret_cast<KMsg_SkillName_t>(0x49A940); //fixed
		KWindowCollectorCurel_Load = reinterpret_cast<KWindowCollectorCurel_Load_t>(0x68C3A0); //fixed
		HellRelated = reinterpret_cast<HellRelated_t>(0x628190); //fixed
		KGameSys_SetHellTime = reinterpret_cast<KGameSys_SetHellTime_t>(0x6575C0); //fixed
		KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(0x657580); //fixed

		KGameSys_m_pChattingControl = 0x97DD68; //fixed
		CMyD3DApplication_g_pMyD3DApp = 0x99E0F8; //fixed
		KMainCharInfo_m_byJob = 0x97DBD5; //fixed
		KMainCharInfo_m_byGrade = 0x8843F0; //fixed
		KGameSys_m_byMortal = 0x97DC07; //fixed
		KGameSys_m_nMP = 0x97DDB4; //fixed
		CGame_Character_m_Master = 0x894E24; //fixed
		CGame_Character_m_Target_Clicked = 0x894E50; //fixed
		EntityIDs = 0x894E54; //fixed
		EntityIDsEnd = 0x894E58; //fixed
		XSystem_m_originPatchX = 0x86E558; //fixed
		XSystem_m_originPatchY = 0x86E55C; //fixed
		CGame_Character_m_byUseComboSkill = 0x894E3C; //fixed
		KGameSys_m_nSelUID = 0x884404; //fixed
		CGame_Character_m_bSkillCast = 0x894E2E; //fixed
		CGame_Character_m_bComboSkill = 0x894E38; //fixed
		KGameSys_m_bGamePlay = 0x97DDEC; //fixed
		TabKeyRange = 0x894EAC; //FLOAT VALUE for Tab key fixed
		KSetting_op_m_nParty_Refusal = 0x8843E1; //fixed
		KSetting_op_m_nTrade_Refusal = 0x8843E0; //fixed
		KSetting_op_m_nPVP_Refusal = 0x8843E2; //fixed
		KGameSys_m_bTarget = 0x97DD40; //fixed
		XEngine_m_nAction = 0x8A1918; //fixed
		BattleIndicator = 0x97E0B8; //fixed

		bSetFrame = 0x97FC0C; //fixed
		AttackPacketId = 0x6916A4; //fixed
		PreSkillPacketId = 0x417ABB; //fixed
		PreSkillFocusShotPacketId = 0x4187B4; //fixed
		SkillPacketId = 0x4180AF; //fixed
		SkillAOEPacketId = 0x4181D8; //fixed
		SkillAOE2PacketId = 0x418166; //fixed
		SkillBuffPacketId = 0x4188B1; //fixed
		MovePacketId = 0x413B97; //fixed
		StopMovePacketId = 0x413B9A; //fixed
		useOnItemPacketId = 0x57984B; //fixed
		itemPickupPacketId = 0x6943DA; //fixed
		itemPickUpPacketAppender = 0x6943C0; //fixed

		OverwriteJump(0xE8, (LPVOID)0x795EB6, (int)CGame_Character_CheckKeyState_Hook, 5); //fixed
		OverwriteJump(0xE8, (LPVOID)0x618382, (int)ClearTarget, 5); //fixed
		OverwriteJump(0xE8, (LPVOID)0x797C13, (int)KGameSys_OnLButtonDownHook, 5); //fixed

		//KGuildSystem::GetMyGuildClass
		OverwriteJump(0xE8, (LPVOID)0x6B90E6, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::DisConnect_InGuild  fixed
		OverwriteJump(0xE8, (LPVOID)0x6B9B02, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Secession_InGuild   fixed
		OverwriteJump(0xE8, (LPVOID)0x6B96B2, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Banish_InGuild      fixed

		BYTE val = 0xEB;
		MemMove((LPVOID)0x6B4861, &val, 1); //window resolution width fixed
		MemMove((LPVOID)0x6B4877, &val, 1); //window resolution height fixed
		OverwriteMemory((LPVOID)0x7F5D14, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7F66DC, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7F67DC, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7F85B4, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7F873C, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7F896C, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7FA604, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x819B1C, (int)KGameSys_OnRButtonDownHook); //fixed
		MemMove((LPVOID)0x404439, &val, 1); //Patch something with Target Clicked == this     fixed
		ZoomAddress = 0x8409A4; //fixed
		ZoomValue = 179.625f;
		DWORD zoomDistance;
		std::memcpy(&zoomDistance, &ZoomValue, sizeof(ZoomValue));
		MemMove((LPVOID)ZoomAddress, &zoomDistance, 4);

		//OverwriteMemory((LPVOID)0x833724, (int)sub_100056D0); //Check this out if it's important.

		OverwriteJump(0xE8, (LPVOID)0x46734E, (int)TwiceAsFastGetTickCount, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x60F85C, (int)OnRecvHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x4A285A, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x4F4896, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x519134, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x520A6A, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x63890E, (int)HideObjectsHook, 5u); //fixed

		OutputDebugString(_XOR_("PROXYDLL: Curel hooks done.\r\n"));
	}

	if (isGameOldEngine) {
		OutputDebugString(_XOR_("PROXYDLL: isGameOldEngine detected.\r\n"));
		KWindowCollector_CloseTop = reinterpret_cast<KWindowCollector_CloseTop_t>(0x45D3B0); //fixed
		CControlEx_CProgress_SetTip = reinterpret_cast<CControlEx_CProgress_SetTip_t>(0); //not found
		XBaseModel_Create = reinterpret_cast<XBaseModel_Create_t>(0x4D70F0); //fixed
		KGameSys_AddInfoMessage = reinterpret_cast<KGameSys_AddInfoMessage_t>(0x647660); //fixed
		HotKeysHook = reinterpret_cast<HotKeysHook_t>(0x6464F0); //fixed
		KGameSys_InGamePlay = reinterpret_cast<KGameSys_InGamePlay_t>(0x64CC90); //fixed
		CEditor_Clear = reinterpret_cast<CEditor_Clear_t>(0x6AD600); //fixed
		CEditor_Load = reinterpret_cast<CEditor_Load_t>(0x6AE700); //fixed
		Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(0x6ABCD0); //fixed
		ProcessSocketMsg = reinterpret_cast<ProcessSocketMsg_t>(0x5E86F0); //fixed
		KGameSys_AddChattingMessage = reinterpret_cast<KGameSys_AddChattingMessage_t>(0x647630); //fixed
		KCommand_ProcessCommand = (bool(__cdecl*)(const char*))0x65BF00; //fixed
		KMacro_FindSkill = reinterpret_cast<KMacro_FindSkill_t>(0x4A78B0); //fixed
		CGame_Character_FindCharacter = reinterpret_cast<CGame_Character_FindCharacter_t>(0x40C8D0); //fixed
		KMacro_CSkill_GetDelayTime = reinterpret_cast<KMacro_CSkill_GetDelayTime_t>(0x4ABCC0); //fixed
		KMacro_CSkill_GetDelayAmount = reinterpret_cast<KMacro_CSkill_GetDelayAmount_t>(0x4ABBC0); //fixed
		KMacro_CSkill_EvaluateParameter = reinterpret_cast<KMacro_CSkill_EvaluateParameter_t>(0x4A79F0); //fixed
		KGameSys_SelUID = reinterpret_cast<KGameSys_SelUID_t>(0x6445A0); //fixed
		KGameSys_GetTransformSkillNumber = reinterpret_cast<KGameSys_GetTransformSkillNumber_t>(0x63FC70); //fixed
		KMainCharInfo_LearnSkillLevel = reinterpret_cast<KMainCharInfo_LearnSkillLevel_t>(0x61B920); //fixed
		SetMonsterTargetId = reinterpret_cast<SetMonsterTargetId_t>(0x416BB0); //fixed
		CGame_Character_Reset_ComboSkill = reinterpret_cast<CGame_Character_Reset_ComboSkill_t>(0x411710); //fixed
		CGame_Character_Reset_RangeSkill = reinterpret_cast<CGame_Character_Reset_RangeSkill_t>(0x411800); //fixed
		CGame_Character_Reset_PileSkill = reinterpret_cast<CGame_Character_Reset_PileSkill_t>(0x4117E0); //fixed
		KMacro_CSkill_SetPileCount = reinterpret_cast<KMacro_CSkill_SetPileCount_t>(0x4ABED0); //fixed
		TreeClear = reinterpret_cast<TreeClear_t>(0); //not found
		IteratorInc = reinterpret_cast<IteratorInc_t>(0); //not found
		IteratorDeref = reinterpret_cast<IteratorDeref_t>(0); //not found
		ToServer = reinterpret_cast<ToServer_t>(0); //not found
		KGameSys_SetTip_InGuildWar = reinterpret_cast<KGameSys_SetTip_InGuildWar_t>(0x416AF0); //fixed
		KMacro_CSkill_SendSkill = reinterpret_cast<KMacro_CSkill_SendSkill_t>(0x4AB700); //fixed
		KGameSys_SetActionMacro = reinterpret_cast<KGameSys_SetActionMacro_t>(0x645200); //fixed
		CGameTarget_CollideBox = reinterpret_cast<CGameTarget_CollideBox_t>(0x4018A0); //fixed
		CGame_Character_CheckKeyState = reinterpret_cast<CGame_Character_CheckKeyState_t>(0x646DE0); //fixed
		UseTabKey = reinterpret_cast<UseTabKey_t>(0x416910); //fixed
		KMacro_FindItem = reinterpret_cast<KMacro_FindItem_t>(0x4A7870); //fixed
		XEngine_CollidePoint = reinterpret_cast<XEngine_CollidePoint_t>(0x4727C0); //fixed
		KBattle_UI_DrawOnCharacter = reinterpret_cast<KBattle_UI_DrawOnCharacter_t>(0x6E5910); //fixed
		KGameSysOnLButtonDown = reinterpret_cast<KGameSysOnLButtonDown_t>(0x64C210); //fixed
		KGameSysOnRButtonDown = reinterpret_cast<KGameSysOnRButtonDown_t>(0x644F30); //fixed
		KMainCharInfo_FindItemFromIID = reinterpret_cast<KMainCharInfo_FindItemFromIID_t>(0x617350); //fixed
		KMsg_Get = reinterpret_cast<KMsg_Get_t>(0x48A8D0); //fixed
		KMsg_Get_Prefix = reinterpret_cast<KMsg_Get_Prefix_t>(0x48A930); //fixed
		KMacro_CItem_IsUseable = reinterpret_cast<KMacro_CItem_IsUseable_t>(0x48BAE0); //fixed
		KMsg_SkillName = reinterpret_cast<KMsg_SkillName_t>(0x48AE30); //fixed
		KWindowCollector_Load = reinterpret_cast<KWindowCollector_Load_t>(0x63E660); //fixed
		HellRelated = reinterpret_cast<HellRelated_t>(0x5E45D0); //fixed
		KGameSys_SetHellTime = reinterpret_cast<KGameSys_SetHellTime_t>(0x60C260); //fixed
		KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(0x60C220); //fixed

		KGameSys_m_pChattingControl = 0x91DBBC; //fixed
		CMyD3DApplication_g_pMyD3DApp = 0x93DD90; //fixed
		KMainCharInfo_m_byJob = 0x91DA1D; //fixed
		KMainCharInfo_m_byGrade = 0x834E78; //fixed
		KGameSys_m_byMortal = 0x91DC64; //fixed
		KGameSys_m_nMP = 0x91DC08; //fixed
		CGame_Character_m_Master = 0x845904; //fixed
		CGame_Character_m_Target_Clicked = 0x845938; //fixed
		EntityIDs = 0x84593C; //fixed
		EntityIDsEnd = 0x845940; //fixed
		XSystem_m_originPatchX = 0x820770; //fixed
		XSystem_m_originPatchY = 0x820774; //fixed
		CGame_Character_m_byUseComboSkill = 0x845921; //fixed
		KGameSys_m_nSelUID = 0x834E8C; //fixed
		CGame_Character_m_bSkillCast = 0x845915; //fixed
		CGame_Character_m_bComboSkill = 0x84591C; //fixed
		KGameSys_m_bGamePlay = 0x91DC48; //fixed
		TabKeyRange = 0x845994; //FLOAT VALUE for Tab key, fixed
		KSetting_op_m_nParty_Refusal = 0x834E69; //fixed
		KSetting_op_m_nTrade_Refusal = 0x834E68; //fixed
		KSetting_op_m_nPVP_Refusal = 0x834E6A; //fixed
		KGameSys_m_bTarget = 0x91DB94; //fixed
		XEngine_m_nAction = 0x851F30; //fixed
		BattleIndicator = 0x91DF10; //fixed

		bSetFrame = 0x91F9FC; //fixed
		AttackPacketId = 0x640B25; //fixed
		PreSkillPacketId = 0x41458C; //fixed
		PreSkillFocusShotPacketId = 0x41549A; //fixed
		SkillPacketId = 0x414CAE; //fixed
		SkillAOEPacketId = 0x414F08; //fixed
		SkillAOE2PacketId = 0x414DFC; //fixed
		SkillBuffPacketId = 0x41559E; //fixed
		MovePacketId = 0x410CDF; //fixed
		StopMovePacketId = 0x410CE2; //fixed
		useOnItemPacketId = 0x54AC7D; //fixed
		itemPickupPacketId = 0x64338A; //fixed
		itemPickUpPacketAppender = 0; //not found

		OverwriteJump(0xE8, (LPVOID)0x7216D9, (int)CGame_Character_CheckKeyState_Hook, 5); //fixed
		OverwriteJump(0xE8, (LPVOID)0x5D53FE, (int)ClearTarget, 5); //fixed
		OverwriteJump(0xE8, (LPVOID)0x7231EB, (int)KGameSys_OnLButtonDownHook, 5); //fixed

		//KGuildSystem::GetMyGuildClass
		//OverwriteJump(0xE8, (LPVOID)0x6ED11C, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::DisConnect_InGuild
		//OverwriteJump(0xE8, (LPVOID)0x6EDAF0, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Secession_InGuild
		//OverwriteJump(0xE8, (LPVOID)0x6ED6D0, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Banish_InGuild

		BYTE val = 0xEB;
		MemMove((LPVOID)0x65F9A1, &val, 1); //window resolution width fixed
		MemMove((LPVOID)0x65F9B7, &val, 1); //window resolution height fixed
		OverwriteMemory((LPVOID)0x7B55E4, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7B5AEC, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7B5BD4, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7B700C, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7B715C, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7B88F4, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x7D6DD0, (int)KGameSys_OnRButtonDownHook); //fixed
		//MemMove((LPVOID)0x41EF49, &val, 1); //Patch something with Target Clicked == this
		ZoomAddress = 0x7F9838; //fixed
		ZoomValue = 179.625f;
		DWORD zoomDistance;
		std::memcpy(&zoomDistance, &ZoomValue, sizeof(ZoomValue));
		MemMove((LPVOID)ZoomAddress, &zoomDistance, 4);

		//OverwriteMemory((LPVOID)0x833724, (int)sub_100056D0); //Check this out if it's important.

		OverwriteJump(0xE8, (LPVOID)0x45D60C, (int)TwiceAsFastGetTickCount, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x5CCD54, (int)OnRecvHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x491740, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x4D7736, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x4F93A3, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x500473, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x5F3459, (int)HideObjectsHook, 5u); //fixed

		OutputDebugString(_XOR_("PROXYDLL: OldGameEngine hooks done.\r\n"));
	}

	if (isGameTiMo) {
		OutputDebugString(_XOR_("PROXYDLL: TiMo detected.\r\n"));
		KWindowCollector_CloseTop = reinterpret_cast<KWindowCollector_CloseTop_t>(0x482870); //fixed
		CControlEx_CProgress_SetTip = reinterpret_cast<CControlEx_CProgress_SetTip_t>(0x76AA20); //fixed
		XBaseModel_Create = reinterpret_cast<XBaseModel_Create_t>(0x5101E0); //fixed
		KGameSys_AddInfoMessage = reinterpret_cast<KGameSys_AddInfoMessage_t>(0x6E72F0); //fixed
		HotKeysHook = reinterpret_cast<HotKeysHook_t>(0x6E5D10); //fixed
		KGameSys_InGamePlay = reinterpret_cast<KGameSys_InGamePlay_t>(0x6ECE90); //fixed
		CEditor_Clear = reinterpret_cast<CEditor_Clear_t>(0x763890); //fixed
		CEditor_Load = reinterpret_cast<CEditor_Load_t>(0x764980); //fixed
		Control_CContext_SetFocus = reinterpret_cast<Control_CContext_SetFocus_t>(0x761F30); //fixed
		ProcessSocketMsg = reinterpret_cast<ProcessSocketMsg_t>(0x673450); //fixed
		KGameSys_AddChattingMessage = reinterpret_cast<KGameSys_AddChattingMessage_t>(0x6E72C0); //fixed
		KCommand_ProcessCommand = (bool(__cdecl*)(const char*))0x6FFF10; //fixed
		KMacro_FindSkill = reinterpret_cast<KMacro_FindSkill_t>(0x4DA670); //fixed
		CGame_Character_FindCharacter = reinterpret_cast<CGame_Character_FindCharacter_t>(0x428490); //fixed
		KMacro_CSkill_GetDelayTime = reinterpret_cast<KMacro_CSkill_GetDelayTime_t>(0x4DF4A0); //fixed
		KMacro_CSkill_GetDelayAmount = reinterpret_cast<KMacro_CSkill_GetDelayAmount_t>(0x4DF390); //fixed
		KMacro_CSkill_EvaluateParameter = reinterpret_cast<KMacro_CSkill_EvaluateParameter_t>(0x4DA7B0); //fixed
		KGameSys_SelUID = reinterpret_cast<KGameSys_SelUID_t>(0x6E3F00); //fixed
		KGameSys_GetTransformSkillNumber = reinterpret_cast<KGameSys_GetTransformSkillNumber_t>(0x6DEFC0); //fixed
		KMainCharInfo_LearnSkillLevel = reinterpret_cast<KMainCharInfo_LearnSkillLevel_t>(0x6B4C30); //fixed
		SetMonsterTargetId = reinterpret_cast<SetMonsterTargetId_t>(0x433C40); //fixed
		CGame_Character_Reset_ComboSkill = reinterpret_cast<CGame_Character_Reset_ComboSkill_t>(0x42DE10); //fixed
		CGame_Character_Reset_RangeSkill = reinterpret_cast<CGame_Character_Reset_RangeSkill_t>(0x42DEF0); //fixed
		CGame_Character_Reset_PileSkill = reinterpret_cast<CGame_Character_Reset_PileSkill_t>(0x42DED0); //fixed
		KMacro_CSkill_SetPileCount = reinterpret_cast<KMacro_CSkill_SetPileCount_t>(0x4DF6E0); //fixed
		TreeClear = reinterpret_cast<TreeClear_t>(0x804740); //fixed
		IteratorInc = reinterpret_cast<IteratorInc_t>(0x6AB570); //fixed
		IteratorDeref = reinterpret_cast<IteratorDeref_t>(0x4E9820); //fixed
		ToServer = reinterpret_cast<ToServer_t>(0x42AC60); //fixed
		KGameSys_SetTip_InGuildWar = reinterpret_cast<KGameSys_SetTip_InGuildWar_t>(0x433B20); //fixed
		KMacro_CSkill_SendSkill = reinterpret_cast<KMacro_CSkill_SendSkill_t>(0x4DEEB0); //fixed
		KGameSys_SetActionMacro = reinterpret_cast<KGameSys_SetActionMacro_t>(0x6E4BD0); //fixed
		CGameTarget_CollideBox = reinterpret_cast<CGameTarget_CollideBox_t>(0x41C3A0); //fixed
		CGame_Character_CheckKeyState = reinterpret_cast<CGame_Character_CheckKeyState_t>(0x6E6610); //fixed
		UseTabKey = reinterpret_cast<UseTabKey_t>(0x433870); //fixed
		KMacro_FindItem = reinterpret_cast<KMacro_FindItem_t>(0x4DA630); //fixed
		XEngine_CollidePoint = reinterpret_cast<XEngine_CollidePoint_t>(0x49A6B0); //fixed
		KBattle_UI_DrawOnCharacter = reinterpret_cast<KBattle_UI_DrawOnCharacter_t>(0x79FAE0); //fixed
		KGameSysOnLButtonDown = reinterpret_cast<KGameSysOnLButtonDown_t>(0x6EC470); //fixed
		KGameSysOnRButtonDown = reinterpret_cast<KGameSysOnRButtonDown_t>(0x6E4900); //fixed
		KMainCharInfo_FindItemFromIID = reinterpret_cast<KMainCharInfo_FindItemFromIID_t>(0x6AF1B0); //fixed
		KMsg_Get = reinterpret_cast<KMsg_Get_t>(0x4B6380); //fixed
		KMsg_Get_Prefix = reinterpret_cast<KMsg_Get_Prefix_t>(0x4B63F0); //fixed
		KMacro_CItem_IsUseable = reinterpret_cast<KMacro_CItem_IsUseable_t>(0x4B7AE0); //fixed
		KMsg_SkillName = reinterpret_cast<KMsg_SkillName_t>(0x4B69B0); //fixed
		KWindowCollector_Load = reinterpret_cast<KWindowCollector_Load_t>(0x6DACC0); //fixed
		HellRelated = reinterpret_cast<HellRelated_t>(0x66CBE0); //fixed
		KGameSys_SetHellTime = reinterpret_cast<KGameSys_SetHellTime_t>(0x6A1480); //fixed
		KGameSys_RefreshHellTime = reinterpret_cast<KGameSys_RefreshHellTime_t>(0x6A1440); //fixed

		KGameSys_m_pChattingControl = 0x9EF908; //fixed
		CMyD3DApplication_g_pMyD3DApp = 0xA0FE58; //fixed
		KMainCharInfo_m_byJob = 0x9EF77D; //fixed
		KMainCharInfo_m_byGrade = 0x8F40D8; //fixed
		KGameSys_m_byMortal = 0x9EF7B2; //fixed
		KGameSys_m_nMP = 0x9EF958; //fixed
		CGame_Character_m_Master = 0x906824; //fixed
		CGame_Character_m_Target_Clicked = 0x906850; //fixed
		EntityIDs = 0x906854; //fixed
		EntityIDsEnd = 0x906858; //fixed
		XSystem_m_originPatchX = 0x8D62F8; //fixed
		XSystem_m_originPatchY = 0x8D62FC; //fixed
		CGame_Character_m_byUseComboSkill = 0x90683C; //fixed
		KGameSys_m_nSelUID = 0x8F40EC; //fixed
		CGame_Character_m_bSkillCast = 0x90682E; //fixed
		CGame_Character_m_bComboSkill = 0x906838; //fixed
		KGameSys_m_bGamePlay = 0x9EF990; //fixed
		TabKeyRange = 0x9068AC; //fixed //FLOAT VALUE for Tab key
		KSetting_op_m_nParty_Refusal = 0x8F40C9; //fixed
		KSetting_op_m_nTrade_Refusal = 0x8F40C8; //fixed
		KSetting_op_m_nPVP_Refusal = 0x8F40CA; //fixed
		KGameSys_m_bTarget = 0x9EF8E8; //fixed
		XEngine_m_nAction = 0x9132F8; //fixed
		BattleIndicator = 0x9EFC88; //fixed

		bSetFrame = 0x9F18B4; //fixed
		AttackPacketId = 0x6DFF89; //fixed
		PreSkillPacketId = 0x4311CA; //fixed
		PreSkillFocusShotPacketId = 0x431EE2; //fixed
		SkillPacketId = 0x4317DD; //fixed
		SkillAOEPacketId = 0x431906; //fixed
		SkillAOE2PacketId = 0x431894; //fixed
		SkillBuffPacketId = 0x43207C; //fixed
		MovePacketId = 0x42D270; //fixed
		StopMovePacketId = 0x42D273; //fixed
		useOnItemPacketId = 0x5AE58B; //fixed
		itemPickupPacketId = 0x6E2CAA; //fixed
		itemPickUpPacketAppender = 0x6E2C890; //fixed

		OverwriteJump(0xE8, (LPVOID)0x7E9426, (int)CGame_Character_CheckKeyState_Hook, 5); //fixed
		OverwriteJump(0xE8, (LPVOID)0x65BB21, (int)ClearTarget, 5); //fixed
		OverwriteJump(0xE8, (LPVOID)0x7EB19F, (int)KGameSys_OnLButtonDownHook, 5); //fixed

		//Restore back the MsgProc (to make KGameSys::OnLButtonDown) hook work.
		MemMove((LPVOID)0x7E8E00, _XOR_("\x55\x8B\xEC\x81\xEC\xE8\x07\x00\x00"), 9);

		//KGuildSystem::GetMyGuildClass
		OverwriteJump(0xE8, (LPVOID)0x708D3A, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::DisConnect_InGuild
		OverwriteJump(0xE8, (LPVOID)0x7093DC, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Secession_InGuild
		OverwriteJump(0xE8, (LPVOID)0x70912C, (int)KGuildSystem_AddToInfoMessage, 5); //KGuildSystem::Banish_InGuild

		BYTE val = 0xEB;
		MemMove((LPVOID)0x7040E1, &val, 1); //window resolution width //fixed
		MemMove((LPVOID)0x7040F7, &val, 1); //window resolution height //fixed
		OverwriteMemory((LPVOID)0x85594C, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x8517F4, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x8516EC, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x850E24, (int)NoMobCollision); //fixed
		OverwriteMemory((LPVOID)0x875094, (int)KGameSys_OnRButtonDownHook); //fixed

		MemMove((LPVOID)0x41EF39, &val, 1); //Patch something with Target Clicked == this //fixed
		ZoomAddress = 0x8A18BC; //fixed
		ZoomValue = 179.625f;
		DWORD zoomDistance;
		std::memcpy(&zoomDistance, &ZoomValue, sizeof(ZoomValue));
		MemMove((LPVOID)ZoomAddress, &zoomDistance, 4);

		//OverwriteMemory((LPVOID)0x8517C4, (int)sub_100056D0); //Check this out if it's important. //fixed

		OverwriteJump(0xE8, (LPVOID)0x482C0E, (int)TwiceAsFastGetTickCount, 5u); //fixed

		//Restore back the TwiceAsFastGetTickCount hook which is destroyed by TiMo Hackshield.
		MemMove((LPVOID)0x482BB0, _XOR_("\x55\x8B\xEC\x83\xEC\x28"), 6);

		OverwriteJump(0xE8, (LPVOID)0x652FBC, (int)OnRecvHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x4BE710, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x534C64, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x53C56A, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x510876, (int)HideObjectsHook, 5u); //fixed
		OverwriteJump(0xE8, (LPVOID)0x67F91E, (int)HideObjectsHook, 5u); //fixed

		OutputDebugString(_XOR_("PROXYDLL: TiMo hooks done.\r\n"));
	}

	if (isGameInternational) {
		OutputDebugString(_XOR_("PROXYDLL: International detected.\r\n"));
	}

	if (!CHyperView_SetText) {
		DWORD CHyperViewSetTextAddress = BaseAddressStart;
		DWORD CHyperViewSetTextAddressFound = 0;
		DWORD AddressCounter = 0;
		while (true) {
			//Need to search relative addresses
			CHyperViewSetTextAddressFound = FindPattern(
				(DWORD)CHyperViewSetTextAddress + 1,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 08 89 4D F8 8B 45 08 50 8B 4D F8 8B 51 74 8B 45 F8 8B 48 74 8B 12 8B 42 44 FF D0"),
				0,
				FALSE
			);

			//Old Game Engine
			if (!CHyperViewSetTextAddressFound) {
				CHyperViewSetTextAddressFound = FindPattern(
					(DWORD)CHyperViewSetTextAddress + 1,
					BaseAddressEnd,
					_XOR_("55 8B EC 83 EC 08 89 4D F8 8B 45 08 50 8B 4D F8 8B 51 74 8B 45 F8 8B 48 74 8B 12 FF 52 ?? 89 45 FC"),
					0,
					FALSE
				);
			}

			CHyperViewSetTextAddress = CHyperViewSetTextAddressFound;

			if (CHyperViewSetTextAddress && CHyperViewSetTextAddressFound) {
				switch (AddressCounter) {
				case 0:
					break;
				case 1:
					if (!CHyperView_SetText && CHyperViewSetTextAddressFound)
					{
						CHyperView_SetText = (void(__thiscall*)(int, const char*, const char*))CHyperViewSetTextAddressFound;
#ifdef DEBUGMODE
						Log(false, _XOR_("CHyperView_SetText: [%X]\n"), CHyperView_SetText);
#endif
					}
					break;
				case 2:
					break;
				case 3:
					break;
				}
				if (CHyperViewSetTextAddress >= BaseAddressEnd) break;
				AddressCounter++;
			}
			else {
				break;
			}
		}
	}

	if (!KWindowCollector_Find)
	{
		KWindowCollector_Find = (int(__cdecl*)(const char*))FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC 88 00 00 00 A1 ?? ?? ?? ?? 89 45 C4 68 ?? ?? ?? ?? 8B 4D C4 51 8D 4D F8 E8 ?? ?? ?? ?? EB 08 8D 4D F8"),
			0,
			FALSE
		); 

		//Old Engine
		if (!KWindowCollector_Find)
		{
			KWindowCollector_Find = (int(__cdecl*)(const char*))FindPattern(
				(DWORD)BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 44 A1 ?? ?? ?? ?? 89 45 DC 8B 4D DC 89 4D FC EB 09 8B 55 FC 83 C2 04 89 55 FC A1 ?? ?? ?? ?? 89 45 D8"),
				0,
				FALSE
			);
		}

		//Curel
		if (!KWindowCollector_Find)
		{
			KWindowCollector_Find = (int(__cdecl*)(const char*))FindPattern(
				(DWORD)BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 81 EC 88 00 00 00 8D 45 F8 50 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? EB 08 8D 4D F8"),
				0,
				FALSE
			);
		}
#ifdef DEBUGMODE
		Log(false, _XOR_("KWindowCollector_Find: [%X]\n"), KWindowCollector_Find);
#endif
	}

	if (!KWindowCollector_CloseReservation)
	{
		KWindowCollector_CloseReservation = (bool(__cdecl*)(const char*))FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 28 8D 45 F8 50 B9 ?? ?? ?? ?? E8 ?? ?? ?? ?? EB 08 8D 4D F8 E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 89 4D E4 C7 45 EC 00 00 00 00 BA ?? ?? ?? ?? 85 D2 74 15"),
			0,
			FALSE
		);

		//Old Engine
		if (!KWindowCollector_CloseReservation)
		{
			KWindowCollector_CloseReservation = (bool(__cdecl*)(const char*))FindPattern(
				(DWORD)BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 1C A1 ?? ?? ?? ?? 89 45 F0 8B 4D F0 89 4D FC EB 09 8B 55 FC 83 C2 04 89 55 FC A1 ?? ?? ?? ?? 89 45 EC"),
				0,
				FALSE
			);
		}
#ifdef DEBUGMODE
		Log(false, _XOR_("KWindowCollector_CloseReservation: [%X]\n"), KWindowCollector_CloseReservation);
#endif
	}

	if (!KHyperView_FindElement)
	{
		KHyperView_FindElement = (int(__thiscall*)(int, const char*))FindPattern(
			(DWORD)BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 51 89 4D FC 8B 45 FC 83 78 74 00 74 19 8B 4D 08 51 8B 55 FC 8B 42 74 8B 4D FC 8B 49 74 8B 10 8B 42 44 FF D0 EB 02 33 C0 8B E5 5D C2 04 00"),
			0,
			FALSE
		); 
#ifdef DEBUGMODE
		Log(false, _XOR_("KHyperView_FindElement: [%X]\n"), KHyperView_FindElement);
#endif
	}

	if (!Send_Skill) {
		Send_Skill = (bool(__cdecl*)(unsigned char bySkill, bool bGubun))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC ?? ?? ?? ?? 56 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E"),
			0,
			FALSE
		);

		if (!Send_Skill) {
			Send_Skill = (bool(__cdecl*)(unsigned char bySkill, bool bGubun))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC CC 56 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E"),
				0,
				FALSE
			);
		}

		//Old Engine
		if (!Send_Skill) {
			Send_Skill = (bool(__cdecl*)(unsigned char bySkill, bool bGubun))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 81 EC ?? ?? 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E"),
				0,
				FALSE
			);
		}
#ifdef DEBUGMODE
		Log(false, _XOR_("Send_Skill: [%X]\n"), Send_Skill);
#endif
	}

	if (!Send_Item) {
		Send_Item = (bool(__cdecl*)(int fmax))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 51 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 66 B9 01 00 00 00"),
			0,
			FALSE
		);

		//Old Engine
		if (!Send_Item) {
			Send_Item = (bool(__cdecl*)(int fmax))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 51 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 64 B9 01 00 00 00"),
				0,
				FALSE
			);
		}
#ifdef DEBUGMODE
		Log(false, _XOR_("Send_Item: [%X]\n"), Send_Item);
#endif
	}

	if (!SetMonsterTargetId) {
		SetMonsterTargetId = (void(__cdecl*)(DWORD))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 EC 0C 83 7D 08 00 75 05 E9 BE 00 00 00 8B 45 08 8B 10 8B 4D 08 8B 42 64 FF D0 0F B6 C8 85 C9"),
			0,
			FALSE
		);

		//Old Engine
		if (!SetMonsterTargetId) {
			SetMonsterTargetId = (void(__cdecl*)(DWORD))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 0C 83 7D 08 00 75 05 E9 ?? 00 00 00 8B 45 08 8B 10 8B 4D 08 FF 52 ?? 0F B6 C0 85 C0 75 05"),
				0,
				FALSE
			);
		}
#ifdef DEBUGMODE
		Log(false, _XOR_("SetMonsterTargetId: [%X]\n"), SetMonsterTargetId);
#endif
	}

	DetourTransactionBegin();
	HANDLE CurrentThread = GetCurrentThread();
	DetourUpdateThread(CurrentThread);

	if (isGameTheHyperNetwork) {
		OverwriteMemory((LPVOID)0x879E14, (int)AFKCheckHook);
		OverwriteJump(0xE8, (LPVOID)0x7CB47E, (int)MainKeyHotKeysHook, 5);
		if (CHyperView_SetText)
			DetourAttach(&(PVOID&)CHyperView_SetText, AFKCheck2);
		if (KCommand_ProcessCommand)
			DetourAttach(&(PVOID&)KCommand_ProcessCommand, KCommand_ProcessCommand_Detour);
	}
	else if (isGameCurel) {
		//OverwriteMemory((LPVOID)0x879E14, (int)AFKCheckHook);
		OverwriteJump(0xE8, (LPVOID)0x795CFE, (int)MainKeyHotKeysHook, 5); //fixed
		if (CHyperView_SetText)
			DetourAttach(&(PVOID&)CHyperView_SetText, AFKCheck2);
		if (KCommand_ProcessCommand)
			DetourAttach(&(PVOID&)KCommand_ProcessCommand, KCommand_ProcessCommand_Detour);
	}
	else if (isGameOldEngine) {
		//OverwriteMemory((LPVOID)0x879E14, (int)AFKCheckHook);
		OverwriteJump(0xE8, (LPVOID)0x72157E, (int)MainKeyHotKeysHook, 5); //fixed
		if (CHyperView_SetText)
			DetourAttach(&(PVOID&)CHyperView_SetText, AFKCheck2);
		if (KCommand_ProcessCommand)
			DetourAttach(&(PVOID&)KCommand_ProcessCommand, KCommand_ProcessCommand_Detour);
	}
	else if (isGameTiMo) {
		OverwriteMemory((LPVOID)0x89A7DC, (int)AFKCheckHook); //fixed
		OverwriteJump(0xE8, (LPVOID)0x7E926E, (int)MainKeyHotKeysHook, 5); //fixed
		if (CHyperView_SetText)
			DetourAttach(&(PVOID&)CHyperView_SetText, AFKCheck2);
		if (KCommand_ProcessCommand)
			DetourAttach(&(PVOID&)KCommand_ProcessCommand, KCommand_ProcessCommand_Detour);
	}

	if (isGameBango) {
		//Find later
		//OverwriteMemory((LPVOID)0x879E14, (int)AFKCheckHook);

		DWORD MainKeyHotKeys = FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 81 EC D0 07 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 8D ?? ?? ?? ?? C7 85 ?? ?? ?? ?? 00 00 00 00 8B 45 0C 89 85 ?? ?? ?? ?? 83 BD ?? ?? ?? ?? 1C 77 39 83 BD"),
			1833,  // offset to packet instruction (inst start)
			FALSE // extract packet instruction
		);

#ifdef DEBUGMODE
		Log(false, _XOR_("MainKeyHotKeys: [%X]\n"), MainKeyHotKeys);
#endif
		if (MainKeyHotKeys)
			OverwriteJump(0xE8, (LPVOID)MainKeyHotKeys, (int)MainKeyHotKeysHook, 5);
		if (CHyperView_SetText)
			DetourAttach(&(PVOID&)CHyperView_SetText, AFKCheck2);
		if (KCommand_ProcessCommand)
			DetourAttach(&(PVOID&)KCommand_ProcessCommand, KCommand_ProcessCommand_Detour);
	}

	DetourTransactionCommit();

	OutputDebugString(_XOR_("PROXYDLL: Hooks Done.\r\n"));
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
		if (Real_VirtualQueryEx(hProcess, (LPCVOID)addr, &mbi, sizeof(mbi)) == 0)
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


void CreateUserProcessAndIATTableInject(const char* filePath, const char* commandLine) {
	// Path to the image file from which the process will be created
	UNICODE_STRING NtImagePath, CommandLine, ImagePath;

	std::wstring wFilePath = CharToWString(filePath);
	std::wstring ntPath = _XORW_(L"\\??\\") + wFilePath; // NT path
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
		OutputDebugStringA(_XOR_("DuplicateHandle failed"));
	}

	if (hParent)
	{
		OutputDebugStringFormat(_XOR_("Parent [%d][%d]"), GetCurrentProcessId(), hParent);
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
		OutputDebugStringA(_XOR_("OpenProcessToken failed\n"));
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
			OutputDebugStringA(_XOR_("DuplicateTokenEx failed\n"));
			CloseHandle(hElevatedToken);
			AttributeList->TotalLength -= sizeof(PS_ATTRIBUTE);
		}
		else {
			OutputDebugStringFormat(_XOR_("Token [%d]"), (ULONG_PTR)hPrimaryToken);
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

		DebugOut(_XOR_("Open Process: [%X]"), hProcess);

		if (!hProcess) return;

		// Get LoadLibraryA address
		LPVOID loadLibraryAddr = (LPVOID)GetProcAddress(GetModuleHandleA(_XOR_("kernel32.dll")), _XOR_("LoadLibraryA"));
		DebugOut(_XOR_("LoadLibrary: [%X]"), loadLibraryAddr);
		if (!loadLibraryAddr) {
			CloseHandle(hProcess);
			return;
		}

		// Allocate memory in target process
		LPVOID remoteMem = VirtualAllocEx(hProcess, NULL, strlen(szDllPathFull) + 1, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

		DebugOut(_XOR_("VirtualAllocEx: [%X]"), remoteMem);
		if (!remoteMem) {
			CloseHandle(hProcess);
			return;
		}

		// Write DLL path to target process memory
		if (!WriteProcessMemory(hProcess, remoteMem, szDllPathFull, strlen(szDllPathFull) + 1, NULL)) {
			DebugOut(_XOR_("Failed to WriteProcessMemory: [%X]"), hProcess);
			VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
			CloseHandle(hProcess);
			return;
		}

		// Create remote thread to load DLL
		HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryAddr, remoteMem, 0, NULL);
		DebugOut(_XOR_("CreateRemoteThread: [%X]"), hThread);
		if (!hThread) {
			DebugOut(_XOR_("Failed to CreateRemoteThread: [%X]"), hThread);
			VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
			CloseHandle(hProcess);
			return;
		}

		WaitForSingleObject(hThread, INFINITE);
		CloseHandle(hThread);
		VirtualFreeEx(hProcess, remoteMem, 0, MEM_RELEASE);
		CloseHandle(hProcess);
		DebugOut(_XOR_("Finish Remote Dll Injection"));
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
		OutputDebugStringFormat(_XOR_("Import Descriptor %d : %x\n"), i, pImportDescTemp->Name);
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
	strcpy(szDllPath, UniqueRandomString(5).c_str());
	strcat(szDllPath, _XOR_(".dll"));

	char szDllPathFull[MAX_PATH];
	sprintf(szDllPathFull, _XOR_("%s\\%s"), path, szDllPath);

	StringCchCopyA(iatTableContent.szDllName, MAX_PATH, szDllPath);
	OutputDebugStringFormat(_XOR_("LoadDll: %s\n"), szDllPath);
	OutputDebugStringFormat(_XOR_("LoadDllPath: %s\n"), szDllPathFull);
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
		OutputDebugStringFormat(_XOR_("Failed to load dll"));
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
	OutputDebugStringFormat(_XOR_("Dll loaded."));
	return TRUE;
}

// Utility: safe print for UNICODE_STRING in ObjectAttributes
void SafePrintObjectName(POBJECT_ATTRIBUTES oa)
{
	if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer) {
		OutputDebugStringA(_XOR_("    ObjectName: <none>\n"));
		return;
	}

	int len = oa->ObjectName->Length / sizeof(WCHAR);
	if (len <= 0) {
		OutputDebugStringA(_XOR_("    ObjectName: <empty>\n"));
		return;
	}

	char* buf = (char*)HeapAlloc(GetProcessHeap(), 0, len * 3 + 1); // worst-case UTF-8
	if (!buf) return;

	int outlen = WideCharToMultiByte(CP_UTF8, 0, oa->ObjectName->Buffer, len, buf, len * 3, nullptr, nullptr);
	buf[outlen] = 0;
	OutputDebugStringA(_XOR_("    ObjectName: "));
	OutputDebugStringA(buf);
	OutputDebugStringA(_XOR_("\n"));
	HeapFree(GetProcessHeap(), 0, buf);
}

// Helper: suspend all threads belonging to pid. Returns number suspended.
static DWORD SuspendAllThreadsOfPid(DWORD pid, HANDLE* outFirstThreadHandle = nullptr)
{
	DWORD suspendedCount = 0;
	HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (hSnap == INVALID_HANDLE_VALUE) return 0;

	THREADENTRY32 te;
	te.dwSize = sizeof(te);
	if (Thread32First(hSnap, &te)) {
		do {
			if (te.dwSize >= FIELD_OFFSET(THREADENTRY32, th32OwnerProcessID) &&
				te.th32OwnerProcessID == pid)
			{
				// Open the thread with suspend/resume rights
				HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
				if (!hThread) {
					// Try with less strict permissions
					hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
				}
				if (hThread) {
					// Suspend the thread (returns previous suspend count or -1 on fail)
					DWORD prev = SuspendThread(hThread);
					if (prev != (DWORD)-1) {
						suspendedCount++;
						if (outFirstThreadHandle && *outFirstThreadHandle == nullptr) {
							*outFirstThreadHandle = hThread; // caller will CloseHandle
						}
						else {
							CloseHandle(hThread);
						}
					}
					else {
						CloseHandle(hThread);
					}
				}
			}
			te.dwSize = sizeof(te);
		} while (Thread32Next(hSnap, &te));
	}
	CloseHandle(hSnap);
	return suspendedCount;
}

// If you want to resume later:
static void ResumeAllThreadsOfPid(DWORD pid)
{
	HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (hSnap == INVALID_HANDLE_VALUE) return;
	THREADENTRY32 te; te.dwSize = sizeof(te);
	if (Thread32First(hSnap, &te)) {
		do {
			if (te.th32OwnerProcessID == pid) {
				HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
				if (hThread) {
					// call ResumeThread until count reaches 0 (safer to call once in most cases)
					ResumeThread(hThread);
					CloseHandle(hThread);
				}
			}
			te.dwSize = sizeof(te);
		} while (Thread32Next(hSnap, &te));
	}
	CloseHandle(hSnap);
}


// Helper: suspend all threads belonging to pid. Returns number suspended.
static DWORD SuspendAllThreadsOfShield()
{
	DWORD suspendedCount = 0;

	// Load NtQueryInformationThread dynamically from ntdll.dll
	HMODULE hNtdll = GetModuleHandleA(_XOR_("ntdll.dll"));
	
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("ntdll.dll base: %p\n"), hNtdll);
#endif
	if (!hNtdll) return 0;
	NtQueryInformationThread_t NtQueryInformationThread =
		(NtQueryInformationThread_t)GetProcAddress(hNtdll, _XOR_("NtQueryInformationThread"));
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("NtQueryInformationThread: %p\n"), NtQueryInformationThread);
#endif
	if (!NtQueryInformationThread) return 0;

	// Find Shield.dll base + size in current process
	HMODULE hShield = GetModuleHandleA(_XOR_("Shield.dll"));
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("Shield.dll: %p\n"), hShield);
#endif
	if (!hShield) {
		// Not loaded; nothing to do
		return 0;
	}
	BYTE* modBase = reinterpret_cast<BYTE*>(hShield);

	// Read SizeOfImage from PE header (works for current process)
	IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(modBase);
	if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
	IMAGE_NT_HEADERS* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(modBase + dos->e_lfanew);
	if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) return 0;
	uintptr_t shieldBase = reinterpret_cast<uintptr_t>(modBase);
	uintptr_t shieldEnd = shieldBase + static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage);

	ShieldModuleStart = shieldBase;
	ShieldModuleEnd = shieldEnd;

	// Snapshot all threads in the system
	HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (hSnap == INVALID_HANDLE_VALUE) return 0;

	THREADENTRY32 te;
	te.dwSize = sizeof(te);

	DWORD myPid = GetCurrentProcessId();
	DWORD myTid = GetCurrentThreadId();

	if (Thread32First(hSnap, &te)) {
		do {
			// Only consider threads owned by this process
			if (te.th32OwnerProcessID != myPid) continue;

			// Skip the current thread (don't suspend yourself)
			if (te.th32ThreadID == myTid) continue;

			// Open thread with rights to query info and suspend/resume
			HANDLE hThread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
			if (!hThread) {
				// Try with lesser rights if unavailable (may still fail)
				hThread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
			}
			if (!hThread) continue;

			// Query the thread's Win32 start address
			// This returns a pointer (PVOID) to the thread entry point.
			PVOID startAddr = nullptr;
			NTSTATUS st = NtQueryInformationThread(hThread,
				ThreadQuerySetWin32StartAddress,
				&startAddr,
				(ULONG)sizeof(startAddr),
				nullptr);
			if (st >= 0 && startAddr != nullptr) {
				uintptr_t addr = reinterpret_cast<uintptr_t>(startAddr);

				// Check whether it's inside Shield.dll range
				if (addr >= shieldBase && addr < shieldEnd) {
					// SuspendThread returns previous suspend count or (DWORD)-1 on failure
					DWORD prev = SuspendThread(hThread);
					if (prev != (DWORD)-1) {
						suspendedCount++;
					} else {
						// suspend failed: close handle
						CloseHandle(hThread);
					}
				} else {
					// Not a Shield.dll thread — close handle
					CloseHandle(hThread);
				}
			} else {
				// Could not query start address — close handle
				CloseHandle(hThread);
			}

			te.dwSize = sizeof(te);
		} while (Thread32Next(hSnap, &te));
	}

	CloseHandle(hSnap);
	return suspendedCount;
}

static void EngineProtectionBypass()
{
	// Find Engine.dll base + size in current process
	HMODULE hBaseAddress = GetModuleHandleA(_XOR_("Engine.dll"));
	if(!hBaseAddress) 
		hBaseAddress = GetModuleHandleA(_XOR_("Shield.dll"));

	//OutputDebugStringFormat(_XOR_("Engine.dll: %p\n"), hEngine);

	if (!hBaseAddress) {
		// Not loaded; nothing to do
		return;
	}
	BYTE* modBase = reinterpret_cast<BYTE*>(hBaseAddress);

	// Read SizeOfImage from PE header (works for current process)
	IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(modBase);
	if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
	IMAGE_NT_HEADERS* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(modBase + dos->e_lfanew);
	if (!nt || nt->Signature != IMAGE_NT_SIGNATURE) return;
	uintptr_t engineBase = reinterpret_cast<uintptr_t>(modBase);
	uintptr_t engineEnd = engineBase + static_cast<uintptr_t>(nt->OptionalHeader.SizeOfImage);

	DWORD SpeedHackProtectionOff = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("8B 0D ?? ?? ?? ?? 83 F9 FF 74 ?? A1 E4 05 8E 00 C1 F9 0E 39 88 F4 4B 00 00 0F 85 ?? ?? 00 00 A1 E4 05 8E 00 8B 80 3C 44 00 00 81 B8 ?? 00 00 00 15 02 00 00 0F 85 ?? ?? 00 00 81 B8 ?? 00 00 00 20 03 00 00 0F 85 ?? ?? 00 00"),
		0,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (SpeedHackProtectionOff) {
		//OutputDebugStringFormat(_XOR_("Protection Found Engine.dll %p %d\n"), (void*)SpeedHackProtectionOff, *(BYTE*)(SpeedHackProtectionOff+2));

		DWORD oldProtect;
		if (VirtualProtect((LPVOID)SpeedHackProtectionOff, 75, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			// modify safely
			memcpy((void*)SpeedHackProtectionOff, _XOR_("\x90"), 75);
			VirtualProtect((LPVOID)SpeedHackProtectionOff, 75, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll SpeedHack Protection Off at %p\n"), (void*)SpeedHackProtectionOff);
		}
	}

	//6A 0B 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? FF 15 ?? ?? ?? ??
	//68 ?? ?? ?? ?? 11 45 D4 0F 11 45 E4 66 0F D6 45 F4 FF 15 ?? ?? ?? ?? 6A FF
	/*
	DWORD DecoratedMessageBoxCall = PointerFindPattern(engineBase, engineEnd, (BYTE*)_XOR_("\x68\x00\x00\x00\x00\x0F\x11\x45\xD4\x0F\x11\x45\xE4\x66\x0F\xD6\x45\xF4\xFF\x15\x00\x00\x00\x00\x6A\xFF"), _XOR_("x????xxxxxxxxxxxxxxx????xx"), 20, TRUE);
	if (DecoratedMessageBoxCall) {
		OutputDebugStringFormat(_XOR_("DecoratedMessageBoxCall Engine.dll %p %d\n"), (void*)DecoratedMessageBoxCall, DecoratedMessageBoxCall);

		BYTE pattern[] = { 0xFF, 0x15, 0x00, 0x00, 0x00, 0x00 };
		memcpy((void*)(pattern+2), (void*)&DecoratedMessageBoxCall, 4);
		OutputDebugStringFormat(_XOR_("DecoratedMessageBoxCall Engine.dll %X %X %X %X %X %X\n"), pattern[0], pattern[1], pattern[2], pattern[3], pattern[4], pattern[5]);

		DWORD current = engineBase;

		while (current < engineEnd)
		{
			DWORD addr = PointerFindPattern(
				(DWORD)current,
				(DWORD)engineEnd,
				pattern,
				_XOR_("xxxxxx"),
				6,
				TRUE
			);

			if (!addr)
				break;

			DWORD oldProtect;
			if (VirtualProtect((LPVOID)addr, 6, PAGE_EXECUTE_READWRITE, &oldProtect))
			{
				OutputDebugStringFormat(_XOR_("Patched\n"));
				memset((void*)addr, (int)_XOR_("\x90"), 6); // NOP 6 bytes
				VirtualProtect((LPVOID)addr, 6, oldProtect, &oldProtect);
			}

			// Move forward to avoid infinite loop
			current = addr + 6;
		}
	}
	*/

	/*
	//Patch Login Force stopper.
	//83 BD 4C FF FF FF 10 8D 8D 38 FF FF FF 0F 43 8D 38 FF FF FF E8 ?? ?? ?? ??
	DWORD LoginForceStopper = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("83 BD 4C FF FF FF 10 8D 8D 38 FF FF FF 0F 43 8D 38 FF FF FF E8 ?? ?? ?? ??"),
		21,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (LoginForceStopper)
	{
		// Locate CALL (E8)
		DWORD callAddr = LoginForceStopper;
		INT rel = *(INT*)(LoginForceStopper);
		DWORD callTarget = callAddr + 5 + rel - 1;

		// NOP the CALL (5 bytes)
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)callAddr, 5, PAGE_EXECUTE_READWRITE, &oldProtect))
		{
			memcpy((void*)callAddr, "\xC3\x90\x90\x90\x90", 5);
			VirtualProtect((LPVOID)callAddr, 5, oldProtect, &oldProtect);
		}

		if (VirtualProtect((LPVOID)(LoginForceStopper-1), 5, PAGE_EXECUTE_READWRITE, &oldProtect))
		{
			memset((void*)(LoginForceStopper-1), 0x90, 5);
			VirtualProtect((LPVOID)(LoginForceStopper - 1), 5, oldProtect, &oldProtect);
		}

		//OutputDebugStringFormat(_XOR_("LoginForceStopper CALL at %p -> %p NOP'd\n"), (void*)callAddr, (void*)callTarget);
	}
*/

	//Patch Decorated #1 Messagebox JMP Address to not close game when exiting.
	//68 01 80 00 50 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 6A 00 FF 15 ?? ?? ?? ?? 6A 01 FF 35 ?? ?? ?? ?? 6A 30 50 FF 15 ?? ?? ?? ?? E9 ?? 00 00 00
	//Patch Decorated #2 Messagebox to not close game when exiting.
	//6A 00 FF 15 ?? ?? ?? ?? 6A 01 FF 15 ?? ?? ?? ?? 6A 00 68 AC 0D 00 00 6A 01 53
	DWORD DecoratedMessageBoxExit = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("6A 00 FF 15 ?? ?? ?? ?? 6A 01 FF 15 ?? ?? ?? ?? 6A 00 68 AC 0D 00 00 6A 01 53"),
		0,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);

	if (DecoratedMessageBoxExit) {
		BYTE replace[5];
		memcpy(replace, _XOR_("\xE9\xE4\x00\x00\x00"), 5);
		/*
		DWORD src = DecoratedMessageBoxExit;
		DWORD dst = DecoratedMessageBoxExit+0xE4;
		INT rel = dst - (src + 5);
		memcpy(&replace[1], &rel, 4);
		memcpy(&replace[1], &callTarget, 4);
		*/
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)DecoratedMessageBoxExit, 5, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			memcpy((void*)DecoratedMessageBoxExit, (void*)replace, 5);
			VirtualProtect((LPVOID)DecoratedMessageBoxExit, 5, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll DecoratedMessageBoxExit %p\n"), (void*)DecoratedMessageBoxExit);
		}
	}


	/*
	//Prevent Game from crashing.
	//55 8B EC 81 EC ?? ?? 00 00 6A 17 E8 ?? ?? ?? ?? 85 C0 74 ?? 6A 02 59 CD 29 A3 ?? ?? ?? ??  89 0D ?? ?? ?? ?? 89 15 ?? ?? ?? ?? 89 1D ?? ?? ?? ?? 89 35 ?? ?? ?? ??
	DWORD CrashPrevent = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("55 8B EC 81 EC ?? ?? 00 00 6A 17 E8 ?? ?? ?? ?? 85 C0 74 ?? 6A 02 59 CD 29 A3 ?? ?? ?? ??  89 0D ?? ?? ?? ?? 89 15 ?? ?? ?? ?? 89 1D ?? ?? ?? ?? 89 35 ?? ?? ?? ??"),
		0,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (CrashPrevent) {
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)CrashPrevent, 3, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			memcpy((LPVOID)CrashPrevent, "\x55\x8B\xEC\x81\xEC\x24\x03\x00\x00\x8B\xE5\x5D\xC3", 13);
			VirtualProtect((LPVOID)CrashPrevent, 3, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll CRASH %p\n"), (void*)CrashPrevent);
		}
	}
	*/

/*
	DWORD FindFileProtection = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("6A 00 FF 35 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 05 ?? ?? 00 00 C6 45 ?? 00 A3 ?? ?? ?? ?? 0F 57 C0 6A 17 8D 45 ?? C7 45 ?? 00 00 00 00 50 68 ?? ?? ?? ?? 0F 11 ?? ?? 66 C7 ?? ?? 00 00 FF 15 ?? ?? ?? ?? 8D 4D ?? E8 ?? ?? ?? ?? 66 0F 1F 84 00 00 00 00 00"),
		0,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (FindFileProtection) {
		//OutputDebugStringFormat(_XOR_("FindFileProtection Engine.dll %p %d\n"), (void*)FindFileProtection, *(BYTE*)(FindFileProtection+2));

		DWORD oldProtect;
		if (VirtualProtect((LPVOID)FindFileProtection, 89, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			memcpy((void*)FindFileProtection, _XOR_("\x90"), 89);
			VirtualProtect((LPVOID)FindFileProtection, 89, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll FindFileProtection %p\n"), (void*)FindFileProtection);
		}
	}

	DWORD FindFileProtection2 = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("C6 85 ?? ?? ?? ?? 2E E8 ?? ?? ?? ?? 83 F8 FF 0F 84 ?? 00 00 00 6A FF 50"),
		15,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (FindFileProtection2) {
		//OutputDebugStringFormat(_XOR_("FindFileProtection2 Engine.dll %p\n"), (void*)FindFileProtection2);

		DWORD oldProtect;
		if (VirtualProtect((LPVOID)FindFileProtection2, 5, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			BYTE replace[5];
			memcpy(replace, _XOR_("\xE9\xA4\x00\x00\x00"), 5);
			// modify safely
			replace[1] = *(BYTE*)(FindFileProtection2 + 2) + 1;
			memcpy((void*)FindFileProtection2, replace, 5);
			VirtualProtect((LPVOID)FindFileProtection2, 5, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll FindFileProtection2 %p\n"), (void*)FindFileProtection2);
		}
	}

	DWORD ProtectionFoundNew2 = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("53 FF 15 ?? ?? ?? ?? 83 C4 04 84 C0 0F 85 ?? 00 00 00 FF 35 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 83 C4 04 84 C0 0F 85 ?? 00 00 00 68 ?? ?? ?? ?? FF 15 ?? ?? ?? ?? 83 C4 04 84 C0 0F 85 ?? 00 00 00"),
		0,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (ProtectionFoundNew2) {
		//OutputDebugStringFormat(_XOR_("Protection Found Engine.dll %p %d\n"), (void*)ProtectionFoundNew2, *(BYTE*)(ProtectionFoundNew2 +2));

		DWORD oldProtect;
		if (VirtualProtect((LPVOID)ProtectionFoundNew2, 63, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			memset((void*)ProtectionFoundNew2, (BYTE)_XOR_("\x90"), 63);
			VirtualProtect((LPVOID)ProtectionFoundNew2, 63, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll ProtectionFoundNew2 at %p\n"), (void*)ProtectionFoundNew2);
		}
	}
*/

	//FF 15 ?? ?? ?? ?? 6A 00 A3 ?? ?? ?? ?? E8 ?? ?? ?? ??
	DWORD PreventLogins = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("FF 15 ?? ?? ?? ?? 6A 00 A3 ?? ?? ?? ?? E8 ?? ?? ?? ??"),
		9,  // offset to packet instruction (inst start)
		TRUE// extract packet instruction
	);
	if (PreventLogins) {
		//OutputDebugStringFormat(_XOR_("PreventLogins Found Engine.dll %p %d\n"), (void*)PreventLogins, *(BYTE*)PreventLogins);
		// This pattern is found in the thread entry point of Engine.dll threads. By patching it to skip the first few instructions, we can prevent the engine from detecting our hooks.
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)PreventLogins, 4, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			*(DWORD*)(PreventLogins) = 0;
			VirtualProtect((LPVOID)PreventLogins, 4, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll PreventLogins at %p\n"), (void*)PreventLogins);
		}
	}

/*
	//Kill common_exit(a1, _crt_exit_full_cleanup, _crt_exit_terminate_process);
	//8B FF 55 8B EC 6A 00 6A 00 FF 75 08 E8 ?? ?? ?? ?? 83 C4 0C 5D C3
	DWORD killCommonExit = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("8B FF 55 8B EC 6A 00 6A 00 FF 75 08 E8 ?? ?? ?? ?? 83 C4 0C 5D C3"),
		0,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (killCommonExit) {
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)killCommonExit, 22, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			memset((void*)killCommonExit, 0x90, 22);
			*(BYTE*)(killCommonExit) = (BYTE)_XOR_("\xC3"); // ret
			VirtualProtect((LPVOID)killCommonExit, 22, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll common_exit %p\n"), (void*)killCommonExit);
		}
	}
*/

	//Replace timer for milliseconds for MessageBoxTimeout
	DWORD messageBoxTimeout = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("74 13 68 B8 0B 00 00 6A 00 6A 10 68"),
		3,  // offset to packet instruction (inst start)
		FALSE// extract packet instruction
	);
	if (messageBoxTimeout) {
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)messageBoxTimeout, 4, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			memcpy((void*)messageBoxTimeout, (void*)_XOR_("\x00\x00\x00\x80"), 4); //2,147,483,648 milliseconds
			VirtualProtect((LPVOID)messageBoxTimeout, 4, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll at %p\n"), (void*)messageBoxTimeout);
		}
	}

	//Protection Flag
	DWORD ProtectionFlag = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("6A 35 8D 45 B8 C6 05 ?? ?? ?? ?? 01 6A 00 50 E8 ?? ?? ?? ?? 83 C4 0C 8D 45 B8 6A 35 50"),
		7,  // offset to packet instruction (inst start)
		TRUE// extract packet instruction
	);
	if(ProtectionFlag)
	{
		//OutputDebugStringFormat(_XOR_("Old Value of Engine.dll %p %d\n"), (void*)ProtectionFlag, *(BYTE*)ProtectionFlag);
		// This pattern is found in the thread entry point of Engine.dll threads. By patching it to skip the first few instructions, we can prevent the engine from detecting our hooks.
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)ProtectionFlag, 1, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			*(BYTE*)(ProtectionFlag) = 0;
			VirtualProtect((LPVOID)ProtectionFlag, 1, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll at %p\n"), (void*)ProtectionFlag);
		}
	}


	//Protection Flag Scania
	DWORD ProtectionFlag2 = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("68 88 13 00 00 C6 05 ?? ?? ?? ?? 01 FF 15 ?? ?? ?? ?? 6A 01 FF 15 ?? ?? ?? ??"),
		7,  // offset to packet instruction (inst start)
		TRUE// extract packet instruction
	);
	if (ProtectionFlag2)
	{
		//OutputDebugStringFormat(_XOR_("Old Value of Engine.dll %p %d\n"), (void*)ProtectionFlag, *(BYTE*)ProtectionFlag);
		// This pattern is found in the thread entry point of Engine.dll threads. By patching it to skip the first few instructions, we can prevent the engine from detecting our hooks.
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)ProtectionFlag2, 1, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			*(BYTE*)(ProtectionFlag2) = 0;
			VirtualProtect((LPVOID)ProtectionFlag2, 1, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Engine.dll at %p\n"), (void*)ProtectionFlag2);
		}
	}

	//Protection Flag TiMo Hackshield
	DWORD ProtectionFlag3 = FindPattern(
		engineBase,
		engineEnd,
		_XOR_("64 A3 00 00 00 00 80 3D ?? ?? ?? ?? 01 74 ?? 8B 4D 08 83 F9 5D 75 ?? A1 24 68 90 00"),
		8,  // offset to packet instruction (inst start)
		TRUE// extract packet instruction
	);
	if (ProtectionFlag3)
	{
		//OutputDebugStringFormat(_XOR_("Old Value of Engine.dll %p %d\n"), (void*)ProtectionFlag, *(BYTE*)ProtectionFlag);
		// This pattern is found in the thread entry point of Engine.dll threads. By patching it to skip the first few instructions, we can prevent the engine from detecting our hooks.
		DWORD oldProtect;
		if (VirtualProtect((LPVOID)ProtectionFlag3, 1, PAGE_EXECUTE_READWRITE, &oldProtect)) {
			*(BYTE*)(ProtectionFlag3) = 0;
			VirtualProtect((LPVOID)ProtectionFlag3, 1, oldProtect, &oldProtect);
			//OutputDebugStringFormat(_XOR_("Patched Shield.dll at %p\n"), (void*)ProtectionFlag3);
		}
	}
}

NTSTATUS NTAPI My_NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus)
{
	//OutputDebugStringA("[NtTerminateProcess] called\n");
	// Block termination of THIS process
	//if (ProcessHandle == NtCurrentProcess)
	//{
	//	OutputDebugStringA("[NtTerminateProcess] Blocked termination of current process\n");
		return STATUS_ACCESS_DENIED;
	//}

	// Allow normal behavior otherwise
	//return Real_NtTerminateProcess(ProcessHandle, ExitStatus);
}

VOID WINAPI My_GetSystemInfo(LPSYSTEM_INFO lpSystemInfo)
{
	// call original first
	Real_GetSystemInfo(lpSystemInfo);

#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("GetSystemInfo forced to equal"));
#endif

	// overwrite the values
	lpSystemInfo->lpMinimumApplicationAddress = (LPVOID)0;
	lpSystemInfo->lpMaximumApplicationAddress = (LPVOID)0;
}

HINSTANCE WINAPI My_ShellExecuteA(HWND hwnd, LPCSTR lpOperation, LPCSTR lpFile, LPCSTR lpParameters, LPCSTR lpDirectory, INT nShowCmd)
{
	/*
	std::wstring file = SafeGetFileNameFromAnsi(lpFile);
	if (IsFindstrExeW(file)) {
		SetLastError(ERROR_ACCESS_DENIED);
		return (HINSTANCE)SE_ERR_ACCESSDENIED;
	}
	*/
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("ShellExecuteA: %s"), lpParameters);
#endif
	return Real_ShellExecuteA(hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd);
}

HINSTANCE WINAPI My_ShellExecuteW(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile, LPCWSTR lpParameters, LPCWSTR lpDirectory, INT nShowCmd)
{
	/*
	std::wstring file = SafeGetFileNameFromWide(lpFile);
	if (IsFindstrExeW(file)) {
		SetLastError(ERROR_ACCESS_DENIED);
		return (HINSTANCE)SE_ERR_ACCESSDENIED;
	}
	*/
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("ShellExecuteW: %s"), WStringToChar(lpParameters).c_str());
#endif
	return Real_ShellExecuteW(hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd);
}

BOOL WINAPI My_ShellExecuteExA(SHELLEXECUTEINFOA* pInfo)
{
#ifdef DEBUGMODE
	OutputDebugStringA(_XOR_("ShellExecuteExA"));
#endif
	if (pInfo) {
		/*
		std::wstring file = SafeGetFileNameFromAnsi(pInfo->lpFile);
		if (file.empty() && pInfo->lpParameters) {
			// if lpFile empty, sometimes parameters contain the executable; attempt extraction
			file = SafeGetFileNameFromAnsi(pInfo->lpParameters);
		}
		if (IsFindstrExeW(file)) {
			SetLastError(ERROR_ACCESS_DENIED);
			return FALSE;
		}*/
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("ShellExecuteExA: %s, %s"), pInfo->lpFile, pInfo->lpParameters);
#endif
	}
	return Real_ShellExecuteExA(pInfo);
}

BOOL WINAPI My_ShellExecuteExW(SHELLEXECUTEINFOW* pInfo)
{
#ifdef DEBUGMODE
	OutputDebugStringA(_XOR_("ShellExecuteExW"));
#endif
	if (pInfo) {
		/*
		std::wstring file = SafeGetFileNameFromWide(pInfo->lpFile);
		if (file.empty() && pInfo->lpParameters) {
			file = SafeGetFileNameFromWide(pInfo->lpParameters);
		}
		if (IsFindstrExeW(file)) {
			SetLastError(ERROR_ACCESS_DENIED);
			return FALSE;
		}*/
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("ShellExecuteExW: %s, %s"), WStringToChar(pInfo->lpFile).c_str(), WStringToChar(pInfo->lpParameters).c_str());
#endif
	}
	return Real_ShellExecuteExW(pInfo);
}


// Hook function
NTSTATUS NTAPI My_NtCreateProcess(
	PHANDLE ProcessHandle,
	ACCESS_MASK DesiredAccess,
	POBJECT_ATTRIBUTES ObjectAttributes,
	HANDLE ParentProcess,
	BOOLEAN InheritObjectTable,
	HANDLE SectionHandle,
	HANDLE DebugPort,
	HANDLE ExceptionPort
)
{
	OutputDebugStringA(_XOR_("[NtCreateProcess] called\n"));

	// Log arguments
	OutputDebugStringA(_XOR_("[NtCreateProcess] Parameters:\n"));
	OutputDebugStringFormat(_XOR_("  ProcessHandle ptr: %p\n"), (void*)ProcessHandle);
	OutputDebugStringFormat(_XOR_("  DesiredAccess: 0x%08X\n"), (unsigned)DesiredAccess);
	OutputDebugStringFormat(_XOR_("  ParentProcess handle: %p\n"), (void*)ParentProcess);
	OutputDebugStringFormat(_XOR_("  InheritObjectTable: %u\n"), (unsigned)InheritObjectTable);
	OutputDebugStringFormat(_XOR_("  SectionHandle: %p\n"), (void*)SectionHandle);
	OutputDebugStringFormat(_XOR_("  DebugPort: %p\n"), (void*)DebugPort);
	OutputDebugStringFormat(_XOR_("  ExceptionPort: %p\n"), (void*)ExceptionPort);

	if (ObjectAttributes) {
		OutputDebugStringFormat(_XOR_("  ObjectAttributes @%p\n"), (void*)ObjectAttributes);
		OutputDebugStringFormat(_XOR_("    Length: %u\n"), ObjectAttributes->Length);
		OutputDebugStringFormat(_XOR_("    RootDirectory: %p\n"), (void*)ObjectAttributes->RootDirectory);
		OutputDebugStringFormat(_XOR_("    Attributes: 0x%08X\n"), ObjectAttributes->Attributes);
		SafePrintObjectName(ObjectAttributes);
		OutputDebugStringFormat(_XOR_("    SecurityDescriptor: %p\n"), (void*)ObjectAttributes->SecurityDescriptor);
		OutputDebugStringFormat(_XOR_("    SecurityQualityOfService: %p\n"), (void*)ObjectAttributes->SecurityQualityOfService);
	}
	else {
		OutputDebugStringA(_XOR_("  ObjectAttributes: NULL\n"));
	}

	// Call the original
	NTSTATUS status = Real_NtCreateProcess(
		ProcessHandle,
		DesiredAccess,
		ObjectAttributes,
		ParentProcess,
		InheritObjectTable,
		SectionHandle,
		DebugPort,
		ExceptionPort
	);

	OutputDebugStringFormat(_XOR_("[NtCreateProcess] returned NTSTATUS = 0x%08X\n"), (unsigned)status);

	// Map NTSTATUS to Win32 error
	char msg[512] = { 0 };
	ULONG winErr = RtlNtStatusToDosError(status);

	if (winErr) {
		DWORD len = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
			nullptr, winErr, 0, msg, sizeof(msg), nullptr);
		if (len) {
			while (len > 0 && (msg[len - 1] == '\r' || msg[len - 1] == '\n')) msg[--len] = 0;
			OutputDebugStringFormat(_XOR_("  Win32 error: %lu : %s\n"), (unsigned)winErr, msg);
		}
		else {
			OutputDebugStringFormat(_XOR_("  Win32 error: %lu (no message)\n"), (unsigned)winErr);
		}
	}

	// If process handle returned successfully, get PID
	DWORD pid = 0;
	if (NT_SUCCESS(status) && ProcessHandle && *ProcessHandle) {
		typedef DWORD(WINAPI* GetProcessId_t)(HANDLE);
		static GetProcessId_t pGetProcessId = (GetProcessId_t)GetProcAddress(GetModuleHandleA(_XOR_("kernel32.dll")), _XOR_("GetProcessId"));
		if (pGetProcessId) pid = pGetProcessId(*ProcessHandle);
		OutputDebugStringFormat(_XOR_("  Returned ProcessHandle: %p  PID=%u\n"), (void*)(*ProcessHandle), pid);
	}

	// Safe: suspend threads + modify IAT only if we have a valid PID
	if (pid) {
		HANDLE hFirstThread = nullptr;
		DWORD suspended = SuspendAllThreadsOfPid(pid, &hFirstThread);
		ModifyIATTableToLoadDll(pid);
		ResumeAllThreadsOfPid(pid);
	}

	return status;
}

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
#ifdef DEBUGMODE
	OutputDebugStringA(_XOR_("CreateProcessA from engine.exe"));
#endif

	// Check if the exe matches the one you want to block
	if (lpApplicationName && Real_strstr(lpApplicationName, _XOR_("cmd.exe"))) {
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("Blocked CreateProcessA for cmd.exe"));
		OutputDebugStringFormat(_XOR_("CommandLine: %s"), lpCommandLine);
#endif
		SetLastError(ERROR_ACCESS_DENIED); // Optional
		return FALSE; // Block execution
	}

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
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("Creating engine.exe process"));
#endif
		CreateUserProcessAndIATTableInject(lpApplicationName, lpCommandLine);
	}
	else {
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
							MemMove((LPVOID)LdrLoadDllHooked, _XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes));
							break;
						}
					}
					Sleep(50);
				}
			}
		}
		else {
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
#ifdef DEBUGMODE
	OutputDebugStringA(_XOR_("CreateProcessW from engine.exe"));
#endif

	// Check if the exe matches the one you want to block
	if (lpApplicationName && Real_wcsstr(lpApplicationName, _XORW_(L"cmd.exe"))) {
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("Blocked CreateProcessW for cmd.exe"));
		OutputDebugStringFormat(_XOR_("CommandLine: %s"), WStringToChar(lpCommandLine).c_str());
#endif
		SetLastError(ERROR_ACCESS_DENIED); // Optional
		return FALSE; // Block execution
	}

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
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("Creating engine.exe process"));
#endif
		CreateUserProcessAndIATTableInject(WStringToChar(lpApplicationName).c_str(), WStringToChar(lpCommandLine).c_str());
	}
	else {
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
							MemMove((LPVOID)LdrLoadDllHooked, _XOR_("\x8B\xFF\x55\x8B\xEC"), sizeof(hookedBytes));
							break;
						}
					}
					Sleep(50);
				}
			}
		}
		else {
			OutputDebugStringA(_XOR_("failed"));
		}
	}

	// Call the original function
	return ret;
}

BOOL WINAPI My_Module32FirstW(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
	BOOL result = Real_Module32FirstW(hSnapshot, lpme);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("Module32FirstW : %s"), WStringToChar(lpme->szModule).c_str());
#endif
	if (result)
	{
		// Example: log module name
		//OutputDebugStringA("Module32FirstW");
#ifdef DEBUGMODE
		OutputDebugStringW(lpme->szModule);
#endif
		//OutputDebugStringW(L"\n");
	}

	return result;
}

BOOL WINAPI My_Module32NextW(HANDLE hSnapshot, LPMODULEENTRY32W lpme)
{
	BOOL result = Real_Module32NextW(hSnapshot, lpme);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("Module32NextW : %s"), WStringToChar(lpme->szModule).c_str());
#endif
	while (result)
	{
		wchar_t path[MAX_PATH] = { 0 };
		GetModuleFileNameW(gl_hThisInstance, path, MAX_PATH);
		// Extract just the filename from the full path
		wchar_t* filename = PathFindFileNameW(path);

		// Example: hide a module named "target.dll"
		if (_wcsicmp(lpme->szModule, filename) == 0)
		{
			//OutputDebugStringA("Module32NextW");
			// Example: log all other module names
#ifdef DEBUGMODE
			OutputDebugStringW(lpme->szModule);
#endif
			//OutputDebugStringW(L"Skipped\n");
			result = Real_Module32NextW(hSnapshot, lpme);
			continue; // skip this module
		}
		break;
	}

	return result;
}

BOOL WINAPI My_Module32First(HANDLE hSnapshot, LPMODULEENTRY32 lpme)
{
	BOOL result = Real_Module32First(hSnapshot, lpme);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("Module32First : %s"), lpme->szModule);
#endif
	if (result)
	{
		// Example: log module name
		//OutputDebugStringA("Module32First");
#ifdef DEBUGMODE
		OutputDebugStringA(lpme->szModule);
#endif
		//OutputDebugStringW(L"\n");
	}

	return result;
}

BOOL WINAPI My_Module32Next(HANDLE hSnapshot, LPMODULEENTRY32 lpme)
{
	BOOL result = Real_Module32Next(hSnapshot, lpme);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("Module32Next : %s"), lpme->szModule);
#endif
	while (result)
	{
		char path[MAX_PATH] = { 0 };
		GetModuleFileNameA(gl_hThisInstance, path, MAX_PATH);
		// Extract just the filename from the full path
		char* filename = PathFindFileNameA(path);

		// Example: hide a module named "target.dll"
		if (Real_stricmp(lpme->szModule, filename) == 0)
		{
			//OutputDebugStringA("Module32Next");
			// Example: log all other module names
#ifdef DEBUGMODE
			OutputDebugStringA(lpme->szModule);
#endif
			//OutputDebugStringW(L"Skipped\n");
			result = Real_Module32Next(hSnapshot, lpme);
			continue; // skip this module
		}
		break;
	}

	return result;
}

UINT WINAPI My_SetTimer(HWND hWnd, UINT_PTR nIDEvent, UINT uElapse, TIMERPROC lpTimerFunc)
{
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("SetTimer called: ID=%u, Elapse=%u"), (UINT)nIDEvent, uElapse);
#endif

	// Modify the interval
	if (uElapse == 3500)
	{
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("Modifying timer from 3500 to 2147483647"));
#endif
		nIDEvent = 1000;
		uElapse = INT_MAX; // your desired value
	}

	return Real_SetTimer(hWnd, nIDEvent, uElapse, lpTimerFunc);
}

int WINAPI My_MessageBoxTimeoutA(
	HWND hWnd,
	LPCSTR lpText,
	LPCSTR lpCaption,
	UINT uType,
	WORD wLanguageId,
	DWORD dwMilliseconds)
{
	char buffer[1024];

	sprintf_s(buffer,
		_XOR_("MessageBoxTimeoutA\nCaption: %s\nText: %s\nTimeout: %lu\n"),
		lpCaption ? lpCaption : "",
		lpText ? lpText : "",
		dwMilliseconds);

	OutputDebugStringA(buffer);

	dwMilliseconds = INT_MAX;

	// Block specific messages
	/*
	if (lpText && Real_strstr(lpText, "GameGuard"))
		return IDOK;
	*/

	return Real_MessageBoxTimeoutA(
		hWnd,
		lpText,
		lpCaption,
		uType,
		wLanguageId,
		dwMilliseconds);
}

BOOL WINAPI My_IsWindowVisible(HWND hWnd)
{
	BOOL result = Real_IsWindowVisible(hWnd);

	char className[256] = { 0 };
	GetClassNameA(hWnd, className, 256);

	char title[256] = { 0 };
	GetWindowTextA(hWnd, title, 256);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("IsWindowVisible called %s %s"), className, title);
#endif
	// Example: force a window to appear hidden
	if (strcmp(title, _XOR_("CantTouchThisLul")) == 0)
		return TRUE;
	else
		return FALSE;


	//return result;
}


wchar_t* __cdecl My_wcsstr(const wchar_t* haystack, const wchar_t* needle)
{
	if (haystack && needle)
	{
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("wcsstr: Haystack: %s Needle: %s"), WStringToChar(haystack).c_str(), WStringToChar(needle).c_str());
#endif
		if (Real_wcsstr(needle, _XORW_(L"Config.txt"))) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] wcsstr blocked Config.txt lookup"));
#endif
			return nullptr;
		}
	}

	return Real_wcsstr(haystack, needle);
}

char* __cdecl My_strstr(
	const char* haystack,
	const char* needle
)
{
	char* result = Real_strstr(haystack, needle);
	if (needle)
	{
		if (strcmp(needle, _XOR_("Config.txt")) == 0) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] strstr blocked Config.txt lookup"));
#endif
			return nullptr;
		}

#ifdef DEBUGMODE
		char buffer[512];
		sprintf_s(buffer,
			"strstr(\"%s\", \"%s\")\n",
			haystack ? haystack : "(null)",
			needle);

		OutputDebugStringA(buffer);
#endif
	}

	return Real_strstr(haystack, needle);
}

char* __cdecl My_strrchr(const char* str, int ch)
{
	char* result = Real_strrchr(str, ch);

	if (result)
	{
		return NULL;
	}

	return result;
}

int __cdecl My_stricmp(const char* string1, const char* string2)
{
	if (string1 && string2)
	{
		if (Real_stricmp(string1, _XOR_("engine.exe")) == 0 || Real_stricmp(string2, _XOR_("engine.exe")) == 0 ||
			IsTargetFileA(string1) || IsTargetFileA(string2)) {
			return 1;
		}

	}

	return Real_stricmp(string1, string2);
}

VOID WINAPI My_Sleep(DWORD dwMilliseconds)
{
	// Example: reduce long sleeps
	if (dwMilliseconds == 10000) {
		// Log or modify delay
		void* caller = _ReturnAddress();
		char buf[256];
		sprintf_s(buf,
			_XOR_("Sleep(%lu) called from %p\n"),
			dwMilliseconds,
			caller);
		OutputDebugStringA(buf);
		dwMilliseconds = INT_MAX;
	}

	Real_Sleep(dwMilliseconds);
}

SIZE_T WINAPI My_VirtualQueryEx(HANDLE hProcess, LPCVOID lpAddress, PMEMORY_BASIC_INFORMATION lpBuffer, SIZE_T dwLength)
{
	SIZE_T result = Real_VirtualQueryEx(hProcess, lpAddress, lpBuffer, dwLength);

	if (result == sizeof(MEMORY_BASIC_INFORMATION) && lpBuffer)
	{
		if (lpBuffer->Type == MEM_IMAGE)
		{
#ifdef DEBUGMODE
			OutputDebugStringA("Found MEM_IMAGE @ VirtualQueryEx");
#endif
			// 1. Log it
			// std::cout << "MEM_IMAGE at: " << lpBuffer->BaseAddress << std::endl;

			// 2. Hide it (pretend it's not image memory)
			 lpBuffer->Type = MEM_PRIVATE;

			// 3. Or skip by faking zero result (dangerous for callers)
			return 1;
		}
	}

	return result;
}

uintptr_t GetThreadStartAddress(HANDLE hThread)
{
	// Load NtQueryInformationThread dynamically from ntdll.dll
	HMODULE hNtdll = GetModuleHandleA(_XOR_("ntdll.dll"));

#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("ntdll.dll base: %p\n"), hNtdll);
#endif

	if (!hNtdll) return 0;
	NtQueryInformationThread_t NtQueryInformationThread =
		(NtQueryInformationThread_t)GetProcAddress(hNtdll, _XOR_("NtQueryInformationThread"));

#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("NtQueryInformationThread: %p\n"), NtQueryInformationThread);
#endif

	if (!NtQueryInformationThread) return 0;

	uintptr_t startAddress = 0;
	NtQueryInformationThread(
		hThread,
		(THREADINFOCLASS)9, // ThreadQuerySetWin32StartAddress
		&startAddress,
		sizeof(startAddress),
		nullptr
	);
	return startAddress;
}

bool IsThreadFromCurrentModule(DWORD tid)
{
	HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
	if (!hThread)
		return false;

	uintptr_t start = GetThreadStartAddress(hThread);
	CloseHandle(hThread);

	if (!start)
		return false;

#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("KalBotModuleStart = %d KalBotModuleEnd = %d"), KalBotModuleStart, KalBotModuleEnd);
#endif

	return (start >= KalBotModuleStart && start <= KalBotModuleEnd);
}

BOOL WINAPI My_Thread32First(HANDLE hSnapshot, LPTHREADENTRY32 lpte)
{
	BOOL result = Real_Thread32First(hSnapshot, lpte);

	while (result)
	{
		if (IsThreadFromCurrentModule(lpte->th32ThreadID))
		{
#ifdef DEBUGMODE
			OutputDebugStringFormat(_XOR_("Hiding thread: %u"), lpte->th32ThreadID);
#endif
			result = Real_Thread32Next(hSnapshot, lpte);
			continue;
		}

		break;
	}

	return result;
}

BOOL WINAPI My_Thread32Next(HANDLE hSnapshot, LPTHREADENTRY32 lpte)
{
	BOOL result = Real_Thread32Next(hSnapshot, lpte);

	while (result)
	{
		if (IsThreadFromCurrentModule(lpte->th32ThreadID))
		{
#ifdef DEBUGMODE
			OutputDebugStringFormat(_XOR_("Hiding thread: %u"), lpte->th32ThreadID);
#endif
			result = Real_Thread32Next(hSnapshot, lpte);
			continue;
		}

		break;
	}

	return result;
}

SIZE_T WINAPI My_VirtualQuery(
	LPCVOID lpAddress,
	PMEMORY_BASIC_INFORMATION lpBuffer,
	SIZE_T dwLength
)
{
	uintptr_t address = (uintptr_t)lpAddress;

	bool isBot = (address >= KalBotModuleStart && address <= KalBotModuleEnd);

	if (isBot) {
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("[Hook] VirtualQuery blocked Bot lookup"));
#endif
		return 0;
	}

	SIZE_T result = Real_VirtualQuery(lpAddress, lpBuffer, dwLength);

	if ((DWORD)lpBuffer->BaseAddress >= KalBotModuleStart && (DWORD)lpBuffer->BaseAddress <= KalBotModuleEnd) {
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("[Hook] VirtualQuery blocked Bot lookup 2"));
#endif
		return 0;
	}
	return result;
}

BOOL WINAPI My_ReadProcessMemory(
	HANDLE hProcess,
	LPCVOID lpBaseAddress,
	LPVOID lpBuffer,
	SIZE_T nSize,
	SIZE_T* lpNumberOfBytesRead
)
{
	// Call original first (recommended for stability)
	BOOL result = Real_ReadProcessMemory(
		hProcess,
		lpBaseAddress,
		lpBuffer,
		nSize,
		lpNumberOfBytesRead
	);

	// Example: hide a module / region
	uintptr_t addr = (uintptr_t)lpBaseAddress;

	if (addr >= KalBotModuleStart && addr <= KalBotModuleEnd)
	{
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("[Hook] ReadProcessMemory blocked Bot lookup."));
#endif
		// Option 1: zero out the data
		memset(lpBuffer, 0, nSize);

		if (lpNumberOfBytesRead)
			*lpNumberOfBytesRead = nSize;

		return TRUE;
	}

	return result;
}

// --- Helper: match target file ---
bool IsTargetFileA(LPCSTR filename)
{
	if (!filename) return false;
	std::string fname(filename);
	return (fname.find(UniqueRandomString(14).c_str()) != std::string::npos) ||
		(fname.find(UniqueRandomString(5).c_str()) != std::string::npos) ||
		(fname.find(_XOR_("BugTrap.dll")) != std::string::npos) ||
		(fname.find(_XOR_("kalonline.dll")) != std::string::npos);
}

bool IsTargetFileW(LPCWSTR filename)
{
	if (!filename) return false;
	std::wstring fname(filename);
	// Example condition: block "secret.txt"
	return (fname.find(CharToWString(UniqueRandomString(14).c_str())) != std::wstring::npos) ||
		(fname.find(CharToWString(UniqueRandomString(5).c_str())) != std::wstring::npos) ||
		(fname.find(_XORW_(L"BugTrap.dll")) != std::wstring::npos) ||
		(fname.find(_XORW_(L"kalonline.dll")) != std::string::npos);
}

bool IsHackFolderA(LPCSTR filename)
{
	if (!filename || hackDirectory.empty()) return false;
	std::string fname(filename);
	return (fname.find(hackDirectory.c_str()) != std::string::npos);
}

bool IsHackFolderW(LPCWSTR filename)
{
	if (!filename || hackDirectory.empty()) return false;
	std::wstring fname(filename);
	// Example condition: block "secret.txt"
	return (fname.find(CharToWString(hackDirectory.c_str())) != std::wstring::npos);
}

DWORD WINAPI My_GetModuleFileNameA(HMODULE hModule, LPSTR lpFilename, DWORD nSize)
{
	DWORD len = Real_GetModuleFileNameA(hModule, lpFilename, nSize);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_GetModuleFileNameA: %s"), lpFilename);
#endif
	if (len > 0 && hModule) {
		if (IsTargetFileA(lpFilename)) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] GetModuleFileNameA blocked Shield.dll"));
#endif
			SetLastError(ERROR_MOD_NOT_FOUND); // pretend missing
			// Clear the output buffer
			if (lpFilename && nSize > 0)
				lpFilename[0] = '\0';
			return 0;
		}
	}
	return len;
}

DWORD WINAPI My_GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize)
{
	// Call the real function first to fill the buffer
	DWORD len = Real_GetModuleFileNameW(hModule, lpFilename, nSize);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_GetModuleFileNameW: %s"), WStringToChar(lpFilename).c_str());
#endif
	if (len > 0 && hModule) {
		if (IsTargetFileW(lpFilename)) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] GetModuleFileNameW blocked Shield.dll"));
#endif
			SetLastError(ERROR_MOD_NOT_FOUND); // pretend missing
			// Clear the output buffer
			if (lpFilename && nSize > 0)
				lpFilename[0] = L'\0';
			return 0;
		}
	}
	return len;
}

DWORD WINAPI My_K32GetModuleFileNameExA(HANDLE hProcess, HMODULE hModule, LPSTR lpFilename, DWORD nSize)
{
	DWORD len = Real_K32GetModuleFileNameExA(hProcess, hModule, lpFilename, nSize);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_K32GetModuleFileNameExA: %s"), lpFilename);
#endif
	if (len > 0 && hModule) {
		if (IsTargetFileA(lpFilename)) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] K32GetModuleFileNameExA blocked Shield.dll"));
#endif
			SetLastError(ERROR_MOD_NOT_FOUND); // pretend missing
			// Clear the output buffer
			if (lpFilename && nSize > 0)
				lpFilename[0] = '\0';
			return 0;
		}
	}
	return len;
}

DWORD WINAPI My_K32GetModuleFileNameExW(HANDLE hProcess, HMODULE hModule, LPWSTR lpFilename, DWORD nSize)
{
	DWORD len = Real_K32GetModuleFileNameExW(hProcess, hModule, lpFilename, nSize);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_K32GetModuleFileNameExW: %s"), WStringToChar(lpFilename).c_str());
#endif
	if (len > 0 && hModule) {
		if (IsTargetFileW(lpFilename)) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] K32GetModuleFileNameExW blocked Shield.dll"));
#endif
			SetLastError(ERROR_MOD_NOT_FOUND); // pretend missing
			// Clear the output buffer
			if (lpFilename && nSize > 0)
				lpFilename[0] = L'\0';
			return 0;
		}
	}
	return len;
}

DWORD WINAPI My_K32GetModuleBaseNameA(HANDLE hProcess, HMODULE hModule, LPSTR lpBaseName, DWORD nSize)
{
	DWORD len = Real_K32GetModuleBaseNameA(hProcess, hModule, lpBaseName, nSize);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_K32GetModuleBaseNameA: %s"), lpBaseName);
#endif
	if (len > 0) {
		if (IsTargetFileA(lpBaseName)) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] K32GetModuleBaseNameA blocked Shield.dll"));
#endif
			SetLastError(ERROR_FILE_NOT_FOUND);
			// Clear output buffer
			if (nSize > 0)
				lpBaseName[0] = '\0';
			return 0;
		}
	}
	return len;
}

DWORD WINAPI My_K32GetModuleBaseNameW(HANDLE hProcess, HMODULE hModule, LPWSTR lpBaseName, DWORD nSize)
{
	DWORD len = Real_K32GetModuleBaseNameW(hProcess, hModule, lpBaseName, nSize);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_K32GetModuleBaseNameW: %s"), WStringToChar(lpBaseName).c_str());
#endif
	if (len > 0) {
		if (IsTargetFileW(lpBaseName)) {
#ifdef DEBUGMODE
			OutputDebugStringA(_XOR_("[Hook] K32GetModuleBaseNameW blocked Shield.dll"));
#endif
			SetLastError(ERROR_FILE_NOT_FOUND);
			// Clear output buffer
			if (nSize > 0)
				lpBaseName[0] = '\0';
			return 0;
		}
	}
	return len;
}

BOOL WINAPI My_EnumProcessModules(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded)
{
#ifdef DEBUGMODE
	OutputDebugStringA(_XOR_("[Hook] My_EnumProcessModules"));
#endif

	// First, get the total size needed for all modules
	DWORD needed = 0;
	BOOL r = Real_EnumProcessModules(hProcess, NULL, 0, &needed);
	if (!r && GetLastError() != ERROR_INSUFFICIENT_BUFFER)
		return FALSE;  // real function failed for another reason

	if (needed == 0) {
		// No modules? Just fall back to the original call
		return Real_EnumProcessModules(hProcess, lphModule, cb, lpcbNeeded);
	}

	// Allocate buffer for all modules
	DWORD numModules = needed / sizeof(HMODULE);
	std::vector<HMODULE> allModules(numModules);
	r = Real_EnumProcessModules(hProcess, allModules.data(), needed, &needed);
	if (!r)
		return FALSE;

	// Build the filtered list and log everything
	std::vector<HMODULE> kept;
	for (DWORD i = 0; i < numModules; ++i) {
		HMODULE m = allModules[i];
		CHAR baseName[MAX_PATH] = { 0 };

		// Try to get the full path first
		if (Real_K32GetModuleFileNameExA)
			Real_K32GetModuleFileNameExA(hProcess, m, baseName, MAX_PATH);
		else
			GetModuleFileNameExA(hProcess, m, baseName, MAX_PATH);

		if (baseName[0] == 0) {
			// Fall back to base name if path failed
			if (Real_K32GetModuleBaseNameA)
				Real_K32GetModuleBaseNameA(hProcess, m, baseName, MAX_PATH);
			else
				GetModuleBaseNameA(hProcess, m, baseName, MAX_PATH);
		}

#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("[Hook] My_EnumProcessModules: %s"), baseName);
#endif

		if (!IsTargetFileA(baseName))
			kept.push_back(m);
#ifdef DEBUGMODE
		else
			OutputDebugStringA(_XOR_("[Hook] EnumProcessModules blocked Shield.dll"));
#endif
	}

	// Determine how many filtered modules fit in the caller's buffer
	DWORD callerCapacity = cb / sizeof(HMODULE);
	DWORD toCopy = min((DWORD)kept.size(), callerCapacity);

	if (toCopy > 0 && lphModule) {
		memcpy(lphModule, kept.data(), toCopy * sizeof(HMODULE));
	}

	// Tell the caller how many bytes are needed for the full filtered list
	if (lpcbNeeded) {
		*lpcbNeeded = (DWORD)kept.size() * sizeof(HMODULE);
	}

	// If the caller's buffer is too small for all kept modules, signal insufficient buffer
	if (callerCapacity < kept.size()) {
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}

	return TRUE;
}

BOOL WINAPI My_K32EnumProcessModules(HANDLE hProcess, HMODULE* lphModule, DWORD cb, LPDWORD lpcbNeeded)
{
#ifdef DEBUGMODE
	OutputDebugStringA(_XOR_("[Hook] My_K32EnumProcessModules"));
#endif

	// First, query the total size needed for all modules
	DWORD needed = 0;
	BOOL r = Real_K32EnumProcessModules(hProcess, NULL, 0, &needed);
	if (!r && GetLastError() != ERROR_INSUFFICIENT_BUFFER)
		return FALSE;  // real call failed for another reason

	if (needed == 0) {
		// No modules? Just fall back to the original call
		return Real_K32EnumProcessModules(hProcess, lphModule, cb, lpcbNeeded);
	}

	// Allocate a temporary buffer for the full module list
	DWORD numModules = needed / sizeof(HMODULE);
	std::vector<HMODULE> allModules(numModules);
	r = Real_K32EnumProcessModules(hProcess, allModules.data(), needed, &needed);
	if (!r)
		return FALSE;

	// Build the filtered list and log every module
	std::vector<HMODULE> kept;
	for (DWORD i = 0; i < numModules; ++i) {
		HMODULE m = allModules[i];
		CHAR baseName[MAX_PATH] = { 0 };

		// Try full path first
		if (Real_K32GetModuleFileNameExA)
			Real_K32GetModuleFileNameExA(hProcess, m, baseName, MAX_PATH);
		else
			GetModuleFileNameExA(hProcess, m, baseName, MAX_PATH);

		if (baseName[0] == 0) {
			// Fallback to base name
			if (Real_K32GetModuleBaseNameA)
				Real_K32GetModuleBaseNameA(hProcess, m, baseName, MAX_PATH);
			else
				GetModuleBaseNameA(hProcess, m, baseName, MAX_PATH);
		}

#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("[Hook] My_K32EnumProcessModules: %s"), baseName);
#endif

		if (!IsTargetFileA(baseName))
			kept.push_back(m);
#ifdef DEBUGMODE
		else
			OutputDebugStringA(_XOR_("[Hook] K32EnumProcessModules blocked Shield.dll"));
#endif
	}

	// Determine how many filtered modules fit in the caller's buffer
	DWORD callerCapacity = cb / sizeof(HMODULE);
	DWORD toCopy = min((DWORD)kept.size(), callerCapacity);

	if (toCopy > 0 && lphModule) {
		memcpy(lphModule, kept.data(), toCopy * sizeof(HMODULE));
	}

	// Tell the caller how many bytes are needed for the full filtered list
	if (lpcbNeeded) {
		*lpcbNeeded = (DWORD)kept.size() * sizeof(HMODULE);
	}

	// If the caller's buffer is too small for all kept modules, signal insufficient buffer
	if (callerCapacity < kept.size()) {
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		return FALSE;
	}

	return TRUE;
}

// GetModuleInformation / K32GetModuleInformation: if target module, fail
BOOL WINAPI My_GetModuleInformation(HANDLE hProcess, HMODULE hModule, LPMODULEINFO lpmodinfo, DWORD cb)
{
	CHAR baseName[MAX_PATH] = { 0 };
	if(Real_K32GetModuleBaseNameA)
		Real_K32GetModuleBaseNameA(hProcess, hModule, baseName, MAX_PATH);
	else
		GetModuleBaseNameA(hProcess, hModule, baseName, MAX_PATH);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_GetModuleInformation: %s"), baseName);
#endif
	if (IsTargetFileA(baseName)) {
		SetLastError(ERROR_MOD_NOT_FOUND);
		if (lpmodinfo && cb >= sizeof(MODULEINFO))
			ZeroMemory(lpmodinfo, sizeof(MODULEINFO));
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("[Hook] GetModuleInformation blocked Shield.dll"));
#endif
		return FALSE;
	}
	return Real_GetModuleInformation(hProcess, hModule, lpmodinfo, cb);
}

BOOL WINAPI My_K32GetModuleInformation(HANDLE hProcess, HMODULE hModule, LPMODULEINFO lpmodinfo, DWORD cb)
{
	CHAR baseName[MAX_PATH] = { 0 };
	if (Real_K32GetModuleBaseNameA)
		Real_K32GetModuleBaseNameA(hProcess, hModule, baseName, MAX_PATH);
	else
		GetModuleBaseNameA(hProcess, hModule, baseName, MAX_PATH);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("[Hook] My_K32GetModuleInformation: %s"), baseName);
#endif
	if (IsTargetFileA(baseName)) {
		SetLastError(ERROR_MOD_NOT_FOUND);
		if (lpmodinfo && cb >= sizeof(MODULEINFO))
			ZeroMemory(lpmodinfo, sizeof(MODULEINFO));
#ifdef DEBUGMODE
		OutputDebugStringA(_XOR_("[Hook] K32GetModuleInformation blocked Shield.dll"));
#endif
		return FALSE;
	}
	return Real_K32GetModuleInformation(hProcess, hModule, lpmodinfo, cb);
}

// --- Hooked functions ---
HANDLE WINAPI My_FindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData)
{
	HANDLE hFind = Real_FindFirstFileA(lpFileName, lpFindFileData);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("FindFirstFileA: %s"), lpFindFileData->cFileName);
#endif
	if (IsTargetFileA(lpFileName) || IsHackFolderA(lpFileName))
	{
		//FindClose(hFind);
		//SetLastError(ERROR_FILE_NOT_FOUND);
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("FindFirstFileA: %s BLOCKED"), lpFindFileData->cFileName);
#endif
		//return INVALID_HANDLE_VALUE;
		return hFind;
	}
	return hFind;
}

BOOL WINAPI My_FindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData)
{
	while (Real_FindNextFileA(hFindFile, lpFindFileData))
	{
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("FindNextFileA: %s"), lpFindFileData->cFileName);
#endif
		if (!IsTargetFileA(lpFindFileData->cFileName) &&
			!IsHackFolderA(lpFindFileData->cFileName))
		{
			return TRUE;
		}
	}
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("FindNextFileA: %s BLOCKED"), lpFindFileData->cFileName);
#endif
	return FALSE;
}

HANDLE WINAPI My_FindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData)
{
	HANDLE hFind = Real_FindFirstFileW(lpFileName, lpFindFileData);
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("FindFirstFileW: %s %s"), WStringToChar(lpFileName).c_str(), WStringToChar(lpFindFileData->cFileName).c_str());
#endif
	if (IsTargetFileW(lpFileName) || IsHackFolderW(lpFileName))
	{
		//FindClose(hFind);
		//SetLastError(ERROR_FILE_NOT_FOUND);
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("FindFirstFileW: %s BLOCKED"), WStringToChar(lpFileName).c_str());
#endif
		//return INVALID_HANDLE_VALUE;
		return hFind;
	}
	return hFind;
}

BOOL WINAPI My_FindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData)
{
	while (Real_FindNextFileW(hFindFile, lpFindFileData))
	{
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("FindNextFileW: %s"), WStringToChar(lpFindFileData->cFileName));
#endif
		if (!IsTargetFileW(lpFindFileData->cFileName) &&
			!IsHackFolderW(lpFindFileData->cFileName))
		{
			return TRUE;
		}
	}
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("FindNextFileW: %s BLOCKED"), WStringToChar(lpFindFileData->cFileName));
#endif
	return FALSE;
}

DWORD WINAPI My_GetFullPathNameA(LPCSTR lpFileName, DWORD nBufferLength, LPSTR lpBuffer, LPSTR* lpFilePart)
{
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("GetFullPathNameA: %s"), lpFileName);
#endif
	if (IsTargetFileA(lpFileName) || IsHackFolderA(lpFileName))
	{
		SetLastError(ERROR_FILE_NOT_FOUND);
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("GetFullPathNameA: %s BLOCKED"), lpFileName);
#endif
		return 0;
	}
	return Real_GetFullPathNameA(lpFileName, nBufferLength, lpBuffer, lpFilePart);
}

DWORD WINAPI My_GetFullPathNameW(LPCWSTR lpFileName, DWORD nBufferLength, LPWSTR lpBuffer, LPWSTR* lpFilePart)
{
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("GetFullPathNameW: %s"), WStringToChar(lpFileName).c_str());
#endif
	if (IsTargetFileW(lpFileName) || IsHackFolderW(lpFileName))
	{
		SetLastError(ERROR_FILE_NOT_FOUND);
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("GetFullPathNameW: %s BLOCKED"), WStringToChar(lpFileName).c_str());
#endif
		return 0;
	}
	return Real_GetFullPathNameW(lpFileName, nBufferLength, lpBuffer, lpFilePart);
}

DWORD WINAPI My_GetFileAttributesA(LPCSTR lpFileName)
{
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("GetFileAttributesA: %s"), lpFileName);
#endif
	if (IsTargetFileA(lpFileName) || IsHackFolderA(lpFileName))
	{
		SetLastError(ERROR_FILE_NOT_FOUND);
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("GetFileAttributesA: %s BLOCKED"), lpFileName);
#endif
		return (DWORD)-1; // -1 = INVALID_FILE_ATTRIBUTES
	}
	return Real_GetFileAttributesA(lpFileName);
}

DWORD WINAPI My_GetFileAttributesW(LPCWSTR lpFileName)
{
#ifdef DEBUGMODE
	OutputDebugStringFormat(_XOR_("GetFileAttributesW: %s"), WStringToChar(lpFileName).c_str());
#endif
	if (IsTargetFileW(lpFileName) || IsHackFolderW(lpFileName))
	{
		SetLastError(ERROR_FILE_NOT_FOUND);
#ifdef DEBUGMODE
		OutputDebugStringFormat(_XOR_("GetFileAttributesW: %s BLOCKED"), WStringToChar(lpFileName).c_str());
#endif
		return INVALID_FILE_ATTRIBUTES;
	}
	return Real_GetFileAttributesW(lpFileName);
}

void DoMainHooks()
{
	OutputDebugString(_XOR_("PROXYDLL: DoMainHooks start.\r\n"));
	HANDLE CurrentThread; // eax

	HMODULE hNtdll = GetModuleHandleA(_XOR_("ntdll.dll"));
	HMODULE hPsapi = GetModuleHandleA(_XOR_("psapi.dll"));
	HMODULE hKernel32 = GetModuleHandleA(_XOR_("kernel32.dll"));
	HMODULE hvcruntime140 = GetModuleHandleA(_XOR_("vcruntime140.dll"));
	HMODULE hUser32 = GetModuleHandleA(_XOR_("user32.dll"));

	FARPROC ntCreateProcessAddr;
	FARPROC getModuleFileNameExWAddr;
	FARPROC k32EnumProcessModulesAddr;
	FARPROC k32GetModuleInformationAddr;

	if (hNtdll) {
		Real_NtCreateProcess = (NtCreateProcess_t)GetProcAddress(hNtdll, _XOR_("NtCreateProcess"));
		OutputDebugStringFormat(_XOR_("NtCreateProcess address: %p\n"), (void*)Real_NtCreateProcess);
		Real_NtTerminateProcess =(NtTerminateProcess_t)GetProcAddress(hNtdll, _XOR_("NtTerminateProcess"));

	}
	if (hPsapi) {
		Real_EnumProcessModules = (EnumProcessModules_t)GetProcAddress(hPsapi, _XOR_("EnumProcessModules"));
		OutputDebugStringFormat(_XOR_("EnumProcessModules address: %p\n"), (void*)Real_EnumProcessModules);
		Real_GetModuleInformation = (GetModuleInformation_t)GetProcAddress(hPsapi, _XOR_("GetModuleInformation"));
		OutputDebugStringFormat(_XOR_("GetModuleInformation address: %p\n"), (void*)Real_GetModuleInformation);
	}

	if (hKernel32) {
		Real_K32EnumProcessModules = (EnumProcessModules_t)GetProcAddress(hKernel32, _XOR_("K32EnumProcessModules"));
		OutputDebugStringFormat(_XOR_("K32EnumProcessModules address: %p\n"), (void*)Real_K32EnumProcessModules);
		Real_K32GetModuleInformation = (GetModuleInformation_t)GetProcAddress(hKernel32, _XOR_("K32GetModuleInformation"));
		OutputDebugStringFormat(_XOR_("K32GetModuleInformation address: %p\n"), (void*)Real_K32GetModuleInformation);
	}

	if (hvcruntime140) {
		Real_wcsstr = (wcsstr_t)GetProcAddress(hvcruntime140, _XOR_("wcsstr"));
		Real_strstr = (strstr_t)GetProcAddress(hvcruntime140, _XOR_("strstr"));
		Real_strrchr = (strrchr_t)GetProcAddress(hvcruntime140, _XOR_("strrchr"));
	}

	if(hUser32) {
		Real_MessageBoxTimeoutA = (Real_MessageBoxTimeout_t)GetProcAddress(hUser32, _XOR_("MessageBoxTimeoutA"));
	}


	DetourTransactionBegin();
	CurrentThread = GetCurrentThread();
	DetourUpdateThread(CurrentThread);

	if (Real_wcsstr)
		DetourAttach(&(PVOID&)Real_wcsstr, My_wcsstr);

	if (Real_strstr)
		DetourAttach(&(PVOID&)Real_strstr, My_strstr);

	if(Real_strrchr)
		DetourAttach(&(PVOID&)Real_strrchr, My_strrchr);

	DetourAttach(&(PVOID&)Real_stricmp, My_stricmp);

	//DetourAttach(&(PVOID&)Real_Sleep, My_Sleep);

	if (Real_NtCreateProcess)
		DetourAttach(&(PVOID&)Real_NtCreateProcess, My_NtCreateProcess);

	if(Real_NtTerminateProcess)
		DetourAttach(&(PVOID&)Real_NtTerminateProcess, My_NtTerminateProcess);

	if (Real_EnumProcessModules)
		DetourAttach(&(PVOID&)Real_EnumProcessModules, My_EnumProcessModules);
	if (Real_GetModuleInformation)
		DetourAttach(&(PVOID&)Real_GetModuleInformation, My_GetModuleInformation);
	if (Real_K32EnumProcessModules)
		DetourAttach(&(PVOID&)Real_K32EnumProcessModules, My_K32EnumProcessModules);
	if (Real_K32GetModuleInformation)
		DetourAttach(&(PVOID&)Real_K32GetModuleInformation, My_K32GetModuleInformation);
	
	if(Real_MessageBoxTimeoutA)
		DetourAttach(&(PVOID&)Real_MessageBoxTimeoutA, My_MessageBoxTimeoutA);

	DetourAttach(&(PVOID&)Real_IsWindowVisible, My_IsWindowVisible);
	DetourAttach(&(PVOID&)Real_SetTimer, My_SetTimer);
	DetourAttach(&(PVOID&)Real_GetSystemInfo, My_GetSystemInfo);
	DetourAttach(&(PVOID&)Real_VirtualQuery, My_VirtualQuery);
	DetourAttach(&(PVOID&)Real_VirtualQueryEx, My_VirtualQueryEx);
	DetourAttach(&(PVOID&)Real_ReadProcessMemory, My_ReadProcessMemory);

	DetourAttach(&(PVOID&)Real_GetModuleFileNameA, My_GetModuleFileNameA);
	DetourAttach(&(PVOID&)Real_GetModuleFileNameW, My_GetModuleFileNameW);
	DetourAttach(&(PVOID&)Real_K32GetModuleFileNameExA, My_K32GetModuleFileNameExA);
	DetourAttach(&(PVOID&)Real_K32GetModuleFileNameExW, My_K32GetModuleFileNameExW);
	DetourAttach(&(PVOID&)Real_K32GetModuleBaseNameA, My_K32GetModuleBaseNameA);
	DetourAttach(&(PVOID&)Real_K32GetModuleBaseNameW, My_K32GetModuleBaseNameW);

	DetourAttach(&(PVOID&)Real_CreateProcessA, My_CreateProcessA);
	DetourAttach(&(PVOID&)Real_CreateProcessW, My_CreateProcessW);
	DetourAttach(&(PVOID&)Real_ShellExecuteA, My_ShellExecuteA);
	DetourAttach(&(PVOID&)Real_ShellExecuteW, My_ShellExecuteW);
	DetourAttach(&(PVOID&)Real_ShellExecuteExA, My_ShellExecuteExA);
	DetourAttach(&(PVOID&)Real_ShellExecuteExW, My_ShellExecuteExW);
	DetourAttach(&(PVOID&)Real_Module32First, My_Module32First);
	DetourAttach(&(PVOID&)Real_Module32Next, My_Module32Next);
	DetourAttach(&(PVOID&)Real_Module32FirstW, My_Module32FirstW);
	DetourAttach(&(PVOID&)Real_Module32NextW, My_Module32NextW);
	DetourAttach(&(PVOID&)Real_FindFirstFileA, My_FindFirstFileA);
	DetourAttach(&(PVOID&)Real_Thread32First, My_Thread32First);
	DetourAttach(&(PVOID&)Real_Thread32Next, My_Thread32Next);
	DetourAttach(&(PVOID&)Real_FindNextFileA, My_FindNextFileA);
	DetourAttach(&(PVOID&)Real_FindFirstFileW, My_FindFirstFileW);
	DetourAttach(&(PVOID&)Real_FindNextFileW, My_FindNextFileW);
	DetourAttach(&(PVOID&)Real_GetFullPathNameA, My_GetFullPathNameA);
	DetourAttach(&(PVOID&)Real_GetFullPathNameW, My_GetFullPathNameW);
	DetourAttach(&(PVOID&)Real_GetFileAttributesA, My_GetFileAttributesA);
	DetourAttach(&(PVOID&)Real_GetFileAttributesW, My_GetFileAttributesW);

	DetourTransactionCommit();
	OutputDebugString(_XOR_("PROXYDLL: DoMainHooks end.\r\n"));
}

void __cdecl LoadConfig()
{
	int v1; // [esp+20h] [ebp-180h]
	CHAR KeyName[64]; // [esp+5Ch] [ebp-144h] BYREF
	CHAR ReturnedString[256]; // [esp+9Ch] [ebp-104h] BYREF

	std::string filePath;
	if (hackDirectory.empty())
		filePath = _XOR_("C:\\Config.txt"); // Failed
	else
		filePath = std::string(hackDirectory) + _XOR_("\\Config.txt");

	CSimpleIniA ini;
	ini.SetUnicode(false);

	ini.LoadFile(filePath.c_str());

	bEnableConsole = ini.GetLongValue(_XOR_("Config"), _XOR_("EnableConsole"), 0) != 0;
	bEnablePlayersAppear = ini.GetLongValue(_XOR_("Config"), _XOR_("EnableAppear"), 1) != 0;
	dblHealthHealPercentage = ini.GetDoubleValue(_XOR_("Config"), _XOR_("HealthHealPercentage"), 0.80);
	dblManaHealPercentage = ini.GetDoubleValue(_XOR_("Config"), _XOR_("ManaHealPercentage"), 0.50);
	bPvpBattleUI = ini.GetLongValue(_XOR_("Config"), _XOR_("PvpBattleUI"), 1) != 0;
	dwTargetSearchRangeTab = ini.GetLongValue(_XOR_("Config"), _XOR_("TargetSearchRangeTab"), 100);
	bAttackHack = ini.GetLongValue(_XOR_("Config"), _XOR_("AttackHack"), 1) != 0;
	dwGlobalSkillsDelay = ini.GetLongValue(_XOR_("Config"), _XOR_("SkillDelay"), 700);
	dwShutdownTime = ini.GetLongValue(_XOR_("Config"), _XOR_("ShutdownTime"), 18000);
	bEnableTab = ini.GetLongValue(_XOR_("Config"), _XOR_("EnableTab"), 1) != 0;
	dwShutdownOnDeath = ini.GetLongValue(_XOR_("Config"), _XOR_("ShutdownOnDeath"), 0);
	bUseRebirthOnDeath = ini.GetLongValue(_XOR_("Config"), _XOR_("UseRebirthOnDeath"), 0);
	dwSpinSlashMaxCharge = ini.GetLongValue(_XOR_("Config"), _XOR_("SpinSlashMaxCharge"), 5);
	dwDivinePunishment = ini.GetLongValue(_XOR_("Config"), _XOR_("UseDivinePunishment"), 0);
	dwNoChargeFocusShot = ini.GetLongValue(_XOR_("Config"), _XOR_("ChargeFocusShotTime"), 3300);
	dwAutoChargeRange = ini.GetLongValue(_XOR_("Config"), _XOR_("AutoChargeRange"), 120);
	dwStopTimeOnLastPoint = ini.GetLongValue(_XOR_("Config"), _XOR_("StopTimeOnLastPoint"), 5000);
	bAttackWhileLuring = ini.GetLongValue(_XOR_("Config"), _XOR_("AttackWhileLuring"), 0);
	dwDelayUseOnLastPoint = ini.GetLongValue(_XOR_("Config"), _XOR_("DelayUseOnLastPoint"), 0);
	bSpinSlashMode = ini.GetLongValue(_XOR_("Config"), _XOR_("SpinSlashMode"), 1) != 0;
	bUseHalfSwingToCharge = ini.GetLongValue(_XOR_("Config"), _XOR_("UseHalfSwingToCharge"), 1) != 0;
	bPowerfulWideningWoundLastHitOnly = ini.GetLongValue(_XOR_("Config"), _XOR_("PowerfulWideningWoundLastHitOnly"), 0) != 0;

	BYTE val = 0;

	if (ini.GetLongValue(_XOR_("Config"), _XOR_("SpinSlashRun"), 1)) {
		val = 0x7F;
		bSpinSlashRun = true;
	} else {
		val = 0x2A;
		bSpinSlashRun = false;
	}

	if (isGameTheHyperNetwork)
		MemMove((LPVOID)0x45F809, &val, 1);
	if (isGameCurel)
		MemMove((LPVOID)0x446CE9, &val, 1);
	if (isGameOldEngine)
		MemMove((LPVOID)0x43EEC6, &val, 1);
	else if (isGameTiMo)
		MemMove((LPVOID)0x4606D9, &val, 1);

	dwDropMsgWeaponGrade = ini.GetLongValue(_XOR_("Config"), _XOR_("DropMsgWeaponGrade"), 0);
	dwDropMsgArmorGrade = ini.GetLongValue(_XOR_("Config"), _XOR_("DropMsgArmorGrade"), 0);
	bAttackOnlyFullHp = ini.GetLongValue(_XOR_("Config"), _XOR_("AttackOnlyFullHp"), 0) != 0;
	dwTargetSearchRange = ini.GetLongValue(_XOR_("Config"), _XOR_("TargetSearchRange"), 50000);
	dwSpotRadius = ini.GetLongValue(_XOR_("Config"), _XOR_("SpotRadius"), 0);
	dwLeftClickTime = ini.GetLongValue(_XOR_("Config"), _XOR_("LeftClickTime"), 100);
	dwAfkCheckType = ini.GetLongValue(_XOR_("Config"), _XOR_("AfkCheckType"), 1);

	int prevNoDamage = dwResetTargetIfNoDamageFor;
	dwResetTargetIfNoDamageFor = ini.GetLongValue(_XOR_("Config"), _XOR_("ResetTargetIfNoDamageFor"), 5000);
	if (prevNoDamage != dwResetTargetIfNoDamageFor)
		ResetTargetIfNoDamageForStartTimer = GetTickCount();

	bIgnoreMonstersBehindObjects = ini.GetLongValue(_XOR_("Config"), _XOR_("IgnoreMonstersBehindObjects"), 1) != 0;
	dwIdleeTimeAfterTargetsDeath = ini.GetLongValue(_XOR_("Config"), _XOR_("IdleeTimeAfterTargetsDeath"), 100);
	dwIdleetimeAfterTargetKnee = ini.GetLongValue(_XOR_("Config"), _XOR_("IdleetimeAfterTargetKnee"), 100);
	
	if(TabKeyRange)
		*(float*)TabKeyRange = static_cast<float>(ini.GetLongValue(_XOR_("Config"), _XOR_("TabMaxRange"), 352));
	
	ZoomValue = std::stof(ini.GetValue(_XOR_("Config"), _XOR_("Zoom"), _XOR_("179.625")));
	DWORD zoomDistance;
	std::memcpy(&zoomDistance, &ZoomValue, sizeof(ZoomValue));
	if(ZoomAddress)
		MemMove((LPVOID)ZoomAddress, &zoomDistance, 4);
	
	bBeheadWithPacket = ini.GetLongValue(_XOR_("Config"), _XOR_("BeheadWithPacket"), 1) != 0;
	bBeheadOnlyMyTarget = ini.GetLongValue(_XOR_("Config"), _XOR_("BeheadOnlyMyTarget"), 0) != 0;
	dwBeheadDelay = ini.GetLongValue(_XOR_("Config"), _XOR_("BeheadDelay"), 500);
	dwBeheadDistance = ini.GetLongValue(_XOR_("Config"), _XOR_("BeheadDistance"), 500);
	dwReadyBeheadDelay = ini.GetLongValue(_XOR_("Config"), _XOR_("ReadyBeheadDelay"), 500);
	dwAutoPimpDelay = ini.GetLongValue(_XOR_("Config"), _XOR_("AutoPimpDelay"), 2000);
	dwAttackSpamDelay = ini.GetLongValue(_XOR_("Config"), _XOR_("AttackSpamDelay"), 100);
	dwAttackSpamProtection = ini.GetLongValue(_XOR_("Config"), _XOR_("AttackSpamProtection"), 0);
	bPickupAllItemsWithPacket = ini.GetLongValue(_XOR_("Config"), _XOR_("PickUpAllItemsWithPacket"), 1) != 0;
	bPickupAllItems = ini.GetLongValue(_XOR_("Config"), _XOR_("PickUpAllItems"), 1) != 0;
	dwItemPickupDistance = ini.GetLongValue(_XOR_("Config"), _XOR_("ItemPickupDistance"), 500);
	bShowTalismanDrops = ini.GetLongValue(_XOR_("Config"), _XOR_("ShowTalismanDrops"), 0) != 0;
	strcpy(DropPrefix, ini.GetValue(_XOR_("Config"), _XOR_("DropPrefix"), ""));

	for (int i = 0; i < 5; ++i) {
		char key[32];
		snprintf(key, sizeof(key), _XOR_("DropName%d"), i + 1);
		dropNames[i] = ini.GetValue(_XOR_("Config"), key, "");
	}

	for (int i = 0; i < 10; ++i) {
		char key[32];
		snprintf(key, sizeof(key), _XOR_("UseItemIndex%d"), i + 1);
		int itemIndex = ini.GetLongValue(_XOR_("Config"), key, 0);
		snprintf(key, sizeof(key), _XOR_("UseItemCooldown%d"), i + 1);
		int itemCooldown = ini.GetLongValue(_XOR_("Config"), key, 0);
		useInventoryItems[i] = { itemIndex, itemCooldown, 0 };
	}

	bDropNoticeOff = ini.GetLongValue(_XOR_("Config"), _XOR_("DropNoticeOff"), 0) != 0;

	//Teleport system.
	const char* temp;
	temp = ini.GetValue(_XOR_("Config"), _XOR_("TeleportPosition"), _XOR_("12345,12345,12345"));
	strcpy(TeleportPosition, temp);
	dwTeleportAutoTimer = ini.GetLongValue(_XOR_("Config"), _XOR_("TeleportAutoTimer"), 300000);
	bTeleportSystemOn = ini.GetLongValue(_XOR_("Config"), _XOR_("TeleportSystemOn"), 0) != 0;

	/*GetPrivateProfileStringA("Config", "BhButton", "0", ReturnedString, 0x100u, filePath.c_str());
	if (ReturnedString[0] >= '0' && ReturnedString[0] <= '9')
		dwBeheadKey = ReturnedString[0];
	else
		dwBeheadKey = 0;
	*/

	std::string action = ini.GetValue(_XOR_("Config"), _XOR_("ActionAfterFindingNewTarget"), _XOR_("leftclick"));
	if (Real_stricmp(action.c_str(), _XOR_("nothing")) == 0)         dwActionAfterFindingNewTarget = 0;
	else if (Real_stricmp(action.c_str(), _XOR_("leftclick")) == 0)       dwActionAfterFindingNewTarget = 1;
	else if (Real_stricmp(action.c_str(), _XOR_("leftclickShift")) == 0)  dwActionAfterFindingNewTarget = 3;
	else if (Real_stricmp(action.c_str(), _XOR_("rightclick")) == 0)      dwActionAfterFindingNewTarget = 2;
	else if (Real_stricmp(action.c_str(), _XOR_("rightclickShift")) == 0) dwActionAfterFindingNewTarget = 4;
	else if (Real_stricmp(action.c_str(), _XOR_("resetAnimation")) == 0)  dwActionAfterFindingNewTarget = 5;
	else                                                       dwActionAfterFindingNewTarget = 1;

	//Saving part
	ini.SetLongValue(_XOR_("Config"), _XOR_("EnableConsole"), bEnableConsole ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("EnableAppear"), bEnablePlayersAppear ? 1 : 0);
	ini.SetDoubleValue(_XOR_("Config"), _XOR_("HealthHealPercentage"), dblHealthHealPercentage);
	ini.SetDoubleValue(_XOR_("Config"), _XOR_("ManaHealPercentage"), dblManaHealPercentage);
	ini.SetLongValue(_XOR_("Config"), _XOR_("PvpBattleUI"), bPvpBattleUI ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("TargetSearchRangeTab"), dwTargetSearchRangeTab);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AttackHack"), bAttackHack ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("SkillDelay"), dwGlobalSkillsDelay);
	ini.SetLongValue(_XOR_("Config"), _XOR_("ShutdownTime"), dwShutdownTime);
	ini.SetLongValue(_XOR_("Config"), _XOR_("EnableTab"), bEnableTab ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("ShutdownOnDeath"), dwShutdownOnDeath);
	ini.SetLongValue(_XOR_("Config"), _XOR_("UseRebirthOnDeath"), bUseRebirthOnDeath ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("SpinSlashMaxCharge"), dwSpinSlashMaxCharge);
	ini.SetLongValue(_XOR_("Config"), _XOR_("UseDivinePunishment"), dwDivinePunishment);
	ini.SetLongValue(_XOR_("Config"), _XOR_("ChargeFocusShotTime"), dwNoChargeFocusShot);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AutoChargeRange"), dwAutoChargeRange);
	ini.SetLongValue(_XOR_("Config"), _XOR_("StopTimeOnLastPoint"), dwStopTimeOnLastPoint);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AttackWhileLuring"), bAttackWhileLuring);
	ini.SetLongValue(_XOR_("Config"), _XOR_("DelayUseOnLastPoint"), dwDelayUseOnLastPoint);
	ini.SetLongValue(_XOR_("Config"), _XOR_("SpinSlashMode"), bSpinSlashMode ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("UseHalfSwingToCharge"), bUseHalfSwingToCharge ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("PowerfulWideningWoundLastHitOnly"), bPowerfulWideningWoundLastHitOnly ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("SpinSlashRun"), bSpinSlashRun ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("DropMsgWeaponGrade"), dwDropMsgWeaponGrade);
	ini.SetLongValue(_XOR_("Config"), _XOR_("DropMsgArmorGrade"), dwDropMsgArmorGrade);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AttackOnlyFullHp"), bAttackOnlyFullHp ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("TargetSearchRange"), dwTargetSearchRange);
	ini.SetLongValue(_XOR_("Config"), _XOR_("SpotRadius"), dwSpotRadius);
	ini.SetLongValue(_XOR_("Config"), _XOR_("LeftClickTime"), dwLeftClickTime);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AfkCheckType"), dwAfkCheckType);
	ini.SetLongValue(_XOR_("Config"), _XOR_("ResetTargetIfNoDamageFor"), dwResetTargetIfNoDamageFor);
	ini.SetLongValue(_XOR_("Config"), _XOR_("IgnoreMonstersBehindObjects"), bIgnoreMonstersBehindObjects ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("IdleeTimeAfterTargetsDeath"), dwIdleeTimeAfterTargetsDeath);
	ini.SetLongValue(_XOR_("Config"), _XOR_("IdleetimeAfterTargetKnee"), dwIdleetimeAfterTargetKnee);
	if(TabKeyRange)
		ini.SetLongValue(_XOR_("Config"), _XOR_("TabMaxRange"), static_cast<int>(*(float*)TabKeyRange));

	ini.SetValue(_XOR_("Config"), _XOR_("Zoom"), std::to_string(ZoomValue).c_str());

	ini.SetLongValue(_XOR_("Config"), _XOR_("BeheadWithPacket"), bBeheadWithPacket ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("BeheadOnlyMyTarget"), bBeheadOnlyMyTarget ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("BeheadDelay"), dwBeheadDelay);
	ini.SetLongValue(_XOR_("Config"), _XOR_("BeheadDistance"), dwBeheadDistance);
	ini.SetLongValue(_XOR_("Config"), _XOR_("ReadyBeheadDelay"), dwReadyBeheadDelay);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AutoPimpDelay"), dwAutoPimpDelay);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AttackSpamDelay"), dwAttackSpamDelay);
	ini.SetLongValue(_XOR_("Config"), _XOR_("AttackSpamProtection"), dwAttackSpamProtection);
	ini.SetLongValue(_XOR_("Config"), _XOR_("PickUpAllItemsWithPacket"), bPickupAllItemsWithPacket ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("PickUpAllItems"), bPickupAllItems ? 1 : 0);
	ini.SetLongValue(_XOR_("Config"), _XOR_("ItemPickupDistance"), dwItemPickupDistance);
	ini.SetLongValue(_XOR_("Config"), _XOR_("ShowTalismanDrops"), bShowTalismanDrops ? 1 : 0);
	ini.SetValue(_XOR_("Config"), _XOR_("DropPrefix"), DropPrefix);

	for (int i = 0; i < 5; ++i) {
		char key[32];
		snprintf(key, sizeof(key), _XOR_("DropName%d"), i + 1);
		ini.SetValue(_XOR_("Config"), key, dropNames[i].c_str());
	}

	for (int i = 0; i < 10; ++i) {
		char key[32];
		snprintf(key, sizeof(key), _XOR_("UseItemIndex%d"), i + 1);
		ini.SetLongValue(_XOR_("Config"), key, std::get<0>(useInventoryItems[i]));
		snprintf(key, sizeof(key), _XOR_("UseItemCooldown%d"), i + 1);
		ini.SetLongValue(_XOR_("Config"), key, std::get<1>(useInventoryItems[i]));
	}

	ini.SetLongValue(_XOR_("Config"), _XOR_("DropNoticeOff"), bDropNoticeOff ? 1 : 0);

	//Teleport system.
	ini.SetValue(_XOR_("Config"), _XOR_("TeleportPosition"), TeleportPosition);
	ini.SetLongValue(_XOR_("Config"), _XOR_("TeleportAutoTimer"), dwTeleportAutoTimer);
	ini.SetLongValue(_XOR_("Config"), _XOR_("TeleportSystemOn"), bTeleportSystemOn ? 1 : 0);

	/*
	char beheadKeyStr[2] = { '0', '\0' };
	if (dwBeheadKey >= '0' && dwBeheadKey <= '9')
		beheadKeyStr[0] = (char)dwBeheadKey;
	WritePrivateProfileStringA("Config", "BhButton", beheadKeyStr, filePath.c_str());
	*/

	const char* actionStr = _XOR_("leftclick");
	switch (dwActionAfterFindingNewTarget) {
	case 0: actionStr = _XOR_("nothing"); break;
	case 1: actionStr = _XOR_("leftclick"); break;
	case 2: actionStr = _XOR_("rightclick"); break;
	case 3: actionStr = _XOR_("leftclickShift"); break;
	case 4: actionStr = _XOR_("rightclickShift"); break;
	case 5: actionStr = _XOR_("resetAnimation"); break;
	}
	ini.SetValue(_XOR_("Config"), _XOR_("ActionAfterFindingNewTarget"), actionStr);

	ini.SaveFile(filePath.c_str());
}

void LoadAllSkillsAndBuffs()
{
	std::string filePath;
	if (hackDirectory.empty())
		filePath = _XOR_("C:\\Config.txt"); // Failed
	else
		filePath = std::string(hackDirectory) + _XOR_("\\Config.txt");

	CSimpleIniA ini;
	ini.SetUnicode(false);
	ini.LoadFile(filePath.c_str());

	g_AllSkills.clear();
	g_AllBuffs.clear();
	g_SkillCooldowns.clear();
	g_SkillAnimations.clear();

	// Map job enum to string prefix
	std::unordered_map<int, std::string> JobPrefix = {
		{ PC_KNIGHT, _XOR_("Knight_") },
		{ PC_MAGE,   _XOR_("Magician_") },
		{ PC_ARCHER, _XOR_("Archer_") },
		{ PC_THIEF,  _XOR_("Thief_") }
	};

	// ---- Load Skills ----
	for (auto& jobPair : JobSkillTable) {
		int job = jobPair.first;
		auto& grades = jobPair.second;

		for (auto& gradePair : grades) {
			int grade = gradePair.first;
			auto& skills = gradePair.second;

			for (int skillId : skills) {
				auto range = SkillNameTable.equal_range(skillId);

				for (auto it = range.first; it != range.second; ++it) {
					const std::string& keyName = it->second;

					// Only pick the skill for the current job
					if (keyName.find(JobPrefix[job]) == 0) {
						if (ini.GetLongValue(_XOR_("Skills"), keyName.c_str(), 1)) {
							g_AllSkills[job][grade].push_back(skillId);
							ini.SetLongValue(_XOR_("Skills"), keyName.c_str(), 1);
						}
						else {
							ini.SetLongValue(_XOR_("Skills"), keyName.c_str(), 0);
						}
						break; // stop after finding the right job skill
					}
				}
			}
		}
	}

	// ---- Load Buffs ----
	for (auto& jobPair : JobBuffTable) {
		int job = jobPair.first;
		auto& grades = jobPair.second;

		for (auto& gradePair : grades) {
			int grade = gradePair.first;
			auto& buffs = gradePair.second;

			for (int buffId : buffs) {
				auto range = SkillNameTable.equal_range(buffId);

				for (auto it = range.first; it != range.second; ++it) {
					const std::string& keyName = it->second;

					// Only pick the buff for the current job
					if (keyName.find(JobPrefix[job]) == 0) {
						if (ini.GetLongValue(_XOR_("Buffs"), keyName.c_str(), 1)) {
							g_AllBuffs[job][grade].push_back(buffId);
							ini.SetLongValue(_XOR_("Buffs"), keyName.c_str(), 1);
						}
						else {
							ini.SetLongValue(_XOR_("Buffs"), keyName.c_str(), 0);
						}
						break; // stop after the correct job buff
					}
				}
			}
		}
	}

	// ---- Load Skill Cooldowns ----
	for (auto& jobPair : JobSkillTable) {
		int job = jobPair.first;
		auto& grades = jobPair.second;

		for (auto& gradePair : grades) {
			int grade = gradePair.first;
			auto& skills = gradePair.second;

			for (int skillId : skills) {
				auto range = SkillNameTable.equal_range(skillId);

				for (auto it = range.first; it != range.second; ++it) {
					const std::string& keyName = it->second;

					// Only pick the buff for the current job
					if (keyName.find(JobPrefix[job]) == 0) {
						if (ini.GetLongValue(_XOR_("SkillCooldowns"), keyName.c_str(), 0)) {
							g_SkillCooldowns[job][skillId] = ini.GetLongValue(_XOR_("SkillCooldowns"), keyName.c_str(), 0);
							ini.SetLongValue(_XOR_("SkillCooldowns"), keyName.c_str(), ini.GetLongValue(_XOR_("SkillCooldowns"), keyName.c_str(), 0));
						}
						else {
							ini.SetLongValue(_XOR_("SkillCooldowns"), keyName.c_str(), 0);
						}
					}
					break; // stop after the correct job buff
				}
			}
		}
	}

	// ---- Load Skill Animations ----
	for (auto& jobPair : JobSkillTable) {
		int job = jobPair.first;
		auto& grades = jobPair.second;

		for (auto& gradePair : grades) {
			int grade = gradePair.first;
			auto& skills = gradePair.second;

			for (int skillId : skills) {
				auto range = SkillNameTable.equal_range(skillId);

				for (auto it = range.first; it != range.second; ++it) {
					const std::string& keyName = it->second;

					// Only pick the skill for the current job
					if (keyName.find(JobPrefix[job]) == 0) {
						if (ini.GetLongValue(_XOR_("AnimationCooldowns"), keyName.c_str(), 0)) {
							g_SkillAnimations[job][skillId] = ini.GetLongValue(_XOR_("AnimationCooldowns"), keyName.c_str(), 0);
							ini.SetLongValue(_XOR_("AnimationCooldowns"), keyName.c_str(), ini.GetLongValue(_XOR_("AnimationCooldowns"), keyName.c_str(), 0));
						}
						else {
							ini.SetLongValue(_XOR_("AnimationCooldowns"), keyName.c_str(), 0);
						}
					}
					break; // stop after the correct job skill
				}
			}
		}
	}

	ini.SaveFile(filePath.c_str());
}

const std::vector<int>& GetSkills(int job, int grade) {
	static std::vector<int> empty;
	auto jobIt = g_AllSkills.find(job);
	if (jobIt == g_AllSkills.end()) return empty;
	auto gradeIt = jobIt->second.find(grade);
	if (gradeIt == jobIt->second.end()) return empty;
	return gradeIt->second;
}

const std::vector<int>& GetBuffs(int job, int grade) {
	static std::vector<int> empty;
	auto jobIt = g_AllBuffs.find(job);
	if (jobIt == g_AllBuffs.end()) return empty;
	auto gradeIt = jobIt->second.find(grade);
	if (gradeIt == jobIt->second.end()) return empty;
	return gradeIt->second;
}

int Ret0()
{
	return 0;
}

void ShowDebugConsole()
{
	AllocConsole();
	AttachConsole(GetCurrentProcessId());

	freopen(_XOR_("CONIN$"), "r", stdin);
	freopen(_XOR_("CONOUT$"), "w", stdout);
	freopen(_XOR_("CONOUT$"), "w", stderr);

	char charConsoleName[128];
	sprintf_s(charConsoleName, _XOR_("Debug Console | PID: %08X (%d)"), GetCurrentProcessId(), GetCurrentProcessId());
	SetConsoleTitleA(charConsoleName);
}

void __cdecl AllocateConsoleWindow()
{
	HMODULE ModuleHandleA; // eax
	LoadConfig();
	LoadAllSkillsAndBuffs();

	if (bEnableConsole)
	{
		ModuleHandleA = GetModuleHandleA(_XOR_("Kernel32.dll"));
		HWND GetConsoleWindowHWND = (HWND)GetProcAddress(ModuleHandleA, _XOR_("GetConsoleWindow"));
		OverwriteJump(0xE9, (LPVOID)GetConsoleWindowHWND, (int)Ret0, 5);
		ShowDebugConsole();
		OutputDebugStringFormat(_XOR_("Debug console allocated.\n"));
	}
}

int __cdecl ConvertAsmToFunctionAddress(DWORD* a1)
{
	return (int)a1 + *a1 + 4;
}

DWORD WINAPI SuspendShieldThreads(LPVOID lpThreadParameter) {
	if (isGameTiMo) {
		while (true)
		{
			SuspendAllThreadsOfShield();
			Sleep(1000);
		}
	}
	return TRUE;
}

DWORD WINAPI SuspendEngineProtection(LPVOID lpThreadParameter) {
	while (true)
	{
		EngineProtectionBypass();
		Sleep(1000);
	}
	return TRUE;
}

/*
DWORD WINAPI KeyboardThread(LPVOID lpThreadParameter)
{
	context = interception_create_context();

	if (!context)
	{
		MessageBoxA(0, "Failed to create interception context", "Error", 0);
		return 1;
	}

	interception_set_filter(context,
		interception_is_keyboard,
		INTERCEPTION_FILTER_KEY_DOWN | INTERCEPTION_FILTER_KEY_UP);

	InterceptionDevice device;
	InterceptionStroke stroke;

	while (true)
	{
		device = interception_wait(context);

		if (interception_receive(context, device, &stroke, 1) <= 0)
			continue;

		if (interception_is_keyboard(device))
		{
			keyboardDevice = device;

			InterceptionKeyStroke* key =
				(InterceptionKeyStroke*)&stroke;
		}

		interception_send(context, device, &stroke, 1);
	}

	interception_destroy_context(context);
	return 0;
}
*/

DWORD WINAPI MainThread(LPVOID lpThreadParameter)
{
	DWORD C2S_USE_ITEM_PACKETTYPE_FOUND = 0;
	DWORD UseItemPacketFound = 0;

	AllocateConsoleWindow();

	if (!isInitialized)
	{
		if (isGameTheHyperNetwork) {
			AttackSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x6C55BB));
			PreSkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x430EC4));
			PreSkillFocusShotSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x431BCC));
			SkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4314C7));
			SkillAOESendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4315F0));
			SkillAOE2SendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x43157E));
			SkillBuffPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x431CC9));
			UseOnItemSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x5992DD));
			SendStopMove = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x42D156));
			PickUpSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x6C82BF));
		} else if (isGameCurel) {
			AttackSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x6916A6)); //fixed
			PreSkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x417ABD)); //fixed
			PreSkillFocusShotSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4187B6)); //fixed
			SkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4180B1)); //fixed
			SkillAOESendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4181DA)); //fixed
			SkillAOE2SendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x418168)); //fixed
			SkillBuffPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4188B3)); //fixed
			UseOnItemSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x57984D)); //fixed
			SendStopMove = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x413B9D)); //fixed
			PickUpSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x6943DF)); //fixed
		} else if (isGameOldEngine) {
			AttackSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x640B27)); //fixed
			PreSkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x41458E)); //fixed
			PreSkillFocusShotSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x41549C)); //fixed
			SkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x414CB0)); //fixed
			SkillAOESendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x414F0A)); //fixed
			SkillAOE2SendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x414DFE)); //fixed
			SkillBuffPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4155A0)); //fixed
			UseOnItemSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x54AC7F)); //fixed
			SendStopMove = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x410CE5)); //fixed
			PickUpSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x64338F)); //fixed
		}  else if (isGameTiMo) {
			AttackSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x6DFF8B)); //fixed
			PreSkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4311CC)); //fixed
			PreSkillFocusShotSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x431EE4)); //fixed
			SkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x4317DF)); //fixed 
			SkillAOESendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x431908)); //fixed
			SkillAOE2SendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x431896)); //fixed
			SkillBuffPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x43207E)); //fixed
			UseOnItemSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x5AE58D)); //fixed
			SendStopMove = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x42D276)); //fixed
			PickUpSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)0x6E2CAF)); //fixed
		} else if (isGameBango) {

			// Packet: AttackSendPacketFunc at 0xa985cc (offset 2987)
			DWORD AttackSendPacketFunc = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 E4 F8 81 EC ?? ?? 00 00 83 3D ?? ?? ?? ?? 00 75 07 33 C0 E9 ?? ?? ?? ?? 83 3D ?? ?? ?? ?? 00 0F 84 ?? ?? 00 00 6A 00 A1 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 08 89 44 24 04 ?? ?? 24 04 00 0F 84 EA 00 00 00"),
				2467,  // offset to packet instruction (inst start)
				FALSE // extract packet instruction
			);

			// Packet: PreSkillSendPacketFunc at 0x9c5992 (offset 12545)
			DWORD PreSkillSendPacketFunc = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 E4 F8 81 EC E0 07 00 00 A1 ?? ?? ?? ?? 33 C4 89 84 24 DC 07 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E A1 ?? ?? ?? ?? 83 B8 9C 47 00 00 00 74 05 E9 ?? ?? 00 00 8B 0D ?? ?? ?? ?? 0F B6 91 B9 47 00 00"),
				12546,  // offset to packet instruction (inst start)
				FALSE // extract packet instruction
			);

			// Packet: SkillSendPacketFunc at 0x9c624e (offset 14781)
			DWORD SkillSendPacketFunc = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 E4 F8 81 EC E0 07 00 00 A1 ?? ?? ?? ?? 33 C4 89 84 24 DC 07 00 00 E8 ?? ?? ?? ?? 85 C0 74 17 83 3D ?? ?? ?? ?? 00 74 0E A1 ?? ?? ?? ?? 83 B8 9C 47 00 00 00 74 05 E9 ?? ?? 00 00 8B 0D ?? ?? ?? ?? 0F B6 91 B9 47 00 00"),
				14789,  // offset to packet instruction (inst start)
				FALSE // extract packet instruction
			);

			// Packet: PickUpSendPacketFunc at 0xa991a6 (offset 581)
			DWORD PickUpSendPacketFunc = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 E4 F8 83 EC 70 83 3D ?? ?? ?? ?? 00 0F 84 73 02 00 00 83 3D ?? ?? ?? ?? 09 0F 85 66 02 00 00 A1 ?? ?? ?? ?? 50 E8 ?? ?? ?? ?? 83 C4 04 89 04 24 83 3C 24 00 75 0A B8 01 00 00 00 E9 47 02 00 00 8B 0D ?? ?? ?? ?? 8B 14 24 F3"),
				582,  // offset to packet instruction (inst start)
				FALSE // extract packet instruction
			);

			if(AttackSendPacketFunc)
				AttackSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)AttackSendPacketFunc));
			if(PreSkillSendPacketFunc)
				PreSkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)PreSkillSendPacketFunc));
			if (SkillSendPacketFunc)
				PreSkillFocusShotSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)PreSkillSendPacketFunc));
			if(SkillSendPacketFunc)
				SkillSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)SkillSendPacketFunc));
			if (SkillSendPacketFunc)
				SkillAOESendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)SkillSendPacketFunc));
			if (SkillSendPacketFunc)
				SkillAOE2SendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)SkillSendPacketFunc));
			if (SkillSendPacketFunc)
				SkillBuffPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)SkillSendPacketFunc));
			if(PickUpSendPacketFunc)
				PickUpSendPacket = reinterpret_cast<SendPacket_t>(ConvertAsmToFunctionAddress((DWORD*)PickUpSendPacketFunc));
			
			UseOnItemSendPacket = 0;
			SendStopMove = 0; //find it.

			C2S_USE_ITEM_PACKETTYPE_FOUND = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 38 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 4D D8 68 ?? ?? ?? ?? 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 08 85 C0 0F 85 BE 00 00 00 8B 4D D8 8B 91 A4 01 00 00 8B 42 18 50 68 ?? ?? ?? ?? 6A ?? E8 ?? ?? ?? ?? 83 C4 0C"),
				63,
				FALSE
			);

#ifdef DEBUGMODE
			Log(false, _XOR_("AttackSendPacket: [%X]\n"), AttackSendPacket);
			Log(false, _XOR_("PreSkillSendPacket: [%X]\n"), PreSkillSendPacket);
			Log(false, _XOR_("SkillSendPacket: [%X]\n"), SkillSendPacket);
			Log(false, _XOR_("PickUpSendPacket: [%X]\n"), PickUpSendPacket);
			Log(false, _XOR_("C2S_USE_ITEM: [%X]\n"), C2S_USE_ITEM_PACKETTYPE_FOUND);
#endif

			if (C2S_USE_ITEM_PACKETTYPE_FOUND) {
				C2S_USE_ITEM_PACKETTYPE = *(BYTE*)C2S_USE_ITEM_PACKETTYPE_FOUND;
#ifdef DEBUGMODE
				//Log(true, "Detected C2S_USE_ITEM = %X\n", C2S_USE_ITEM_PACKETTYPE);
				OutputDebugStringFormat(_XOR_("C2S_USE_ITEM: [%X]\n"), C2S_USE_ITEM_PACKETTYPE);
#endif
			}

			UseItemPacketFound = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 38 A1 ?? ?? ?? ?? 33 C5 89 45 FC 89 4D D8 68 ?? ?? ?? ?? 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 08 85 C0 0F 85 BE 00 00 00 8B 4D D8 8B 91 A4 01 00 00 8B 42 18 50 68 ?? ?? ?? ?? 6A ?? E8 ?? ?? ?? ?? 83 C4 0C"),
				65,
				FALSE
			);
			if (UseItemPacketFound) {
				signed int RelativeOffsetToUseItemPacket = *(signed int*)UseItemPacketFound;
				DWORD FinalUseItemPacketAddress = UseItemPacketFound + RelativeOffsetToUseItemPacket + 4; //4 instead of 5 because I skip the 0xE9 offset.

#ifdef DEBUGMODE
				Log(false, _XOR_("UseItemPacket: [%X]\n"), FinalUseItemPacketAddress);
#endif
				UseItemPacket = (void(__cdecl*)(char packetType, const char* packetSelectors, ...))FinalUseItemPacketAddress;
			}
		}

		if (!C2S_USE_ITEM_PACKETTYPE_FOUND) {
			C2S_USE_ITEM_PACKETTYPE_FOUND = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 2C 89 4D D4 68 ?? ?? ?? ?? 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 08 85 C0 0F 85 8D 00 00 00 8B 4D D4 8B 91 BC 01 00 00 8B 42 1C 50 68 ?? ?? ?? ?? 6A ?? E8 ?? ?? ?? ?? 83 C4 0C"),
				53,
				FALSE
			);

			//Old Engine
			if (!C2S_USE_ITEM_PACKETTYPE_FOUND) {
				C2S_USE_ITEM_PACKETTYPE_FOUND = FindPattern(
					BaseAddressStart,
					BaseAddressEnd,
					_XOR_("55 8B EC 83 EC ?? 89 4D D4 68 ?? ?? ?? ?? 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 08 85 C0 0F 85 8A 00 00 00 8B 4D D4 8B 91 ?? ?? 00 00 8B 42 1C 50 68 ?? ?? ?? ?? 6A 40 E8 ?? ?? ?? ?? 83 C4 0C"),
					53,
					FALSE
				);
			}

			if (C2S_USE_ITEM_PACKETTYPE_FOUND) {
				C2S_USE_ITEM_PACKETTYPE = *(BYTE*)C2S_USE_ITEM_PACKETTYPE_FOUND;
#ifdef DEBUGMODE
				//Log(true, _XOR_("Detected C2S_USE_ITEM = %X\n"), C2S_USE_ITEM_PACKETTYPE);
				OutputDebugStringFormat(_XOR_("C2S_USE_ITEM: [%X]\n"), C2S_USE_ITEM_PACKETTYPE);
#endif
			}
#ifdef DEBUGMODE
			Log(true, _XOR_("C2S_USE_ITEM: [%X]\n"), C2S_USE_ITEM_PACKETTYPE_FOUND);
			OutputDebugStringFormat(_XOR_("C2S_USE_ITEM: [%X]\n"), C2S_USE_ITEM_PACKETTYPE_FOUND);
#endif
		}

		if (!UseItemPacketFound) {
			UseItemPacketFound = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 83 EC 2C 89 4D D4 68 ?? ?? ?? ?? 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 08 85 C0 0F 85 8D 00 00 00 8B 4D D4 8B 91 BC 01 00 00 8B 42 1C 50 68 ?? ?? ?? ?? 6A ?? E8 ?? ?? ?? ?? 83 C4 0C"),
				55,
				FALSE
			);

			//Old Engine
			if (!UseItemPacketFound) {
				UseItemPacketFound = FindPattern(
					BaseAddressStart,
					BaseAddressEnd,
					_XOR_("55 8B EC 83 EC ?? 89 4D D4 68 ?? ?? ?? ?? 8B 45 08 50 E8 ?? ?? ?? ?? 83 C4 08 85 C0 0F 85 8A 00 00 00 8B 4D D4 8B 91 ?? ?? 00 00 8B 42 1C 50 68 ?? ?? ?? ?? 6A 40 E8 ?? ?? ?? ?? 83 C4 0C"),
					55,
					FALSE
				);
			}

			if (UseItemPacketFound) {
				signed int RelativeOffsetToUseItemPacket = *(signed int*)UseItemPacketFound;
				DWORD FinalUseItemPacketAddress = UseItemPacketFound + RelativeOffsetToUseItemPacket + 4; //4 instead of 5 because I skip the 0xE9 offset.

#ifdef DEBUGMODE
				Log(true, _XOR_("UseItemPacket: [%X]\n"), FinalUseItemPacketAddress);
				OutputDebugStringFormat(_XOR_("UseItemPacket: [%X]\n"), FinalUseItemPacketAddress);
#endif
				UseItemPacket = (void(__cdecl*)(char packetType, const char* packetSelectors, ...))FinalUseItemPacketAddress;
			}
		}

		//Bypass Chat Protection.
		void(__cdecl * KGameSysAddChattingMessage)(char a1, char* Source, int a3);
		KGameSysAddChattingMessage = (void(__cdecl*)(char, char*, int))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 17 8B 45 10 50 8B 4D 0C 51 8A 55 08 52 8B 0D ?? ?? ?? ??"),
			0,
			FALSE
		);
		bool TiMoHookedChat = false;
		if (!KGameSysAddChattingMessage) {
			KGameSysAddChattingMessage = (void(__cdecl*)(char, char*, int))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC CC CC 74 17 8B 45 10 50 8B 4D 0C 51 8A 55 08 52 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 5D C3"),
				0,
				FALSE
			);
			if (KGameSysAddChattingMessage)
				TiMoHookedChat = true;
		}

		if (TiMoHookedChat) {
			DWORD FindKGameSysAddChattingMessageHookedAddress = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC CC CC 74 17 8B 45 10 50 8B 4D 0C 51 8A 55 08 52 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 5D C3"),
				0,
				FALSE
			);
			if (FindKGameSysAddChattingMessageHookedAddress) {
				signed int RelativeOffsetAddress = *(signed int*)(FindKGameSysAddChattingMessageHookedAddress + 1);
				DWORD FullHookedAddChattingMessageFunctionAddress = FindKGameSysAddChattingMessageHookedAddress + RelativeOffsetAddress + 4; //4 instead of 5 because I skip the 0xE9 offset.
				if (FullHookedAddChattingMessageFunctionAddress) {
					MemMove((LPVOID)(FindKGameSysAddChattingMessageHookedAddress), (LPVOID)_XOR_("\x55\x8B\xEC\x83\x3D\x08\xF9\x9E\x00\x00"), 10);

					DWORD FindKGameSysAddChattingMessageDeepHookedAddress = FindPattern(
						BaseAddressStart,
						BaseAddressEnd,
						_XOR_("E9 ?? ?? ?? ?? CC CC CC CC C7 45 FC 00 00 00 00 C7 45 F8 00 00 00 00 EB 09 8B 45 F8 83 C0 01 89 45 F8 83 7D F8 08 0F 8D 54 01 00 00"),
						0,
						FALSE
					);

					int attempts = 20;
					while (!FindKGameSysAddChattingMessageDeepHookedAddress && attempts-- > 0)
						FindKGameSysAddChattingMessageDeepHookedAddress = FindPattern(
							BaseAddressStart,
							BaseAddressEnd,
							_XOR_("E9 ?? ?? ?? ?? CC CC CC CC C7 45 FC 00 00 00 00 C7 45 F8 00 00 00 00 EB 09 8B 45 F8 83 C0 01 89 45 F8 83 7D F8 08 0F 8D 54 01 00 00"),
							0,
							FALSE
						);

					if (FindKGameSysAddChattingMessageDeepHookedAddress)
						MemMove((LPVOID)(FindKGameSysAddChattingMessageDeepHookedAddress), (LPVOID)_XOR_("\x55\x8B\xEC\x81\xEC\xB4\x01\x00\x00"), 9);
				}
			}
		}
		
		//Bypass Info Message Protection.
		void(__cdecl* KGameSysInfoMessage)(char a1, char* Source, int a3);
		KGameSysInfoMessage = (void(__cdecl*)(char, char*, int))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 51 83 7D 10 64 75 24 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 0C 8B 45 08 50 8B 4D FC"),
			0,
			FALSE
		);
		bool TiMoHookedInfoMessage = false;
		if (!KGameSysInfoMessage) {
			KGameSysInfoMessage = (void(__cdecl*)(char, char*, int))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC 75 24 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 0C 8B 45 08 50 8B 4D FC"),
				0,
				FALSE
			);
			if (KGameSysInfoMessage)
				TiMoHookedInfoMessage = true;
		}

		if (TiMoHookedInfoMessage) {
			DWORD FindKGameSysAddInfoMessageHookedAddress = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC 75 24 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 0C 8B 45 08 50 8B 4D FC"),
				0,
				FALSE
			);
			if (FindKGameSysAddInfoMessageHookedAddress) {
				signed int RelativeOffsetAddress = *(signed int*)(FindKGameSysAddInfoMessageHookedAddress + 1);
				DWORD FullHookedInfoMessageFunctionAddress = FindKGameSysAddInfoMessageHookedAddress + RelativeOffsetAddress + 4; //4 instead of 5 because I skip the 0xE9 offset.
				if (FullHookedInfoMessageFunctionAddress) {
					MemMove((LPVOID)(FindKGameSysAddInfoMessageHookedAddress), (LPVOID)_XOR_("\x55\x8B\xEC\x51\x83\x7D\x10\x64"), 8);
				}
			}
		}

		isInitialized = TRUE;
		//CreateThread(0, 0, CheckHardwareId, 0, 0, 0);
		//CreateThread(0, 0, CheckHooks, 0, 0, 0);

		std::thread([=]() {
			CheckHardwareId(NULL);
		}).detach();

		std::thread([=]() {
			CheckHooks(NULL);
		}).detach();

	}

	OutputDebugString(_XOR_("PROXYDLL: MainThread called.\r\n"));
	return 0;
}

DWORD WINAPI CheckHooks(LPVOID lpParam) {
	while(true) {
		//Bypass Chat Protection.
		void(__cdecl * KGameSysAddChattingMessage)(char a1, char* Source, int a3);
		KGameSysAddChattingMessage = (void(__cdecl*)(char, char*, int))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 83 3D ?? ?? ?? ?? 00 74 17 8B 45 10 50 8B 4D 0C 51 8A 55 08 52 8B 0D ?? ?? ?? ??"),
			0,
			FALSE
		);
		bool TiMoHookedChat = false;
		if (!KGameSysAddChattingMessage) {
			KGameSysAddChattingMessage = (void(__cdecl*)(char, char*, int))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC CC CC 74 17 8B 45 10 50 8B 4D 0C 51 8A 55 08 52 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 5D C3"),
				0,
				FALSE
			);
			if (KGameSysAddChattingMessage)
				TiMoHookedChat = true;
		}

		if (TiMoHookedChat) {
			DWORD FindKGameSysAddChattingMessageHookedAddress = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC CC CC 74 17 8B 45 10 50 8B 4D 0C 51 8A 55 08 52 8B 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 5D C3"),
				0,
				FALSE
			);
			if (FindKGameSysAddChattingMessageHookedAddress) {
				signed int RelativeOffsetAddress = *(signed int*)(FindKGameSysAddChattingMessageHookedAddress + 1);
				DWORD FullHookedAddChattingMessageFunctionAddress = FindKGameSysAddChattingMessageHookedAddress + RelativeOffsetAddress + 4; //4 instead of 5 because I skip the 0xE9 offset.
				if (FullHookedAddChattingMessageFunctionAddress) {
					MemMove((LPVOID)(FindKGameSysAddChattingMessageHookedAddress), (LPVOID)_XOR_("\x55\x8B\xEC\x83\x3D\x08\xF9\x9E\x00\x00"), 10);

					DWORD FindKGameSysAddChattingMessageDeepHookedAddress = FindPattern(
						BaseAddressStart,
						BaseAddressEnd,
						_XOR_("E9 ?? ?? ?? ?? CC CC CC CC C7 45 FC 00 00 00 00 C7 45 F8 00 00 00 00 EB 09 8B 45 F8 83 C0 01 89 45 F8 83 7D F8 08 0F 8D 54 01 00 00"),
						0,
						FALSE
					);

					int attempts = 20;
					while (!FindKGameSysAddChattingMessageDeepHookedAddress && attempts-- > 0)
						FindKGameSysAddChattingMessageDeepHookedAddress = FindPattern(
							BaseAddressStart,
							BaseAddressEnd,
							_XOR_("E9 ?? ?? ?? ?? CC CC CC CC C7 45 FC 00 00 00 00 C7 45 F8 00 00 00 00 EB 09 8B 45 F8 83 C0 01 89 45 F8 83 7D F8 08 0F 8D 54 01 00 00"),
							0,
							FALSE
						);

					if (FindKGameSysAddChattingMessageDeepHookedAddress)
						MemMove((LPVOID)(FindKGameSysAddChattingMessageDeepHookedAddress), (LPVOID)_XOR_("\x55\x8B\xEC\x81\xEC\xB4\x01\x00\x00"), 9);
				}
			}
		}

		//Bypass Info Message Protection.
		void(__cdecl * KGameSysInfoMessage)(char a1, char* Source, int a3);
		KGameSysInfoMessage = (void(__cdecl*)(char, char*, int))FindPattern(
			BaseAddressStart,
			BaseAddressEnd,
			_XOR_("55 8B EC 51 83 7D 10 64 75 24 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 0C 8B 45 08 50 8B 4D FC"),
			0,
			FALSE
		);
		bool TiMoHookedInfoMessage = false;
		if (!KGameSysInfoMessage) {
			KGameSysInfoMessage = (void(__cdecl*)(char, char*, int))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC 75 24 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 0C 8B 45 08 50 8B 4D FC"),
				0,
				FALSE
			);
			if (KGameSysInfoMessage)
				TiMoHookedInfoMessage = true;
		}

		if (TiMoHookedInfoMessage) {
			DWORD FindKGameSysAddInfoMessageHookedAddress = FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("E9 ?? ?? ?? ?? CC CC CC 75 24 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 89 45 FC 83 7D FC 00 74 0C 8B 45 08 50 8B 4D FC"),
				0,
				FALSE
			);
			if (FindKGameSysAddInfoMessageHookedAddress) {
				signed int RelativeOffsetAddress = *(signed int*)(FindKGameSysAddInfoMessageHookedAddress + 1);
				DWORD FullHookedInfoMessageFunctionAddress = FindKGameSysAddInfoMessageHookedAddress + RelativeOffsetAddress + 4; //4 instead of 5 because I skip the 0xE9 offset.
				if (FullHookedInfoMessageFunctionAddress) {
					MemMove((LPVOID)(FindKGameSysAddInfoMessageHookedAddress), (LPVOID)_XOR_("\x55\x8B\xEC\x51\x83\x7D\x10\x64"), 8);
				}
			}
		}

		if (isGameTheHyperNetwork) {
			int(__thiscall * CMyD3DApplication__MsgProc)(char thisPtr, HWND hWnd, unsigned int msg, unsigned int wParam, int lParam);
			CMyD3DApplication__MsgProc = (int(__thiscall*)(char, HWND, unsigned int, unsigned int, int))FindPattern(
				BaseAddressStart,
				BaseAddressEnd,
				_XOR_("55 8B EC 81 EC E8 07 00 00 A1 ?? ?? ?? ?? 33 C5 89 45 EC 89 8D 80 F9 FF FF"),
				0,
				FALSE
			);
			int HookedMsgProc = false;
			if (!CMyD3DApplication__MsgProc) {
				CMyD3DApplication__MsgProc = (int(__thiscall*)(char, HWND, unsigned int, unsigned int, int))FindPattern(
					BaseAddressStart,
					BaseAddressEnd,
					_XOR_("E9 ?? ?? ?? ?? CC CC CC CC A1 ?? ?? ?? ?? 33 C5 89 45 EC 89 8D 80 F9 FF FF"),
					0,
					FALSE
				);
				if (CMyD3DApplication__MsgProc)
					HookedMsgProc = true;
			}

			if (HookedMsgProc && CMyD3DApplication__MsgProc) {
				MemMove((LPVOID)(CMyD3DApplication__MsgProc), (LPVOID)_XOR_("\x55\x8B\xEC\x81\xEC\xE8\x07\x00\x00"), 9);
			}
		}
		Sleep(1000);
	}
}

BOOL SnapShotModules(DWORD dwPID)
{
	BOOL           bRet = TRUE;

	// Get all modules for this process:
	std::vector<HMODULE> hModules;
	const HMODULE hSelf = GetModuleHandleA(NULL);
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
	LPCSTR MyProcessFileName = PathFindFileName(myProcessFilePath);
	for (auto hModule : hModules) {
		if (hModule == hSelf)
			continue;

		GetModuleInformation(GetCurrentProcess(), hModule, &modinfo, sizeof(modinfo));
		GetModuleBaseName(GetCurrentProcess(), hModule, moduleName, sizeof(moduleName) / sizeof(char));
		GetModuleFileName(hModule, moduleFileName, sizeof(moduleFileName) / sizeof(char));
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
		hDll = LoadLibraryW(CharToWString(iat_module_info->DllFileName).c_str());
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

// The exception filter function:
LONG WINAPI ExpFilter(EXCEPTION_POINTERS* pExp, DWORD dwExpCode)
{
	StackWalker sw;
	sw.ShowCallstack(GetCurrentThread(), pExp->ContextRecord);
	return EXCEPTION_EXECUTE_HANDLER;
}


unsigned long Get_Import_Address(const char* DLL, const char* Library, const char* Import, int ordinal)
{
	HMODULE mhLoadedDLL = NULL;
	do
	{
		if (!DLL) {
			//mhLoadedDLL = GetPeb(GetCurrentProcess());

			PEB* peb;
			peb = (PEB*)__readfsdword(0x30);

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

	//__try {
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
						//Log(true, "Failed to get Modules\n");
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

					//Log(true, "Highest Imported DLL = %X %s\n", max_it->ImageBase, max_it->DllName);
				}

				//now we do more, retrieve the Page where IAT in
				DWORD ptrIATEnd = NULL;
				DWORD ptrIAT = SearchIAT(mhLoadedDLL, ModuleSize, NtHeader->OptionalHeader.ImageBase, dwMaxIATImageSize, &ptrIATEnd);
				//Log(false, "Rebuilding IAT,Found IAT in page %X, IAT End %X\n", ptrIAT, ptrIATEnd);
				if (listOfIATImports.size() == 0)
					FixImport((DWORD)GetCurrentProcess(), ptrIAT, ptrIATEnd, ModuleSize);
				if (listOfIATImports.size() > 0) {
					auto match = std::find_if(listOfIATImports.cbegin(), listOfIATImports.cend(), [Library, Import](const IAT_Import_Information& s) {
						return _strcmpi(s.IATModuleName, Library) == 0 && _strcmpi(s.IATFunctionName, Import) == 0;
					});
					if (match != listOfIATImports.cend()) {
						Log(false, _XOR_("Found IAT = %X, %s %s\n"), match->IATAddress, match->IATModuleName, match->IATFunctionName);
						return match->IATAddress;
					}

					std::list<IAT_Import_Information>::iterator i;
					for (i = listOfIATImports.begin();
						i != listOfIATImports.end();
						i++)
					{
						Log(false, _XOR_("Module: %s Import: %s Address: %X\n"), i->IATModuleName, i->IATFunctionName, i->IATAddress);
					}
				}
				else {
					Log(false, _XOR_("Couldn't find module %s, import %s\n"), Library, Import);
					return 0;
				}
			}
		}
	//}
	//__except (ExpFilter(GetExceptionInformation(), GetExceptionCode())) {
	//	Log(true, _XOR_("Exception hit parsing imports\n"));
	//}
	return 0;
}

void GetBaseAddresses() {
	PEB* peb;
	peb = (PEB*)__readfsdword(0x30);
	print_PE_section_info((HMODULE)peb->ImageBaseAddress);

	//For Threads
	HMODULE g_hThisModule = GetModuleHandleW(NULL); // replace if needed

	MODULEINFO mi{};
	GetModuleInformation(GetCurrentProcess(), g_hThisModule, &mi, sizeof(mi));

	KalBotModuleStart = (uintptr_t)mi.lpBaseOfDll;
	KalBotModuleEnd = KalBotModuleStart + mi.SizeOfImage;
}

void BypassXtrap()
{
	unsigned char* v0;

	IAT_TO_IMPORT[_XOR_("CreateWindowExA")] = FALSE;
	IAT_TO_IMPORT[_XOR_("SendMessageA")] = FALSE;
	IAT_TO_IMPORT[_XOR_("recv")] = FALSE;
	IAT_TO_IMPORT[_XOR_("send")] = FALSE;
	IAT_TO_IMPORT[_XOR_("exit")] = FALSE;
	IAT_TO_IMPORT[_XOR_("ExitProcess")] = FALSE;
	IAT_TO_IMPORT[_XOR_("LoadLibraryW")] = FALSE;
	IAT_TO_IMPORT[_XOR_("LoadLibraryA")] = FALSE;
	IAT_TO_IMPORT[_XOR_("GetLastError")] = FALSE;
	IAT_TO_IMPORT[_XOR_("BT_InstallSehFilter")] = FALSE;

	/*
		XTrap Loader
		patch out the call completely. found At WinMain

		Call INIGetString    PUSH 0,LEA EDX, [EBP-110h],PUSH EDX,  CALL,  [ADD ESP, 8]
		[FF 15 0C 42 7F 00] [6A 00] 8D 95 F0 FE FF FF [52] E8 F0 D3 00 00 [83 C4 08]
									8D 95 F0 FE FF FF [52] E8 F0 D3 00 00 [83 C4 08]
		XX XX XX XX XX XX   XX XX  XX XX XX XX XX XX  XX  XX ?? ?? ?? ??  XX XX XX
							[90 90][90 90 90 90 90 90][90] 90 90 90 90 90 [90 90 90]
							Patch at Offset 6
	*/

	char XTrapLoaderAOB[23] = { 0xFF, 0x15, 0x0C, 0x42, 0x7F, 0x00, 0x6A, 0x00, 0x8D, 0x95, 0xF0, 0xFE, 0xFF, 0xFF ,0x52, 0xE8, 0xF0, 0xD3, 0x00, 0x00, 0x83, 0xC4, 0x08 };
	DWORD GetPrivateProfileStringImportAddress = Get_Import_Address(NULL, _XOR_("KERNEL32.dll"), _XOR_("GetPrivateProfileStringA"));
	if (GetPrivateProfileStringImportAddress == 0) {
		Log(true, _XOR_("Failed to get Kernel32.GetPrivateProfileStringA, XTrap Bypass won't work!\n"));
	}
	memcpy(&XTrapLoaderAOB[2], static_cast<void*>(&GetPrivateProfileStringImportAddress), 4);
	v0 = (unsigned char*)PointerFindPattern((DWORD)BaseAddressStart, BaseAddressEnd, (PBYTE)XTrapLoaderAOB, _XOR_("xxxxxxxxxxxxxxxx????xxx"), 6, false);

	if (v0) {
		DWORD flOldProtect; // [esp+4h] [ebp-4h]
		VirtualProtect((void*)(v0), 17, 0x40u, &flOldProtect);
		memcpy((LPVOID)v0, (LPVOID)_XOR_("\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90"), 17);
		VirtualProtect((void*)(v0), 17, flOldProtect, 0);
#ifdef DEBUGMODE
		Log(true, _XOR_("Stripping out XTrap Loader\n"));
#endif
	}

	/*
	XTrap Initializator for checking if Xtrap is loaded and running
	patch out the call completely. found At CreateWindowExA @ "D3DWindow"

	Call CreateWindowExAPI  MOV ECX, [EBP+108]  MOV [ECX+0E0h], EAX     CALL
	[FF 15 AC B4 84 00]     [8B 8D F8 FE FF FF] [89 81 E0 00 00 00] [E8 BB A9 36 00]
		XX XX XX XX XX XX       XX XX XX XX XX XX   XX XX XX XX XX XX   XX ?? ?? ?? ??
																	[90 90 90 90 90]
																	Patch at Offset 18
	*/

	char XTrapInitializtorAOB[23] = { 0xFF, 0x15, 0xAC, 0xB4, 0x84, 0x00, 0x8B, 0x8D, 0xF8, 0xFE, 0xFF, 0xFF, 0x89, 0x81, 0xE0, 0x00, 0x00, 0x00, 0xE8, 0xBB, 0xA9, 0x36, 0x00 };
	DWORD CreateWindowExAImportAddress = Get_Import_Address(NULL, _XOR_("USER32.dll"), _XOR_("CreateWindowExA"));
	if (CreateWindowExAImportAddress == 0)
		Log(true, _XOR_("Failed to get USER32.CreateWindowExA, XTrap Bypass won't work!\n"));
	memcpy(&XTrapInitializtorAOB[2], static_cast<void*>(&CreateWindowExAImportAddress), 4);
	v0 = (unsigned char*)PointerFindPattern((DWORD)BaseAddressStart, BaseAddressEnd, (PBYTE)XTrapInitializtorAOB, _XOR_("xxxxxxxxxxxxxxxxxxx????"), 18, false);

	if (v0) {
		DWORD flOldProtect; // [esp+4h] [ebp-4h]
		VirtualProtect((void*)(v0), 5, 0x40u, &flOldProtect);
		memcpy((LPVOID)v0, (LPVOID)_XOR_("\x90\x90\x90\x90\x90"), 5);
		VirtualProtect((void*)(v0), 5, flOldProtect, 0);
#ifdef DEBUGMODE
		Log(true, _XOR_("Stripping out XTrap Initializator\n"));
#endif
	}

	/*
	XTrap Thread for checking if Xtrap is loaded and running
	patch out the call completely. found At CreateWindowExA @ "D3DWindow"

	CALL SendMessageA         JMP         PUSH 0 CALL XTrapThread [ADD ESP, 4]
	[FF 15 54 44 7F 00] [E9 92 FE FF FF] [6A 00] [E8 AB 10 00 00] [83 C4 04]
	XX XX XX XX XX XX   XX ?? ?? ?? ??   XX XX   XX ?? ?? ?? ??   XX XX XX
											[90 90] [90 90 90 90 90] [90 90 90]
											Patch at Offset 11
	*/

	char XTrapThreadAOB[23] = { 0xFF, 0x15, 0x54, 0x44, 0x7F, 0x00, 0xE9, 0x92, 0xFE, 0xFF, 0xFF, 0x6A, 0x00, 0xE8, 0xAB, 0x10, 0x00, 0x00, 0x83, 0xC4, 0x04 };
	DWORD SendMessageAImportAddress = Get_Import_Address(NULL, _XOR_("USER32.dll"), _XOR_("SendMessageA"));
	if (SendMessageAImportAddress == 0)
		Log(true, _XOR_("Failed to get USER32.SendMessageA, XTrap Bypass won't work!\n"));
	memcpy(&XTrapThreadAOB[2], static_cast<void*>(&SendMessageAImportAddress), 4);
	v0 = (unsigned char*)PointerFindPattern((DWORD)BaseAddressStart, BaseAddressEnd, (PBYTE)XTrapThreadAOB, _XOR_("xxxxxxx????xxx????xxx"), 11, false);

	if (v0) {
		DWORD flOldProtect; // [esp+4h] [ebp-4h]
		VirtualProtect((void*)(v0), 10, 0x40u, &flOldProtect);
		memcpy((LPVOID)v0, (LPVOID)_XOR_("\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90"), 10);
		VirtualProtect((void*)(v0), 10, flOldProtect, 0);
#ifdef DEBUGMODE
		Log(true, _XOR_("Stripping out XTrap Thread\n"));
#endif
	}

	OutputDebugString(_XOR_("PROXYDLL: Xtrap Off.\r\n"));
}

bool RenameFileInSyswow64(const char* oldPath, const char* newPath)
{
	// Optional: disable WoW64 redirection for this thread
	PVOID oldValue = nullptr;
	Wow64DisableWow64FsRedirection(&oldValue);

	BOOL ok = MoveFileExA(
		oldPath,
		newPath,
		MOVEFILE_REPLACE_EXISTING |
		MOVEFILE_COPY_ALLOWED
	);

	DWORD err = GetLastError();

	Wow64RevertWow64FsRedirection(oldValue);

	if (ok)
		return true;

	char sysMsg[512] = { 0 };

	FormatMessageA(
		FORMAT_MESSAGE_FROM_SYSTEM |
		FORMAT_MESSAGE_IGNORE_INSERTS,
		NULL,
		err,
		0,
		sysMsg,
		sizeof(sysMsg),
		NULL
	);

	char out[1024];

	sprintf_s(
		out,
		_XOR_("[RenameFileInSyswow64] failed \n Old: %s \n New: %s\n Error: %lu\n Message: %s\n"),
		oldPath,
		newPath,
		err,
		sysMsg
	);

	OutputDebugStringA(out);

	return false;
}

BOOL RemoveInjectedImport(DWORD dwProcessId, LPCSTR szDllNameToRemove)
{
	if (dwProcessId == 0 || szDllNameToRemove == NULL)
		return FALSE;

	HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, dwProcessId);
	if (NULL == hProcess)
		return FALSE;

	// --- Get process PEB and base address (same as before) ---
	NtQueryInformationProcessPtr My_NtQueryInformationProcess = (NtQueryInformationProcessPtr)GetProcAddress(GetModuleHandleA(_XOR_("ntdll.dll")), _XOR_("NtQueryInformationProcess"));
	if (!My_NtQueryInformationProcess) {
		CloseHandle(hProcess);
		return FALSE;
	}

	PEB _PEBStruct = {};
	SIZE_T dwRetSize = 0;
	PROCESS_BASIC_INFORMATION BasicInfo = {};
	if (My_NtQueryInformationProcess(hProcess, ProcessBasicInformation, &BasicInfo, sizeof(BasicInfo), &dwRetSize) < 0) {
		CloseHandle(hProcess);
		return FALSE;
	}

	if (!ReadProcessMemory(hProcess, BasicInfo.PebBaseAddress, &_PEBStruct, sizeof(PEB), &dwRetSize) || dwRetSize != sizeof(PEB)) {
		CloseHandle(hProcess);
		return FALSE;
	}

	LPVOID lpBaseAddress = (LPVOID)_PEBStruct.ImageBaseAddress;

	// --- Read PE headers ---
	BYTE lpBuffer[4096];
	if (!ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, 4096, &dwRetSize) || dwRetSize != 4096)
	{
		CloseHandle(hProcess);
		return FALSE;
	}

	PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)lpBuffer;
	PIMAGE_NT_HEADERS pNTHeader = (PIMAGE_NT_HEADERS)((ULONG_PTR)DosHeader + DosHeader->e_lfanew);
	PIMAGE_DATA_DIRECTORY pDataDir = &pNTHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

	DWORD dwDirSize = pDataDir->Size;
	if (dwDirSize == 0) {
		CloseHandle(hProcess);
		return FALSE;
	}

	LPVOID pImportDescVA = (LPVOID)((LONG_PTR)lpBaseAddress + pDataDir->VirtualAddress);

	// --- Read the current import descriptors ---
	BYTE* lpDescriptors = new BYTE[dwDirSize];
	if (!ReadProcessMemory(hProcess, pImportDescVA, lpDescriptors, dwDirSize, &dwRetSize) || dwRetSize != dwDirSize) {
		delete[] lpDescriptors;
		CloseHandle(hProcess);
		return FALSE;
	}

	int descCount = dwDirSize / sizeof(IMAGE_IMPORT_DESCRIPTOR);
	PIMAGE_IMPORT_DESCRIPTOR pDesc = (PIMAGE_IMPORT_DESCRIPTOR)lpDescriptors;
	int removeIndex = -1;

	// --- Find the descriptor with the matching DLL name ---
	for (int i = 0; i < descCount; i++, pDesc++)
	{
		if (pDesc->FirstThunk == 0)  // end of table
			break;

		char szName[256] = {};
		LPVOID pNameAddr = (LPVOID)((LONG_PTR)lpBaseAddress + pDesc->Name);
		if (ReadProcessMemory(hProcess, pNameAddr, szName, sizeof(szName) - 1, &dwRetSize))
		{
			if (Real_stricmp(szName, szDllNameToRemove) == 0)
			{
#ifdef DEBUGMODE
				OutputDebugStringFormat(_XOR_("Found import descriptor for %s at index %d\n"), szName, i);
#endif
				removeIndex = i;
				break;
			}
		}
	}

	if (removeIndex == -1) {
		delete[] lpDescriptors;
		CloseHandle(hProcess);
		return FALSE;   // not found
	}

	// --- Remove the descriptor by shifting the rest left ---
	DWORD dwNewSize = dwDirSize - sizeof(IMAGE_IMPORT_DESCRIPTOR);
	BYTE* lpNewDescriptors = new BYTE[dwNewSize];

	// Copy descriptors before the removal point
	memcpy(lpNewDescriptors, lpDescriptors, removeIndex * sizeof(IMAGE_IMPORT_DESCRIPTOR));

	// Copy descriptors after the removal point (including the null terminator)
	memcpy(lpNewDescriptors + removeIndex * sizeof(IMAGE_IMPORT_DESCRIPTOR),
		lpDescriptors + (removeIndex + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR),
		dwNewSize - removeIndex * sizeof(IMAGE_IMPORT_DESCRIPTOR));

	// --- Write the new (shorter) descriptor table back to the original location ---
	DWORD dwOldProtect = 0;
	VirtualProtectEx(hProcess, pImportDescVA, dwDirSize, PAGE_READWRITE, &dwOldProtect);
	WriteProcessMemory(hProcess, pImportDescVA, lpNewDescriptors, dwNewSize, &dwRetSize);
	VirtualProtectEx(hProcess, pImportDescVA, dwDirSize, dwOldProtect, &dwOldProtect);

	// --- Update the data directory size ---
	IMAGE_DATA_DIRECTORY newDataDir = *pDataDir;
	newDataDir.Size = dwNewSize;

	DWORD dwOffset = (BYTE*)pNTHeader - lpBuffer +
		offsetof(IMAGE_NT_HEADERS, OptionalHeader) +
		offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) +
		sizeof(IMAGE_DATA_DIRECTORY) * IMAGE_DIRECTORY_ENTRY_IMPORT;

	LPVOID pDirAddr = (LPVOID)((LONG_PTR)lpBaseAddress + dwOffset);
	VirtualProtectEx(hProcess, pDirAddr, sizeof(IMAGE_DATA_DIRECTORY), PAGE_READWRITE, &dwOldProtect);
	WriteProcessMemory(hProcess, pDirAddr, &newDataDir, sizeof(IMAGE_DATA_DIRECTORY), &dwRetSize);
	VirtualProtectEx(hProcess, pDirAddr, sizeof(IMAGE_DATA_DIRECTORY), dwOldProtect, &dwOldProtect);

	// (Optional) Free the allocated thunk/DLL name memory in the target process.
	// You would need to know the exact address that was allocated by VirtualAllocEx
	// in the original injection code. If you saved that address (lpNewImport), you can call:
	// VirtualFreeEx(hProcess, lpNewImport, 0, MEM_RELEASE);

	delete[] lpDescriptors;
	delete[] lpNewDescriptors;
	CloseHandle(hProcess);

	return TRUE;
}

void InitInstance(HANDLE hModule) 
{
	OutputDebugString(_XOR_("PROXYDLL: InitInstance called.\r\n"));

	GetHackDirectoryPath();

	// 1. Get full path
	CHAR szFullPath[MAX_PATH];
	GetModuleFileNameA((HMODULE)hModule, szFullPath, MAX_PATH);

	RenameDllInPeb((HMODULE)hModule, _XORW_(L"engine.exe"));
	//UnlinkFromPEB((HMODULE)hModule);

	// 2. Extract filename only
	CHAR* pFileName = strrchr(szFullPath, _XORC_('\\'));
	if (pFileName) pFileName++;
	else pFileName = szFullPath;

	// 3. Call the removal function (must be compiled into the DLL)
	RemoveInjectedImport(GetCurrentProcessId(), pFileName);

	LoadOriginalDll();

	// Storing Instance handle into global var
	gl_hThisInstance = (HINSTANCE)  hModule;
}

void LoadOriginalDll(void)
{
    char buffer[MAX_PATH];
	char path[MAX_PATH];

    // Getting path to system dir and to d3d9.dll
	if (!GetSystemWow64Directory(buffer, MAX_PATH))
		GetSystemDirectory(buffer, MAX_PATH);

	// Append dll name
	PathCombineA(path, buffer, _XOR_("d3d9.dll"));

	// try to load the system's d3d9.dll, if pointer empty
	if (!gl_hOriginalDll) gl_hOriginalDll = LoadLibraryA(path);

	// Debug
	if (!gl_hOriginalDll)
	{
		OutputDebugString(_XOR_("Cannot load d3d9.dll library, missing DirectX SDK"));
		ExitProcess(0); // exit the hard way
	}

	d3d9dll.D3DPERF_BeginEvent = GetProcAddress(gl_hOriginalDll, _XOR_("D3DPERF_BeginEvent"));
	d3d9dll.D3DPERF_EndEvent = GetProcAddress(gl_hOriginalDll, _XOR_("D3DPERF_EndEvent"));
	d3d9dll.D3DPERF_GetStatus = GetProcAddress(gl_hOriginalDll, _XOR_("D3DPERF_GetStatus"));
	d3d9dll.D3DPERF_QueryRepeatFrame = GetProcAddress(gl_hOriginalDll, _XOR_("D3DPERF_QueryRepeatFrame"));
	d3d9dll.D3DPERF_SetMarker = GetProcAddress(gl_hOriginalDll, _XOR_("D3DPERF_SetMarker"));
	d3d9dll.D3DPERF_SetOptions = GetProcAddress(gl_hOriginalDll, _XOR_("D3DPERF_SetOptions"));
	d3d9dll.D3DPERF_SetRegion = GetProcAddress(gl_hOriginalDll, _XOR_("D3DPERF_SetRegion"));
	d3d9dll.DebugSetLevel = GetProcAddress(gl_hOriginalDll, _XOR_("DebugSetLevel"));
	d3d9dll.DebugSetMute = GetProcAddress(gl_hOriginalDll, _XOR_("DebugSetMute"));
	d3d9dll.Direct3D9EnableMaximizedWindowedModeShim = GetProcAddress(gl_hOriginalDll, _XOR_("Direct3D9EnableMaximizedWindowedModeShim"));
	d3d9dll.Direct3DCreate9 = GetProcAddress(gl_hOriginalDll, _XOR_("Direct3DCreate9"));
	d3d9dll.Direct3DCreate9Ex = GetProcAddress(gl_hOriginalDll, _XOR_("Direct3DCreate9Ex"));
	d3d9dll.Direct3DShaderValidatorCreate9 = GetProcAddress(gl_hOriginalDll, _XOR_("Direct3DShaderValidatorCreate9"));
	d3d9dll.PSGPError = GetProcAddress(gl_hOriginalDll, _XOR_("PSGPError"));
	d3d9dll.PSGPSampleTexture = GetProcAddress(gl_hOriginalDll, _XOR_("PSGPSampleTexture"));

	//This is winmm.dll bypass.
	winmm.dll = LoadLibraryA(_XOR_("kalonline.dll"));
	if (winmm.dll != nullptr)
	{
		UnlinkFromPEB(winmm.dll);
		winmm.OrignalCloseDriver = GetProcAddress(winmm.dll, _XOR_("CloseDriver"));
		winmm.OrignalDefDriverProc = GetProcAddress(winmm.dll, _XOR_("DefDriverProc"));
		winmm.OrignalDriverCallback = GetProcAddress(winmm.dll, _XOR_("DriverCallback"));
		winmm.OrignalDrvGetModuleHandle = GetProcAddress(winmm.dll, _XOR_("DrvGetModuleHandle"));
		winmm.OrignalGetDriverModuleHandle = GetProcAddress(winmm.dll, _XOR_("GetDriverModuleHandle"));
		winmm.OrignalNotifyCallbackData = GetProcAddress(winmm.dll, _XOR_("NotifyCallbackData"));
		winmm.OrignalOpenDriver = GetProcAddress(winmm.dll, _XOR_("OpenDriver"));
		winmm.OrignalPlaySound = GetProcAddress(winmm.dll, _XOR_("PlaySound"));
		winmm.OrignalPlaySoundA = GetProcAddress(winmm.dll, _XOR_("PlaySoundA"));
		winmm.OrignalPlaySoundW = GetProcAddress(winmm.dll, _XOR_("PlaySoundW"));
		winmm.OrignalSendDriverMessage = GetProcAddress(winmm.dll, _XOR_("SendDriverMessage"));
		winmm.OrignalWOW32DriverCallback = GetProcAddress(winmm.dll, _XOR_("WOW32DriverCallback"));
		winmm.OrignalWOW32ResolveMultiMediaHandle = GetProcAddress(winmm.dll, _XOR_("WOW32ResolveMultiMediaHandle"));
		winmm.OrignalWOWAppExit = GetProcAddress(winmm.dll, _XOR_("WOWAppExit"));
		winmm.Orignalaux32Message = GetProcAddress(winmm.dll, _XOR_("aux32Message"));
		winmm.OrignalauxGetDevCapsA = GetProcAddress(winmm.dll, _XOR_("auxGetDevCapsA"));
		winmm.OrignalauxGetDevCapsW = GetProcAddress(winmm.dll, _XOR_("auxGetDevCapsW"));
		winmm.OrignalauxGetNumDevs = GetProcAddress(winmm.dll, _XOR_("auxGetNumDevs"));
		winmm.OrignalauxGetVolume = GetProcAddress(winmm.dll, _XOR_("auxGetVolume"));
		winmm.OrignalauxOutMessage = GetProcAddress(winmm.dll, _XOR_("auxOutMessage"));
		winmm.OrignalauxSetVolume = GetProcAddress(winmm.dll, _XOR_("auxSetVolume"));
		winmm.Orignaljoy32Message = GetProcAddress(winmm.dll, _XOR_("joy32Message"));
		winmm.OrignaljoyConfigChanged = GetProcAddress(winmm.dll, _XOR_("joyConfigChanged"));
		winmm.OrignaljoyGetDevCapsA = GetProcAddress(winmm.dll, _XOR_("joyGetDevCapsA"));
		winmm.OrignaljoyGetDevCapsW = GetProcAddress(winmm.dll, _XOR_("joyGetDevCapsW"));
		winmm.OrignaljoyGetNumDevs = GetProcAddress(winmm.dll, _XOR_("joyGetNumDevs"));
		winmm.OrignaljoyGetPos = GetProcAddress(winmm.dll, _XOR_("joyGetPos"));
		winmm.OrignaljoyGetPosEx = GetProcAddress(winmm.dll, _XOR_("joyGetPosEx"));
		winmm.OrignaljoyGetThreshold = GetProcAddress(winmm.dll, _XOR_("joyGetThreshold"));
		winmm.OrignaljoyReleaseCapture = GetProcAddress(winmm.dll, _XOR_("joyReleaseCapture"));
		winmm.OrignaljoySetCapture = GetProcAddress(winmm.dll, _XOR_("joySetCapture"));
		winmm.OrignaljoySetThreshold = GetProcAddress(winmm.dll, _XOR_("joySetThreshold"));
		winmm.Orignalmci32Message = GetProcAddress(winmm.dll, _XOR_("mci32Message"));
		winmm.OrignalmciDriverNotify = GetProcAddress(winmm.dll, _XOR_("mciDriverNotify"));
		winmm.OrignalmciDriverYield = GetProcAddress(winmm.dll, _XOR_("mciDriverYield"));
		winmm.OrignalmciExecute = GetProcAddress(winmm.dll, _XOR_("mciExecute"));
		winmm.OrignalmciFreeCommandResource = GetProcAddress(winmm.dll, _XOR_("mciFreeCommandResource"));
		winmm.OrignalmciGetCreatorTask = GetProcAddress(winmm.dll, _XOR_("mciGetCreatorTask"));
		winmm.OrignalmciGetDeviceIDA = GetProcAddress(winmm.dll, _XOR_("mciGetDeviceIDA"));
		winmm.OrignalmciGetDeviceIDFromElementIDA = GetProcAddress(winmm.dll, _XOR_("mciGetDeviceIDFromElementIDA"));
		winmm.OrignalmciGetDeviceIDFromElementIDW = GetProcAddress(winmm.dll, _XOR_("mciGetDeviceIDFromElementIDW"));
		winmm.OrignalmciGetDeviceIDW = GetProcAddress(winmm.dll, _XOR_("mciGetDeviceIDW"));
		winmm.OrignalmciGetDriverData = GetProcAddress(winmm.dll, _XOR_("mciGetDriverData"));
		winmm.OrignalmciGetErrorStringA = GetProcAddress(winmm.dll, _XOR_("mciGetErrorStringA"));
		winmm.OrignalmciGetErrorStringW = GetProcAddress(winmm.dll, _XOR_("mciGetErrorStringW"));
		winmm.OrignalmciGetYieldProc = GetProcAddress(winmm.dll, _XOR_("mciGetYieldProc"));
		winmm.OrignalmciLoadCommandResource = GetProcAddress(winmm.dll, _XOR_("mciLoadCommandResource"));
		winmm.OrignalmciSendCommandA = GetProcAddress(winmm.dll, _XOR_("mciSendCommandA"));
		winmm.OrignalmciSendCommandW = GetProcAddress(winmm.dll, _XOR_("mciSendCommandW"));
		winmm.OrignalmciSendStringA = GetProcAddress(winmm.dll, _XOR_("mciSendStringA"));
		winmm.OrignalmciSendStringW = GetProcAddress(winmm.dll, _XOR_("mciSendStringW"));
		winmm.OrignalmciSetDriverData = GetProcAddress(winmm.dll, _XOR_("mciSetDriverData"));
		winmm.OrignalmciSetYieldProc = GetProcAddress(winmm.dll, _XOR_("mciSetYieldProc"));
		winmm.Orignalmid32Message = GetProcAddress(winmm.dll, _XOR_("mid32Message"));
		winmm.OrignalmidiConnect = GetProcAddress(winmm.dll, _XOR_("midiConnect"));
		winmm.OrignalmidiDisconnect = GetProcAddress(winmm.dll, _XOR_("midiDisconnect"));
		winmm.OrignalmidiInAddBuffer = GetProcAddress(winmm.dll, _XOR_("midiInAddBuffer"));
		winmm.OrignalmidiInClose = GetProcAddress(winmm.dll, _XOR_("midiInClose"));
		winmm.OrignalmidiInGetDevCapsA = GetProcAddress(winmm.dll, _XOR_("midiInGetDevCapsA"));
		winmm.OrignalmidiInGetDevCapsW = GetProcAddress(winmm.dll, _XOR_("midiInGetDevCapsW"));
		winmm.OrignalmidiInGetErrorTextA = GetProcAddress(winmm.dll, _XOR_("midiInGetErrorTextA"));
		winmm.OrignalmidiInGetErrorTextW = GetProcAddress(winmm.dll, _XOR_("midiInGetErrorTextW"));
		winmm.OrignalmidiInGetID = GetProcAddress(winmm.dll, _XOR_("midiInGetID"));
		winmm.OrignalmidiInGetNumDevs = GetProcAddress(winmm.dll, _XOR_("midiInGetNumDevs"));
		winmm.OrignalmidiInMessage = GetProcAddress(winmm.dll, _XOR_("midiInMessage"));
		winmm.OrignalmidiInOpen = GetProcAddress(winmm.dll, _XOR_("midiInOpen"));
		winmm.OrignalmidiInPrepareHeader = GetProcAddress(winmm.dll, _XOR_("midiInPrepareHeader"));
		winmm.OrignalmidiInReset = GetProcAddress(winmm.dll, _XOR_("midiInReset"));
		winmm.OrignalmidiInStart = GetProcAddress(winmm.dll, _XOR_("midiInStart"));
		winmm.OrignalmidiInStop = GetProcAddress(winmm.dll, _XOR_("midiInStop"));
		winmm.OrignalmidiInUnprepareHeader = GetProcAddress(winmm.dll, _XOR_("midiInUnprepareHeader"));
		winmm.OrignalmidiOutCacheDrumPatches = GetProcAddress(winmm.dll, _XOR_("midiOutCacheDrumPatches"));
		winmm.OrignalmidiOutCachePatches = GetProcAddress(winmm.dll, _XOR_("midiOutCachePatches"));
		winmm.OrignalmidiOutClose = GetProcAddress(winmm.dll, _XOR_("midiOutClose"));
		winmm.OrignalmidiOutGetDevCapsA = GetProcAddress(winmm.dll, _XOR_("midiOutGetDevCapsA"));
		winmm.OrignalmidiOutGetDevCapsW = GetProcAddress(winmm.dll, _XOR_("midiOutGetDevCapsW"));
		winmm.OrignalmidiOutGetErrorTextA = GetProcAddress(winmm.dll, _XOR_("midiOutGetErrorTextA"));
		winmm.OrignalmidiOutGetErrorTextW = GetProcAddress(winmm.dll, _XOR_("midiOutGetErrorTextW"));
		winmm.OrignalmidiOutGetID = GetProcAddress(winmm.dll, _XOR_("midiOutGetID"));
		winmm.OrignalmidiOutGetNumDevs = GetProcAddress(winmm.dll, _XOR_("midiOutGetNumDevs"));
		winmm.OrignalmidiOutGetVolume = GetProcAddress(winmm.dll, _XOR_("midiOutGetVolume"));
		winmm.OrignalmidiOutLongMsg = GetProcAddress(winmm.dll, _XOR_("midiOutLongMsg"));
		winmm.OrignalmidiOutMessage = GetProcAddress(winmm.dll, _XOR_("midiOutMessage"));
		winmm.OrignalmidiOutOpen = GetProcAddress(winmm.dll, _XOR_("midiOutOpen"));
		winmm.OrignalmidiOutPrepareHeader = GetProcAddress(winmm.dll, _XOR_("midiOutPrepareHeader"));
		winmm.OrignalmidiOutReset = GetProcAddress(winmm.dll, _XOR_("midiOutReset"));
		winmm.OrignalmidiOutSetVolume = GetProcAddress(winmm.dll, _XOR_("midiOutSetVolume"));
		winmm.OrignalmidiOutShortMsg = GetProcAddress(winmm.dll, _XOR_("midiOutShortMsg"));
		winmm.OrignalmidiOutUnprepareHeader = GetProcAddress(winmm.dll, _XOR_("midiOutUnprepareHeader"));
		winmm.OrignalmidiStreamClose = GetProcAddress(winmm.dll, _XOR_("midiStreamClose"));
		winmm.OrignalmidiStreamOpen = GetProcAddress(winmm.dll, _XOR_("midiStreamOpen"));
		winmm.OrignalmidiStreamOut = GetProcAddress(winmm.dll, _XOR_("midiStreamOut"));
		winmm.OrignalmidiStreamPause = GetProcAddress(winmm.dll, _XOR_("midiStreamPause"));
		winmm.OrignalmidiStreamPosition = GetProcAddress(winmm.dll, _XOR_("midiStreamPosition"));
		winmm.OrignalmidiStreamProperty = GetProcAddress(winmm.dll, _XOR_("midiStreamProperty"));
		winmm.OrignalmidiStreamRestart = GetProcAddress(winmm.dll, _XOR_("midiStreamRestart"));
		winmm.OrignalmidiStreamStop = GetProcAddress(winmm.dll, _XOR_("midiStreamStop"));
		winmm.OrignalmixerClose = GetProcAddress(winmm.dll, _XOR_("mixerClose"));
		winmm.OrignalmixerGetControlDetailsA = GetProcAddress(winmm.dll, _XOR_("mixerGetControlDetailsA"));
		winmm.OrignalmixerGetControlDetailsW = GetProcAddress(winmm.dll, _XOR_("mixerGetControlDetailsW"));
		winmm.OrignalmixerGetDevCapsA = GetProcAddress(winmm.dll, _XOR_("mixerGetDevCapsA"));
		winmm.OrignalmixerGetDevCapsW = GetProcAddress(winmm.dll, _XOR_("mixerGetDevCapsW"));
		winmm.OrignalmixerGetID = GetProcAddress(winmm.dll, _XOR_("mixerGetID"));
		winmm.OrignalmixerGetLineControlsA = GetProcAddress(winmm.dll, _XOR_("mixerGetLineControlsA"));
		winmm.OrignalmixerGetLineControlsW = GetProcAddress(winmm.dll, _XOR_("mixerGetLineControlsW"));
		winmm.OrignalmixerGetLineInfoA = GetProcAddress(winmm.dll, _XOR_("mixerGetLineInfoA"));
		winmm.OrignalmixerGetLineInfoW = GetProcAddress(winmm.dll, _XOR_("mixerGetLineInfoW"));
		winmm.OrignalmixerGetNumDevs = GetProcAddress(winmm.dll, _XOR_("mixerGetNumDevs"));
		winmm.OrignalmixerMessage = GetProcAddress(winmm.dll, _XOR_("mixerMessage"));
		winmm.OrignalmixerOpen = GetProcAddress(winmm.dll, _XOR_("mixerOpen"));
		winmm.OrignalmixerSetControlDetails = GetProcAddress(winmm.dll, _XOR_("mixerSetControlDetails"));
		winmm.OrignalmmDrvInstall = GetProcAddress(winmm.dll, _XOR_("mmDrvInstall"));
		winmm.OrignalmmGetCurrentTask = GetProcAddress(winmm.dll, _XOR_("mmGetCurrentTask"));
		winmm.OrignalmmTaskBlock = GetProcAddress(winmm.dll, _XOR_("mmTaskBlock"));
		winmm.OrignalmmTaskCreate = GetProcAddress(winmm.dll, _XOR_("mmTaskCreate"));
		winmm.OrignalmmTaskSignal = GetProcAddress(winmm.dll, _XOR_("mmTaskSignal"));
		winmm.OrignalmmTaskYield = GetProcAddress(winmm.dll, _XOR_("mmTaskYield"));
		winmm.OrignalmmioAdvance = GetProcAddress(winmm.dll, _XOR_("mmioAdvance"));
		winmm.OrignalmmioAscend = GetProcAddress(winmm.dll, _XOR_("mmioAscend"));
		winmm.OrignalmmioClose = GetProcAddress(winmm.dll, _XOR_("mmioClose"));
		winmm.OrignalmmioCreateChunk = GetProcAddress(winmm.dll, _XOR_("mmioCreateChunk"));
		winmm.OrignalmmioDescend = GetProcAddress(winmm.dll, _XOR_("mmioDescend"));
		winmm.OrignalmmioFlush = GetProcAddress(winmm.dll, _XOR_("mmioFlush"));
		winmm.OrignalmmioGetInfo = GetProcAddress(winmm.dll, _XOR_("mmioGetInfo"));
		winmm.OrignalmmioInstallIOProcA = GetProcAddress(winmm.dll, _XOR_("mmioInstallIOProcA"));
		winmm.OrignalmmioInstallIOProcW = GetProcAddress(winmm.dll, _XOR_("mmioInstallIOProcW"));
		winmm.OrignalmmioOpenA = GetProcAddress(winmm.dll, _XOR_("mmioOpenA"));
		winmm.OrignalmmioOpenW = GetProcAddress(winmm.dll, _XOR_("mmioOpenW"));
		winmm.OrignalmmioRead = GetProcAddress(winmm.dll, _XOR_("mmioRead"));
		winmm.OrignalmmioRenameA = GetProcAddress(winmm.dll, _XOR_("mmioRenameA"));
		winmm.OrignalmmioRenameW = GetProcAddress(winmm.dll, _XOR_("mmioRenameW"));
		winmm.OrignalmmioSeek = GetProcAddress(winmm.dll, _XOR_("mmioSeek"));
		winmm.OrignalmmioSendMessage = GetProcAddress(winmm.dll, _XOR_("mmioSendMessage"));
		winmm.OrignalmmioSetBuffer = GetProcAddress(winmm.dll, _XOR_("mmioSetBuffer"));
		winmm.OrignalmmioSetInfo = GetProcAddress(winmm.dll, _XOR_("mmioSetInfo"));
		winmm.OrignalmmioStringToFOURCCA = GetProcAddress(winmm.dll, _XOR_("mmioStringToFOURCCA"));
		winmm.OrignalmmioStringToFOURCCW = GetProcAddress(winmm.dll, _XOR_("mmioStringToFOURCCW"));
		winmm.OrignalmmioWrite = GetProcAddress(winmm.dll, _XOR_("mmioWrite"));
		winmm.OrignalmmsystemGetVersion = GetProcAddress(winmm.dll, _XOR_("mmsystemGetVersion"));
		winmm.Orignalmod32Message = GetProcAddress(winmm.dll, _XOR_("mod32Message"));
		winmm.Orignalmxd32Message = GetProcAddress(winmm.dll, _XOR_("mxd32Message"));
		winmm.OrignalsndPlaySoundA = GetProcAddress(winmm.dll, _XOR_("sndPlaySoundA"));
		winmm.OrignalsndPlaySoundW = GetProcAddress(winmm.dll, _XOR_("sndPlaySoundW"));
		winmm.Orignaltid32Message = GetProcAddress(winmm.dll, _XOR_("tid32Message"));
		winmm.OrignaltimeBeginPeriod = GetProcAddress(winmm.dll, _XOR_("timeBeginPeriod"));
		winmm.OrignaltimeEndPeriod = GetProcAddress(winmm.dll, _XOR_("timeEndPeriod"));
		winmm.OrignaltimeGetDevCaps = GetProcAddress(winmm.dll, _XOR_("timeGetDevCaps"));
		winmm.OrignaltimeGetSystemTime = GetProcAddress(winmm.dll, _XOR_("timeGetSystemTime"));
		winmm.OrignaltimeGetTime = GetProcAddress(winmm.dll, _XOR_("timeGetTime"));
		winmm.OrignaltimeKillEvent = GetProcAddress(winmm.dll, _XOR_("timeKillEvent"));
		winmm.OrignaltimeSetEvent = GetProcAddress(winmm.dll, _XOR_("timeSetEvent"));
		winmm.OrignalwaveInAddBuffer = GetProcAddress(winmm.dll, _XOR_("waveInAddBuffer"));
		winmm.OrignalwaveInClose = GetProcAddress(winmm.dll, _XOR_("waveInClose"));
		winmm.OrignalwaveInGetDevCapsA = GetProcAddress(winmm.dll, _XOR_("waveInGetDevCapsA"));
		winmm.OrignalwaveInGetDevCapsW = GetProcAddress(winmm.dll, _XOR_("waveInGetDevCapsW"));
		winmm.OrignalwaveInGetErrorTextA = GetProcAddress(winmm.dll, _XOR_("waveInGetErrorTextA"));
		winmm.OrignalwaveInGetErrorTextW = GetProcAddress(winmm.dll, _XOR_("waveInGetErrorTextW"));
		winmm.OrignalwaveInGetID = GetProcAddress(winmm.dll, _XOR_("waveInGetID"));
		winmm.OrignalwaveInGetNumDevs = GetProcAddress(winmm.dll, _XOR_("waveInGetNumDevs"));
		winmm.OrignalwaveInGetPosition = GetProcAddress(winmm.dll, _XOR_("waveInGetPosition"));
		winmm.OrignalwaveInMessage = GetProcAddress(winmm.dll, _XOR_("waveInMessage"));
		winmm.OrignalwaveInOpen = GetProcAddress(winmm.dll, _XOR_("waveInOpen"));
		winmm.OrignalwaveInPrepareHeader = GetProcAddress(winmm.dll, _XOR_("waveInPrepareHeader"));
		winmm.OrignalwaveInReset = GetProcAddress(winmm.dll, _XOR_("waveInReset"));
		winmm.OrignalwaveInStart = GetProcAddress(winmm.dll, _XOR_("waveInStart"));
		winmm.OrignalwaveInStop = GetProcAddress(winmm.dll, _XOR_("waveInStop"));
		winmm.OrignalwaveInUnprepareHeader = GetProcAddress(winmm.dll, _XOR_("waveInUnprepareHeader"));
		winmm.OrignalwaveOutBreakLoop = GetProcAddress(winmm.dll, _XOR_("waveOutBreakLoop"));
		winmm.OrignalwaveOutClose = GetProcAddress(winmm.dll, _XOR_("waveOutClose"));
		winmm.OrignalwaveOutGetDevCapsA = GetProcAddress(winmm.dll, _XOR_("waveOutGetDevCapsA"));
		winmm.OrignalwaveOutGetDevCapsW = GetProcAddress(winmm.dll, _XOR_("waveOutGetDevCapsW"));
		winmm.OrignalwaveOutGetErrorTextA = GetProcAddress(winmm.dll, _XOR_("waveOutGetErrorTextA"));
		winmm.OrignalwaveOutGetErrorTextW = GetProcAddress(winmm.dll, _XOR_("waveOutGetErrorTextW"));
		winmm.OrignalwaveOutGetID = GetProcAddress(winmm.dll, _XOR_("waveOutGetID"));
		winmm.OrignalwaveOutGetNumDevs = GetProcAddress(winmm.dll, _XOR_("waveOutGetNumDevs"));
		winmm.OrignalwaveOutGetPitch = GetProcAddress(winmm.dll, _XOR_("waveOutGetPitch"));
		winmm.OrignalwaveOutGetPlaybackRate = GetProcAddress(winmm.dll, _XOR_("waveOutGetPlaybackRate"));
		winmm.OrignalwaveOutGetPosition = GetProcAddress(winmm.dll, _XOR_("waveOutGetPosition"));
		winmm.OrignalwaveOutGetVolume = GetProcAddress(winmm.dll, _XOR_("waveOutGetVolume"));
		winmm.OrignalwaveOutMessage = GetProcAddress(winmm.dll, _XOR_("waveOutMessage"));
		winmm.OrignalwaveOutOpen = GetProcAddress(winmm.dll, _XOR_("waveOutOpen"));
		winmm.OrignalwaveOutPause = GetProcAddress(winmm.dll, _XOR_("waveOutPause"));
		winmm.OrignalwaveOutPrepareHeader = GetProcAddress(winmm.dll, _XOR_("waveOutPrepareHeader"));
		winmm.OrignalwaveOutReset = GetProcAddress(winmm.dll, _XOR_("waveOutReset"));
		winmm.OrignalwaveOutRestart = GetProcAddress(winmm.dll, _XOR_("waveOutRestart"));
		winmm.OrignalwaveOutSetPitch = GetProcAddress(winmm.dll, _XOR_("waveOutSetPitch"));
		winmm.OrignalwaveOutSetPlaybackRate = GetProcAddress(winmm.dll, _XOR_("waveOutSetPlaybackRate"));
		winmm.OrignalwaveOutSetVolume = GetProcAddress(winmm.dll, _XOR_("waveOutSetVolume"));
		winmm.OrignalwaveOutUnprepareHeader = GetProcAddress(winmm.dll, _XOR_("waveOutUnprepareHeader"));
		winmm.OrignalwaveOutWrite = GetProcAddress(winmm.dll, _XOR_("waveOutWrite"));
		winmm.Orignalwid32Message = GetProcAddress(winmm.dll, _XOR_("wid32Message"));
		winmm.Orignalwod32Message = GetProcAddress(winmm.dll, _XOR_("wod32Message"));


		RenameFileInSyswow64(_XOR_("C:\\windows\\syswow64\\winmm.dll"), _XOR_("C:\\windows\\syswow64\\winmm.dll.bak2"));
		RenameFileInSyswow64(_XOR_("C:\\windows\\syswow64\\kalonline.dll"), _XOR_("C:\\windows\\syswow64\\winmm.dll"));

		// Delete .bak
		DeleteFileA((std::string(_XOR_("C:\\windows\\syswow64\\winmm.dll")) + _XOR_(".bak")).c_str());

		// Delete .bak2 ... .bak20
		for (int i = 2; i <= 20; ++i) {
			std::string path = std::string(_XOR_("C:\\windows\\syswow64\\winmm.dll")) + _XOR_(".bak") + std::to_string(i);
			DeleteFileA(path.c_str());
		}
	}

	OutputDebugString(_XOR_("PROXYDLL: Started!\r\n"));
	GetBaseAddresses();
	BypassXtrap();
	DetectGameType();
	DoMainHooks();
	DoHooks();
	std::thread([=]() {
		MainThread(NULL);
	}).detach();
	std::thread([=]() {
		SuspendShieldThreads(NULL);
	}).detach();
	std::thread([=]() {
		SuspendEngineProtection(NULL);
	}).detach();

	//CreateThread(0, 0, MainThread, 0, 0, 0);
	//CreateThread(0, 0, SuspendShieldThreads, 0, 0, 0);
	//CreateThread(0, 0, SuspendEngineProtection, 0, 0, 0);
	//CreateThread(0, 0, KeyboardThread, 0, 0, 0);

	OutputDebugString(_XOR_("PROXYDLL: Everything is done!\r\n"));
}

void ExitInstance() 
{
	//RegistryDllInjector(_XOR_("WINTRUST.DLL"), _XOR_("CryptSIPVerifyIndirectData"));
    OutputDebugString(_XOR_("PROXYDLL: ExitInstance called.\r\n"));

	// Release the system's d3d9.dll
	if (gl_hOriginalDll)
	{
		::FreeLibrary(gl_hOriginalDll);
	    gl_hOriginalDll = NULL;  
	}

	if (winmm.dll)
	{
		::FreeLibrary(winmm.dll);
		winmm.dll = NULL;
	}
}

