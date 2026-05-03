#include <stdio.h>
#include <Windows.h>

extern void OutputDebugStringFormat(const char* fmt, ...);

typedef HMODULE(WINAPI* pLoadLibraryA)(LPCSTR);
typedef FARPROC(WINAPI* pGetProcAddress)(HMODULE, LPCSTR);

typedef BOOL(WINAPI* PDLL_MAIN)(HMODULE, DWORD, PVOID);

typedef struct _MANUAL_INJECT
{
	PVOID ImageBase;
	PIMAGE_NT_HEADERS NtHeaders;
	PIMAGE_BASE_RELOCATION BaseRelocation;
	PIMAGE_IMPORT_DESCRIPTOR ImportDirectory;
	pLoadLibraryA fnLoadLibraryA;
	pGetProcAddress fnGetProcAddress;
}MANUAL_INJECT, * PMANUAL_INJECT;

DWORD WINAPI LoadDll(PVOID p)
{
	PMANUAL_INJECT ManualInject = (PMANUAL_INJECT)p;

	HMODULE hModule;
	DWORD i, count;
	ULONG_PTR delta;

	PDWORD ptr;
	PWORD list;

	PIMAGE_BASE_RELOCATION pIBR;
	PIMAGE_IMPORT_DESCRIPTOR pIID;
	PIMAGE_IMPORT_BY_NAME pIBN;
	PIMAGE_THUNK_DATA FirstThunk, OrigFirstThunk;

	PDLL_MAIN EntryPoint;

	//
	// Calculate relocation delta
	//

	delta = (ULONG_PTR)ManualInject->ImageBase -
		(ULONG_PTR)ManualInject->NtHeaders->OptionalHeader.ImageBase;

	//
	// =========================
	// RELOCATIONS (FIXED)
	// =========================
	//

	if (delta)
	{
		pIBR = ManualInject->BaseRelocation;

		while (pIBR && pIBR->VirtualAddress)
		{
			if (pIBR->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION))
			{
				count =
					(pIBR->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) /
					sizeof(WORD);

				list = (PWORD)(pIBR + 1);

				for (i = 0; i < count; i++)
				{
					WORD type = list[i] >> 12;
					WORD offset = list[i] & 0xFFF;

					if (type == IMAGE_REL_BASED_HIGHLOW)
					{
						ptr = (PDWORD)(
							(LPBYTE)ManualInject->ImageBase +
							pIBR->VirtualAddress +
							offset);

						*ptr += (DWORD)delta;
					}
				}
			}

			pIBR = (PIMAGE_BASE_RELOCATION)(
				(LPBYTE)pIBR + pIBR->SizeOfBlock);
		}
	}

	//
	// =========================
	// IMPORT RESOLUTION
	// =========================
	//

	pIID = ManualInject->ImportDirectory;

	while (pIID && pIID->Characteristics)
	{
		OrigFirstThunk = (PIMAGE_THUNK_DATA)(
			(LPBYTE)ManualInject->ImageBase +
			pIID->OriginalFirstThunk);

		FirstThunk = (PIMAGE_THUNK_DATA)(
			(LPBYTE)ManualInject->ImageBase +
			pIID->FirstThunk);

		hModule = ManualInject->fnLoadLibraryA(
			(LPCSTR)ManualInject->ImageBase + pIID->Name);

		if (!hModule)
			return FALSE;

		while (OrigFirstThunk->u1.AddressOfData)
		{
			FARPROC Function = NULL;

			//
			// Import by ordinal
			//

			if (OrigFirstThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)
			{
				WORD ordinal =
					(WORD)(OrigFirstThunk->u1.Ordinal & 0xFFFF);

				Function = ManualInject->fnGetProcAddress(
					hModule,
					(LPCSTR)ordinal);
			}
			else
			{
				//
				// Import by name
				//

				pIBN = (PIMAGE_IMPORT_BY_NAME)(
					(LPBYTE)ManualInject->ImageBase +
					OrigFirstThunk->u1.AddressOfData);

				Function = ManualInject->fnGetProcAddress(
					hModule,
					(LPCSTR)pIBN->Name);
			}

			if (!Function)
				return FALSE;

			FirstThunk->u1.Function = (ULONG_PTR)Function;

			OrigFirstThunk++;
			FirstThunk++;
		}

		pIID++;
	}

	//
	// =========================
	// TLS CALLBACKS (CRITICAL)
	// =========================
	//

	if (ManualInject->NtHeaders->OptionalHeader
		.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS]
		.VirtualAddress)
	{
		PIMAGE_TLS_DIRECTORY tls =
			(PIMAGE_TLS_DIRECTORY)(
				(LPBYTE)ManualInject->ImageBase +
				ManualInject->NtHeaders->OptionalHeader
				.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS]
				.VirtualAddress);

		if (tls)
		{
			PIMAGE_TLS_CALLBACK* callback =
				(PIMAGE_TLS_CALLBACK*)tls->AddressOfCallBacks;

			if (callback)
			{
				while (*callback)
				{
					(*callback)(
						(LPVOID)ManualInject->ImageBase,
						DLL_PROCESS_ATTACH,
						NULL);

					callback++;
				}
			}
		}
	}

	//
	// =========================
	// CALL DLL ENTRYPOINT
	// =========================
	//

	if (ManualInject->NtHeaders->OptionalHeader.AddressOfEntryPoint)
	{
		EntryPoint =
			(PDLL_MAIN)(
				(LPBYTE)ManualInject->ImageBase +
				ManualInject->NtHeaders
				->OptionalHeader.AddressOfEntryPoint);

		return EntryPoint(
			(HMODULE)ManualInject->ImageBase,
			DLL_PROCESS_ATTACH,
			NULL);
	}

	return TRUE;
}

DWORD WINAPI LoadDllEnd()
{
	return 0;
}

int ManualMapInject(const char* dllName, int ProcessId) {
	PIMAGE_DOS_HEADER pIDH;
	PIMAGE_NT_HEADERS pINH;
	PIMAGE_SECTION_HEADER pISH;

	HANDLE hProcess, hThread, hFile, hToken;
	PVOID buffer, image, mem;
	DWORD i, FileSize, ExitCode, read;

	TOKEN_PRIVILEGES tp;
	MANUAL_INJECT ManualInject;

	if (OpenProcessToken((HANDLE)-1, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
	{
		tp.PrivilegeCount = 1;
		tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

		tp.Privileges[0].Luid.LowPart = 20;
		tp.Privileges[0].Luid.HighPart = 0;

		AdjustTokenPrivileges(hToken, FALSE, &tp, 0, NULL, NULL);
		CloseHandle(hToken);
	}

	OutputDebugStringFormat("\nOpening the DLL.\n");
	hFile = CreateFile(dllName, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL); // Open the DLL

	if (hFile == INVALID_HANDLE_VALUE)
	{
		OutputDebugStringFormat("\nError: Unable to open the DLL (%d)\n", GetLastError());
		return -1;
	}

	FileSize = GetFileSize(hFile, NULL);
	buffer = VirtualAlloc(NULL, FileSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

	if (!buffer)
	{
		OutputDebugStringFormat("\nError: Unable to allocate memory for DLL data (%d)\n", GetLastError());

		CloseHandle(hFile);
		return -1;
	}

	// Read the DLL

	if (!ReadFile(hFile, buffer, FileSize, &read, NULL))
	{
		OutputDebugStringFormat("\nError: Unable to read the DLL (%d)\n", GetLastError());

		VirtualFree(buffer, 0, MEM_RELEASE);
		CloseHandle(hFile);

		return -1;
	}

	CloseHandle(hFile);

	pIDH = (PIMAGE_DOS_HEADER)buffer;

	if (pIDH->e_magic != IMAGE_DOS_SIGNATURE)
	{
		OutputDebugStringFormat("\nError: Invalid executable image.\n");

		VirtualFree(buffer, 0, MEM_RELEASE);
		return -1;
	}

	pINH = (PIMAGE_NT_HEADERS)((LPBYTE)buffer + pIDH->e_lfanew);

	if (pINH->Signature != IMAGE_NT_SIGNATURE)
	{
		OutputDebugStringFormat("\nError: Invalid PE header.\n");

		VirtualFree(buffer, 0, MEM_RELEASE);
		return -1;
	}

	if (!(pINH->FileHeader.Characteristics & IMAGE_FILE_DLL))
	{
		OutputDebugStringFormat("\nError: The image is not DLL.\n");

		VirtualFree(buffer, 0, MEM_RELEASE);
		return -1;
	}

	OutputDebugStringFormat("\nOpening target process.\n");
	hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ProcessId);

	if (!hProcess)
	{
		OutputDebugStringFormat("\nError: Unable to open target process (%d)\n", GetLastError());

		VirtualFree(buffer, 0, MEM_RELEASE);
		CloseHandle(hProcess);

		return -1;
	}

	OutputDebugStringFormat("\nAllocating memory for the DLL.\n");
	image = VirtualAllocEx(hProcess, NULL, pINH->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); // Allocate memory for the DLL

	if (!image)
	{
		OutputDebugStringFormat("\nError: Unable to allocate memory for the DLL (%d)\n", GetLastError());

		VirtualFree(buffer, 0, MEM_RELEASE);
		CloseHandle(hProcess);

		return -1;
	}

	// Copy the header to target process

	OutputDebugStringFormat("\nCopying headers into target process.\n");

	if (!WriteProcessMemory(hProcess, image, buffer, pINH->OptionalHeader.SizeOfHeaders, NULL))
	{
		OutputDebugStringFormat("\nError: Unable to copy headers to target process (%d)\n", GetLastError());

		VirtualFreeEx(hProcess, image, 0, MEM_RELEASE);
		CloseHandle(hProcess);

		VirtualFree(buffer, 0, MEM_RELEASE);
		return -1;
	}

	pISH = (PIMAGE_SECTION_HEADER)(pINH + 1);

	// Copy the DLL to target process

	OutputDebugStringFormat("\nCopying sections to target process.\n");

	for (i = 0; i < pINH->FileHeader.NumberOfSections; i++)
	{
		WriteProcessMemory(hProcess, (PVOID)((LPBYTE)image + pISH[i].VirtualAddress), (PVOID)((LPBYTE)buffer + pISH[i].PointerToRawData), pISH[i].SizeOfRawData, NULL);
	}

	OutputDebugStringFormat("\nAllocating memory for the loader code.\n");
	mem = VirtualAllocEx(hProcess, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); // Allocate memory for the loader code

	if (!mem)
	{
		OutputDebugStringFormat("\nError: Unable to allocate memory for the loader code (%d)\n", GetLastError());

		VirtualFreeEx(hProcess, image, 0, MEM_RELEASE);
		CloseHandle(hProcess);

		VirtualFree(buffer, 0, MEM_RELEASE);
		return -1;
	}

	OutputDebugStringFormat("\nLoader code allocated at %#x\n", mem);
	memset(&ManualInject, 0, sizeof(MANUAL_INJECT));

	ManualInject.ImageBase = image;
	ManualInject.NtHeaders = (PIMAGE_NT_HEADERS)((LPBYTE)image + pIDH->e_lfanew);
	ManualInject.BaseRelocation = (PIMAGE_BASE_RELOCATION)((LPBYTE)image + pINH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
	ManualInject.ImportDirectory = (PIMAGE_IMPORT_DESCRIPTOR)((LPBYTE)image + pINH->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
	ManualInject.fnLoadLibraryA = LoadLibraryA;
	ManualInject.fnGetProcAddress = GetProcAddress;

	OutputDebugStringFormat("\nWriting loader code to target process.\n");

	WriteProcessMemory(hProcess, mem, &ManualInject, sizeof(MANUAL_INJECT), NULL); // Write the loader information to target process

	OutputDebugStringFormat("\nSize: %d [%d/%d]\n", (DWORD)LoadDllEnd - (DWORD)LoadDll, (DWORD)LoadDllEnd, (DWORD)LoadDll);
	WriteProcessMemory(hProcess, (PVOID)((PMANUAL_INJECT)mem + 1), LoadDll, (DWORD)LoadDllEnd - (DWORD)LoadDll, NULL); // Write the loader code to target process

	OutputDebugStringFormat("\nExecuting loader code.\n");
	hThread = CreateRemoteThread(hProcess,
		NULL,
		0x100000,   // 1 MB stack,
		(LPTHREAD_START_ROUTINE)((PMANUAL_INJECT)mem + 1), mem, 0, NULL); // Create a remote thread to execute the loader code

	if (!hThread)
	{
		OutputDebugStringFormat("\nError: Unable to execute loader code (%d)\n", GetLastError());

		VirtualFreeEx(hProcess, mem, 0, MEM_RELEASE);
		VirtualFreeEx(hProcess, image, 0, MEM_RELEASE);

		CloseHandle(hProcess);

		VirtualFree(buffer, 0, MEM_RELEASE);
		return -1;
	}

	WaitForSingleObject(hThread, INFINITE);
	GetExitCodeThread(hThread, &ExitCode);

	if (!ExitCode)
	{
		VirtualFreeEx(hProcess, mem, 0, MEM_RELEASE);
		VirtualFreeEx(hProcess, image, 0, MEM_RELEASE);

		CloseHandle(hThread);
		CloseHandle(hProcess);

		VirtualFree(buffer, 0, MEM_RELEASE);
		return -1;
	}

	CloseHandle(hThread);
	VirtualFreeEx(hProcess, mem, 0, MEM_RELEASE);

	CloseHandle(hProcess);

	OutputDebugStringFormat("\nDLL injected at %#x\n", image);

	if (pINH->OptionalHeader.AddressOfEntryPoint)
	{
		OutputDebugStringFormat("\nDLL entry point: %#x\n", (PVOID)((LPBYTE)image + pINH->OptionalHeader.AddressOfEntryPoint));
	}

	VirtualFree(buffer, 0, MEM_RELEASE);
	return 0;
}