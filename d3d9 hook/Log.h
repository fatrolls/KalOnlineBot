#ifndef __LOG_H__
#define __LOG_H__

#include <Windows.h>
#include <stdio.h>
#include <shlobj.h>       //HGetFolderPathA (desktop path)
#include <strsafe.h>
#include "XorString.h"

void Log(bool bLog, const char *fmt, ...);
void Hexdump(void *ptr, int buflen);
void HexdumpPrint(void* ptr, int buflen);
void OutputDebugStringFormat(const char* fmt, ...);
#endif
