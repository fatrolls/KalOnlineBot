#include "Log.h"
#include <string>

extern DWORD getVolumeHash();
extern std::string UniqueRandomString(int len);
extern DWORD bEnableConsole;
extern std::string hackDirectory;

void Log(bool bLog, const char* fmt, ...)
{
	va_list list;
	static char buffer[1024];
	static DWORD w;
	FILE* f;

	va_start(list, fmt);

	// Format into buffer with %f support
	DWORD len = vsprintf_s(buffer, sizeof(buffer), fmt, list);

	// Output to console
	if(bEnableConsole)
		WriteConsoleA(GetStdHandle(STD_OUTPUT_HANDLE), buffer, len, &w, NULL); //detected on TiMo
	OutputDebugStringA(buffer);

	if (bLog) {
		char path[512];

		if (hackDirectory.empty())
			sprintf(path, _XOR_("C:\\%s.log"), UniqueRandomString(12).c_str());
		else
			sprintf(path, _XOR_("%s\\%s.log"), hackDirectory.c_str(), UniqueRandomString(12).c_str());

		if (fopen_s(&f, path, _XOR_("a+")) == 0)
		{
			// Write to file
			vfprintf(f, fmt, list);
			fflush(f);
			fclose(f);
		}
	}

	va_end(list);
}
void Hexdump(void* ptr, int buflen)
{
	unsigned char* buf = (unsigned char*)ptr;
	char packet[1024] = { 0 };
	char temppacket[1000] = { 0 };

	int i, j;
	for (i = 0; i < buflen; i += 16) {
		sprintf(temppacket, _XOR_("%06x: "), i);
		strcat(packet, temppacket);
		for (j = 0; j < 16; j++) {
			if (i + j < buflen)
				sprintf(temppacket, _XOR_("%02x "), buf[i + j]);
			else
				sprintf(temppacket, _XOR_("   "));
			strcat(packet, temppacket);
		}
		strcat(packet, " ");
		for (j = 0; j < 16; j++) {
			if (i + j < buflen) {
				sprintf(temppacket, _XOR_("%c"), isprint(buf[i + j]) ? buf[i + j] : '.');
				strcat(packet, temppacket);
			}
		}
		strcat(packet, _XOR_("\n"));
	}
	
	
	Log(true, packet);
}

void OutputDebugStringFormat(const char* fmt, ...)
{
	char buffer[512];
	va_list args;
	va_start(args, fmt);
	vsnprintf(buffer, sizeof(buffer), fmt, args);
	va_end(args);
	OutputDebugStringA(buffer);
}

