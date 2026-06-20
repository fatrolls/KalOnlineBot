#include "Log.h"
#include <string>

extern DWORD getVolumeHash();
extern std::string UniqueRandomString(int len);
extern DWORD bEnableConsole;
extern std::string hackDirectory;

void Log(bool bLog, const char* fmt, ...)
{
    va_list args;
    va_start(args, fmt);

    // Get required length
    int len = _vscprintf(fmt, args);
    if (len <= 0) {
        va_end(args);
        return;
    }

    // Allocate buffer
    char* buffer = new char[len + 1];

    // Format string
    vsprintf_s(buffer, len + 1, fmt, args);
    va_end(args);

    // Console output
    if (bEnableConsole) {
        DWORD w;
        WriteConsoleA(GetStdHandle(STD_OUTPUT_HANDLE), buffer, len, &w, NULL);
    }

    OutputDebugStringA(buffer);

    if (bLog) {
        char path[512];

        if (hackDirectory.empty())
            sprintf_s(path, _XOR_("C:\\%s.log"), UniqueRandomString(12).c_str());
        else
            sprintf_s(path, _XOR_("%s\\%s.log"), hackDirectory.c_str(), UniqueRandomString(12).c_str());

        FILE* f;
        if (fopen_s(&f, path, _XOR_("a+")) == 0)
        {
            fprintf(f, _XOR_("%s"), buffer);
            fflush(f);
            fclose(f);
        }
    }

    delete[] buffer;
}

void Hexdump(void* ptr, int buflen)
{
    unsigned char* buf = (unsigned char*)ptr;
    std::string packet;
    packet.reserve(buflen * 4); // pre-allocate (rough estimate)

    char temp[64];

    for (int i = 0; i < buflen; i += 16)
    {
        sprintf_s(temp, _XOR_("%06x: "), i);
        packet += temp;

        // Hex section
        for (int j = 0; j < 16; j++) {
            if (i + j < buflen)
                sprintf_s(temp, _XOR_("%02x "), buf[i + j]);
            else
                sprintf_s(temp, _XOR_("   "));

            packet += temp;
        }

        packet += " ";

        // ASCII section
        for (int j = 0; j < 16; j++) {
            if (i + j < buflen) {
                char c = isprint(buf[i + j]) ? buf[i + j] : '.';
                packet += c;
            }
        }

        packet += "\n";
    }

    Log(true, "%s", packet.c_str());
}

void HexdumpPrint(void* ptr, int buflen)
{
    unsigned char* buf = (unsigned char*)ptr;
    std::string packet;
    packet.reserve(buflen * 4); // pre-allocate (rough estimate)

    char temp[64];

    for (int i = 0; i < buflen; i += 16)
    {
        sprintf_s(temp, _XOR_("%06x: "), i);
        packet += temp;

        // Hex section
        for (int j = 0; j < 16; j++) {
            if (i + j < buflen)
                sprintf_s(temp, _XOR_("%02x "), buf[i + j]);
            else
                sprintf_s(temp, _XOR_("   "));

            packet += temp;
        }

        packet += " ";

        // ASCII section
        for (int j = 0; j < 16; j++) {
            if (i + j < buflen) {
                char c = isprint(buf[i + j]) ? buf[i + j] : '.';
                packet += c;
            }
        }

        packet += _XOR_("\n");
    }

	OutputDebugStringA(packet.c_str());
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

