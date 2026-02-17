// Exported 51 types on Tuesday 29 July 2025, 13:00
#ifndef RELYZE_EXPORT_H
#define RELYZE_EXPORT_H

#define __location( loc )

typedef signed char int8_t;
typedef unsigned char uint8_t;
typedef signed short int16_t;
typedef unsigned short uint16_t;
typedef signed int int32_t;
typedef unsigned int uint32_t;
typedef signed long long int64_t;
typedef unsigned long long uint64_t;
#define __int64 long long
typedef unsigned long ULONG;

typedef unsigned short USHORT;

typedef long long __m128i __attribute__((__vector_size__(16)));

typedef unsigned short WCHAR;

typedef unsigned int UINT32;

typedef void VOID;

typedef short INT16;

typedef void * PVOID;

typedef unsigned int BOOLEAN;

typedef long LONG;

typedef char CHAR;

typedef float __m512 __attribute__((__vector_size__(64)));

typedef int INT;

typedef char INT8;

typedef unsigned long long QWORD;

typedef unsigned char UCHAR;

typedef unsigned int BOOL;

typedef unsigned char UINT8;

typedef unsigned char BYTE;

typedef int INT32;

typedef long long LONG64;

struct GUID
{
    unsigned long Data1; /* offset=0, size=4 */
    unsigned short Data2; /* offset=4, size=2 */
    unsigned short Data3; /* offset=6, size=2 */
    unsigned char Data4[8]; /* offset=8, size=8 */
};

struct DEVPROPKEY
{
    struct GUID fmtid; /* offset=0, size=16 */
    unsigned long pid; /* offset=16, size=4 */
};

typedef unsigned long long ULONGLONG;

struct SCOPETABLE_ENTRY
{
    unsigned long EnclosingLevel; /* offset=0, size=4 */
    void * Filter; /* offset=4, size=4 */
    void * Handler; /* offset=8, size=4 */
};

typedef long long __m64 __attribute__((__vector_size__(8)));

typedef short SHORT;

typedef long long INT64;

typedef unsigned short UINT16;

typedef unsigned short WORD;

typedef unsigned int UINT;

typedef unsigned long DWORD;

struct INT128
{
    long long lower; /* offset=0, size=8 */
    long long upper; /* offset=8, size=8 */
};

typedef long long LONGLONG;

typedef unsigned long long DWORDLONG;

typedef unsigned long long ULONG64;

typedef unsigned long long DWORD64;

typedef unsigned long long UINT64;

typedef int intptr_t;

typedef unsigned int uintptr_t;

typedef double __m512d __attribute__((__vector_size__(64)));

struct UINT128
{
    unsigned long long lower; /* offset=0, size=8 */
    unsigned long long upper; /* offset=8, size=8 */
};

typedef float __m128 __attribute__((__vector_size__(16)));

typedef double __m128d __attribute__((__vector_size__(16)));

typedef float __m256 __attribute__((__vector_size__(32)));

typedef double __m256d __attribute__((__vector_size__(32)));

typedef long long __m256i __attribute__((__vector_size__(32)));

typedef long long __m512i __attribute__((__vector_size__(64)));

struct SEH4_SCOPETABLE
{
    unsigned long OffsetGSCookie; /* offset=0, size=4 */
    unsigned long XOROffsetGSCookie; /* offset=4, size=4 */
    unsigned long OffsetEHCookie; /* offset=8, size=4 */
    unsigned long XOROffsetEHCookie; /* offset=12, size=4 */
};

struct _CXX_EXCEPTION_FRAME
{
    void * Next; /* offset=0, size=4 */
    void * Handler; /* offset=4, size=4 */
    unsigned long TryLevel; /* offset=8, size=4 */
};

struct _EH_EXCEPTION_REGISTRATION_RECORD
{
    void * SavedEsp; /* offset=0, size=4 */
    void * ExceptionPointers; /* offset=4, size=4 */
    void * Next; /* offset=8, size=4 */
    void * Handler; /* offset=12, size=4 */
    void * ScopeTable; /* offset=16, size=4 */
    unsigned long TryLevel; /* offset=20, size=4 */
};

#endif
