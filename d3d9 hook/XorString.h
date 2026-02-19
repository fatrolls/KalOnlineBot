#ifndef XOR_HPP
#define XOR_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdlib>

template <typename T>
struct remove_const {
    typedef T type;
};

template <typename T>
struct remove_const<const T> {
    typedef T type;
};

template <typename T>
struct remove_reference {
    typedef T type;
};

template <typename T>
struct remove_reference<T&> {
    typedef T type;
};

template <typename T>
struct remove_cv_ref {
    typedef typename remove_const<typename remove_reference<T>::type>::type type;
};

inline void clearBuffer(char* buffer, size_t size) {
    volatile char* ptr = buffer;
    while (size--) {
        *ptr++ = 0;
    }
}

inline void clearBuffer(wchar_t* buffer, size_t size) {
    volatile wchar_t* ptr = buffer;
    while (size--) {
        *ptr++ = 0;
    }
}

constexpr int convertTimeToSeconds(const char* time) {
    return ((time[0] - '0') * 10 + (time[1] - '0')) * 3600 +
        ((time[3] - '0') * 10 + (time[4] - '0')) * 60 +
        ((time[6] - '0') * 10 + (time[7] - '0'));
}

constexpr int convertDateToNumber(const char* date) {
    int month = ((date[0] - 'A') ^ (date[1] - 'A') ^ (date[2] - 'A')) & 0xFF;
    int day = ((date[4] - '0') * 10 + (date[5] - '0')) & 0xFF;
    int year = ((date[7] - '0') * 1000 + (date[8] - '0') * 100 +
        (date[9] - '0') * 10 + (date[10] - '0')) & 0xFFFF;
    return (month ^ day ^ year);
}

constexpr unsigned char generateComplexSeed() {
    int timeSeed = convertTimeToSeconds(__TIME__) % 256;
    int dateSeed = convertDateToNumber(__DATE__) % 256;
    unsigned char combinedSeed = static_cast<unsigned char>((timeSeed ^ dateSeed) & 0xFF);
    combinedSeed = ((combinedSeed << 3) | (combinedSeed >> 5)) ^ 0xA5;
    return combinedSeed;
}

constexpr unsigned char XOR_SEED = generateComplexSeed();

constexpr uint64_t generateLargeSeed() {
    uint64_t timeSeed = static_cast<uint64_t>(convertTimeToSeconds(__TIME__));
    uint64_t dateSeed = static_cast<uint64_t>(convertDateToNumber(__DATE__));
    uint64_t combinedSeed = (timeSeed << 32) | dateSeed;
    combinedSeed = ((combinedSeed << 13) | (combinedSeed >> 19)) ^ (XOR_SEED ^ 100);
    return combinedSeed;
}

constexpr uint64_t LARGE_XOR_SEED = generateLargeSeed();

constexpr unsigned char ROR_VALUE = (XOR_SEED % 4) + 1;

#pragma optimize("", off)

constexpr unsigned char applyXOR(uint64_t b, unsigned char c, unsigned char seed) {
    return c ^ seed ^ b;
}

#define APPLY_ROR(c, shift) (((c) >> (shift)) | ((c) << (8 - (shift))))
#define APPLY_ROL(c, shift) (((c) << (shift)) | ((c) >> (8 - (shift))))

#define ENCRYPT_CHAR(b, c, seed) \
    APPLY_ROR(applyXOR((b), (c), static_cast<unsigned char>(seed)), ROR_VALUE)

template <typename CharT, size_t N>
struct EncryptedStringT {
    CharT encrypted_chars[N - 1];

    constexpr EncryptedStringT(const CharT(&str)[N]) : encrypted_chars{} {
        for (size_t i = 0; i < N - 1; ++i) {
            encrypted_chars[i] = static_cast<CharT>(ENCRYPT_CHAR(LARGE_XOR_SEED, static_cast<unsigned char>(str[i]), XOR_SEED));
        }
    }

    void decrypt(CharT* buffer) const {
        for (size_t i = 0; i < N - 1; ++i) {
            unsigned char decrypted_char = encrypted_chars[i];
            decrypted_char = APPLY_ROL(decrypted_char, ROR_VALUE);
            buffer[i] = static_cast<CharT>(applyXOR(LARGE_XOR_SEED, decrypted_char, XOR_SEED));
        }
        buffer[N - 1] = static_cast<CharT>(0);
    }
};

#pragma optimize("", on)

template <typename CharT, size_t N>
class DecryptedBuffer {
public:
    CharT* buffer;

    DecryptedBuffer(const EncryptedStringT<CharT, N>& encrypted) {
        buffer = static_cast<CharT*>(malloc(N * sizeof(CharT)));
        if (buffer) {
            encrypted.decrypt(buffer);
        }
    }

    ~DecryptedBuffer() {
        if (buffer) {
            clearBuffer(buffer, N);
            free(buffer);
        }
    }

    const CharT* get() const {
        return buffer;
    }
};

#define _XOR_(str) ([]() { \
    typedef typename std::remove_reference<decltype((str)[0])>::type _char1; \
    typedef typename std::remove_cv<_char1>::type CharT; \
    static constexpr EncryptedStringT<CharT, sizeof(str) / sizeof((str)[0])> encrypted{str}; \
    static DecryptedBuffer<CharT, sizeof(str) / sizeof((str)[0])> buffer{encrypted}; \
    return buffer.get(); \
}())

#endif

#pragma once
#include <string>
#include <array>
#include <cstdarg>

#pragma optimize("", on)

#define BEGIN_NAMESPACE( x ) namespace x {
#define END_NAMESPACE }

BEGIN_NAMESPACE(XorCompileTime)

constexpr auto time = __TIME__;
constexpr auto seed = static_cast<int>(time[7]) + static_cast<int>(time[6]) * 10 + static_cast<int>(time[4]) * 60 + static_cast<int>(time[3]) * 600 + static_cast<int>(time[1]) * 3600 + static_cast<int>(time[0]) * 36000;

// 1988, Stephen Park and Keith Miller
// "Random Number Generators: Good Ones Are Hard To Find", considered as "minimal standard"
// Park-Miller 31 bit pseudo-random number generator, implemented with G. Carta's optimisation:
// with 32-bit math and without division

template < int N >
struct RandomGenerator
{
private:
    static constexpr unsigned a = 16807; // 7^5
    static constexpr unsigned m = 2147483647; // 2^31 - 1

    static constexpr unsigned s = RandomGenerator< N - 1 >::value;
    static constexpr unsigned lo = a * (s & 0xFFFF); // Multiply lower 16 bits by 16807
    static constexpr unsigned hi = a * (s >> 16); // Multiply higher 16 bits by 16807
    static constexpr unsigned lo2 = lo + ((hi & 0x7FFF) << 16); // Combine lower 15 bits of hi with lo's upper bits
    static constexpr unsigned hi2 = hi >> 15; // Discard lower 15 bits of hi
    static constexpr unsigned lo3 = lo2 + hi;

public:
    static constexpr unsigned max = m;
    static constexpr unsigned value = lo3 > m ? lo3 - m : lo3;
};

template <>
struct RandomGenerator< 0 >
{
    static constexpr unsigned value = seed;
};

template < int N, int M >
struct RandomInt
{
    static constexpr auto value = RandomGenerator< N + 1 >::value % M;
};

template < int N >
struct RandomChar
{
    static const char value = static_cast<char>(1 + RandomInt< N, 0x7F - 1 >::value);
};

template < size_t N, int K, typename Char >
struct XorString
{
private:
    const char _key;
    std::array< Char, N + 1 > _encrypted;

    constexpr Char enc(Char c) const
    {
        return c ^ _key;
    }

    Char dec(Char c) const
    {
        return c ^ _key;
    }

public:
    template < size_t... Is >
    constexpr __forceinline XorString(const Char* str, std::index_sequence< Is... >) : _key(RandomChar< K >::value), _encrypted{ enc(str[Is])... }
    {
    }

    __forceinline decltype(auto) decrypt(void)
    {
        for (size_t i = 0; i < N; ++i) {
            _encrypted[i] = dec(_encrypted[i]);
        }
        _encrypted[N] = '\0';
        return _encrypted.data();
    }
};

//--------------------------------------------------------------------------------
//-- Note: XorStr will __NOT__ work directly with functions like printf.
//         To work with them you need a wrapper function that takes a const char*
//         as parameter and passes it to printf and alike.
//
//         The Microsoft Compiler/Linker is not working correctly with variadic 
//         templates!
//  
//         Use the functions below or use std::cout (and similar)!
//--------------------------------------------------------------------------------

/*
static auto w_printf = [](const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf_s(fmt, args);
    va_end(args);
};

static auto w_printf_s = [](const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf_s(fmt, args);
    va_end(args);
};

static auto w_sprintf = [](char* buf, const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsprintf(buf, fmt, args);
    va_end(args);
};

static auto w_sprintf_ret = [](char* buf, const char* fmt, ...) {
    int ret;
    va_list args;
    va_start(args, fmt);
    ret = vsprintf(buf, fmt, args);
    va_end(args);
    return ret;
};

static auto w_sprintf_s = [](char* buf, size_t buf_size, const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsprintf_s(buf, buf_size, fmt, args);
    va_end(args);
};

static auto w_sprintf_s_ret = [](char* buf, size_t buf_size, const char* fmt, ...) {
    int ret;
    va_list args;
    va_start(args, fmt);
    ret = vsprintf_s(buf, buf_size, fmt, args);
    va_end(args);
    return ret;
};
*/

//Old functions before I found out about wrapper functions.
#define XorStrOld( s ) ( XorCompileTime::XorString< sizeof(s)/sizeof(char) - 1, __COUNTER__, char >( s, std::make_index_sequence< sizeof(s)/sizeof(char) - 1>() ).decrypt() )
#define XorStrWOld( s ) ( XorCompileTime::XorString< sizeof(s)/sizeof(wchar_t) - 1, __COUNTER__, wchar_t >( s, std::make_index_sequence< sizeof(s)/sizeof(wchar_t) - 1>() ).decrypt() )

//Wrapper functions to work in all functions below
#define XorStr( s ) []{ constexpr XorCompileTime::XorString< sizeof(s)/sizeof(char) - 1, __COUNTER__, char > expr( s, std::make_index_sequence< sizeof(s)/sizeof(char) - 1>() ); return expr; }().decrypt()
#define XorStrW( s ) []{ constexpr XorCompileTime::XorString< sizeof(s)/sizeof(wchar_t) - 1, __COUNTER__, wchar_t > expr( s, std::make_index_sequence< sizeof(s)/sizeof(wchar_t) - 1>() ); return expr; }().decrypt()

END_NAMESPACE