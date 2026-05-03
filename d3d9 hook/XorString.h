#ifndef XOR_HPP
#define XOR_HPP

#include <type_traits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <utility>   // for std::index_sequence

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
    constexpr const char* t = __TIME__;
    constexpr const char* d = __DATE__;

    unsigned int h = (t[0] - '0') * 10u + (t[1] - '0');
    unsigned int m = (t[3] - '0') * 10u + (t[4] - '0');
    unsigned int s = (t[6] - '0') * 10u + (t[7] - '0');

    unsigned int timeSeed = (h * 3600u + m * 60u + s) & 0xFFu;

    unsigned int dateSeed =
        ((d[0] + d[1] + d[2]) ^ ((d[4] - '0') * 10u + (d[5] - '0')) ^
            ((d[7] - '0') * 1000u + (d[8] - '0') * 100u + (d[9] - '0') * 10u + (d[10] - '0'))) & 0xFFu;

    unsigned char seed = static_cast<unsigned char>(timeSeed ^ dateSeed);
    seed = static_cast<unsigned char>((seed << 3) | (seed >> 5));
    return seed;
}

constexpr uint64_t generateLargeSeed() {
    constexpr const char* t = __TIME__;
    constexpr const char* d = __DATE__;

    uint64_t h = (t[0] - '0') * 10ull + (t[1] - '0');
    uint64_t m = (t[3] - '0') * 10ull + (t[4] - '0');
    uint64_t s = (t[6] - '0') * 10ull + (t[7] - '0');

    uint64_t timeSeed = h * 3600ull + m * 60ull + s;

    uint64_t dateSeed =
        (uint64_t)(d[0] + d[1] + d[2]) ^
        (uint64_t)((d[4] - '0') * 10 + (d[5] - '0')) ^
        (uint64_t)((d[7] - '0') * 1000 + (d[8] - '0') * 100 + (d[9] - '0') * 10 + (d[10] - '0'));

    uint64_t combined = (timeSeed << 32) | dateSeed;
    return combined;
}

constexpr unsigned char seed_byte(uint64_t seed, size_t i) {
    return static_cast<unsigned char>((seed >> ((i & 7) * 8)) & 0xFF);
}

inline constexpr unsigned char XOR_SEED = generateComplexSeed() ^ __COUNTER__;
inline constexpr uint64_t LARGE_XOR_SEED = generateLargeSeed() ^ (__COUNTER__ * 0x9E3779B97F4A7C15ULL);
inline constexpr unsigned char ROR_VALUE = (generateComplexSeed() % 7) + 1;
#pragma optimize("", off)

constexpr unsigned char applyXOR(uint64_t seed64, unsigned char c, unsigned char seed8, size_t i) {
    return c ^ seed8 ^ seed_byte(seed64, i);
}

#define APPLY_ROR(c, shift) (((c) >> (shift)) | ((c) << (8 - (shift))))
#define APPLY_ROL(c, shift) (((c) << (shift)) | ((c) >> (8 - (shift))))

constexpr unsigned char rot_r8(unsigned char v, unsigned char r) {
    r &= 7;
    return (v >> r) | (v << (8 - r));
}

constexpr unsigned char rot_l8(unsigned char v, unsigned char r) {
    r &= 7;
    return (v << r) | (v >> (8 - r));
}

#define ENCRYPT_CHAR(b, c, seed) \
    APPLY_ROR(applyXOR((b), (c), static_cast<unsigned char>(seed)), ROR_VALUE)

template<typename T>
constexpr T encrypt_char(uint64_t large_seed, T ch, unsigned char xor_seed, unsigned char ror_val) {
    using U = typename std::make_unsigned<T>::type;
    U in = static_cast<U>(ch);
    U out = 0;

    for (size_t b = 0; b < sizeof(T); ++b) {
        unsigned char byte = static_cast<unsigned char>((in >> (b * 8)) & 0xFF);
        byte = applyXOR(large_seed, byte, xor_seed, b);
        byte = rot_r8(byte, ror_val);
        out |= static_cast<U>(byte) << (b * 8);
    }
    return static_cast<T>(out);
}

template<typename T>
constexpr T decrypt_char(uint64_t large_seed, T ch, unsigned char xor_seed, unsigned char ror_val) {
    using U = typename std::make_unsigned<T>::type;
    U in = static_cast<U>(ch);
    U out = 0;

    for (size_t b = 0; b < sizeof(T); ++b) {
        unsigned char byte = static_cast<unsigned char>((in >> (b * 8)) & 0xFF);
        byte = rot_l8(byte, ror_val);
        byte = applyXOR(large_seed, byte, xor_seed, b);
        out |= static_cast<U>(byte) << (b * 8);
    }
    return static_cast<T>(out);
}

// ==================== EncryptedStringT ====================

template <typename T, size_t N>
struct EncryptedStringT {
    // Seeds must be declared before encrypted_chars so they can be used in its initializer
    uint64_t large_seed;
    unsigned char xor_seed;
    unsigned char ror_val;
    T encrypted_chars[N];

    template<size_t... Is>
    constexpr EncryptedStringT(const T(&str)[N], std::index_sequence<Is...>)
        : large_seed(generateLargeSeed())
        , xor_seed(generateComplexSeed())
        , ror_val(static_cast<unsigned char>((xor_seed % 7) + 1))
        , encrypted_chars{ ((Is < N - 1) ? encrypt_char(large_seed, str[Is], xor_seed, ror_val) : T(0))... }
    {
    }

    constexpr EncryptedStringT(const T(&str)[N])
        : EncryptedStringT(str, std::make_index_sequence<N>{})
    {
    }

    void decrypt(T* buffer) const {
        for (size_t i = 0; i < N - 1; ++i) {
            buffer[i] = decrypt_char(large_seed, encrypted_chars[i], xor_seed, ror_val);
        }
        buffer[N - 1] = static_cast<T>(0);
    }
};

template<typename T>
struct EncryptedChar {
    // Seeds first, then encrypted character
    uint64_t large_seed;
    unsigned char xor_seed;
    unsigned char ror_val;
    T encrypted;

    constexpr EncryptedChar(const T ch)
        : large_seed(generateLargeSeed())
        , xor_seed(generateComplexSeed())
        , ror_val(static_cast<unsigned char>((xor_seed % 7) + 1))
        , encrypted(encrypt_char(large_seed, ch, xor_seed, ror_val))
    {
    }

    void decrypt(T* out) const {
        *out = decrypt_char(large_seed, encrypted, xor_seed, ror_val);
    }
};


#pragma optimize("", on)

// ==================== DecryptedBuffer ====================

template <typename T, size_t N>
class DecryptedBuffer {
public:
    T* buffer;

    DecryptedBuffer(const EncryptedStringT<T, N>& encrypted) {
        buffer = static_cast<T*>(malloc(N * sizeof(T)));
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

    T* get() { return buffer; }
};

// ==================== _XOR_ / _XORW_ ====================

#define _XOR_(str) ([]() { \
    constexpr size_t _len = sizeof(str) / sizeof(char); \
    if constexpr (_len == 1) { \
        return const_cast<char*>(str); \
    } else { \
        typedef typename std::remove_reference<decltype((str)[0])>::type _char1; \
        typedef typename std::remove_cv<_char1>::type CharT; \
        static constexpr EncryptedStringT<CharT, sizeof(str) / sizeof((str)[0])> encrypted{str}; \
        static DecryptedBuffer<CharT, sizeof(str) / sizeof((str)[0])> buffer{encrypted}; \
        return buffer.get(); \
    } \
}())

#define _XORW_(str) ([]() { \
    constexpr size_t _len = sizeof(str) / sizeof((str)[0]); \
    if constexpr (_len == 1) { \
        return const_cast<wchar_t*>(str); \
    } else { \
        typedef typename std::remove_reference<decltype((str)[0])>::type _char1; \
        typedef typename std::remove_cv<_char1>::type T; \
        static constexpr EncryptedStringT<T, _len> encrypted{ str }; \
        static DecryptedBuffer<T, _len> buffer{ encrypted }; \
        return buffer.get(); \
    } \
}())

#define _XORC_(ch) ([]() -> char { \
    static constexpr EncryptedChar<char> encrypted(ch); \
    static char decrypted; \
    static bool init = (encrypted.decrypt(&decrypted), true); \
    return decrypted; \
}())

#define _XORCW_(ch) ([]() -> wchar_t { \
    static constexpr EncryptedChar<wchar_t> encrypted(ch); \
    static wchar_t decrypted; \
    static bool init = (encrypted.decrypt(&decrypted), true); \
    return decrypted; \
}())

#endif