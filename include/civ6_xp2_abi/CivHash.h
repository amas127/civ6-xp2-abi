#pragma once

// Clean-room C++17/C++20 IEEE 802.3 CRC-32 identifier hash (MakeHash).
//
// Parameters:
//   - Reflected polynomial: 0xEDB88320
//   - Initial CRC value:    0xFFFFFFFF
//   - Final XOR:            none (0x00000000)
//   - Null input:           nullptr -> 0u
//
// Features:
//   - Compile-time constexpr evaluation + runtime Slicing-by-8 acceleration.
//   - Zero static destructors (all lookup tables are inline constexpr in .rdata).
//   - Optional libdeflate runtime backend when CIV6_XP2_ABI_USE_LIBDEFLATE is defined.

#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(__cplusplus) && __cplusplus >= 202002L
#include <type_traits>
#endif

#ifdef CIV6_XP2_ABI_USE_LIBDEFLATE
#include "libdeflate.h"
#endif

namespace civ6_xp2_abi {

namespace detail {

struct Crc32SlicingTables {
    uint32_t entry[8][256];
};

constexpr Crc32SlicingTables BuildCrc32SlicingTables() noexcept {
    Crc32SlicingTables t{};
    for (uint32_t i = 0u; i < 256u; ++i) {
        uint32_t c = i;
        for (int b = 0; b < 8; ++b) {
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        }
        t.entry[0][i] = c;
    }
    for (std::size_t k = 1u; k < 8u; ++k) {
        for (uint32_t i = 0u; i < 256u; ++i) {
            const uint32_t prev = t.entry[k - 1u][i];
            t.entry[k][i] = (prev >> 8) ^ t.entry[0][prev & 0xFFu];
        }
    }
    return t;
}

inline constexpr Crc32SlicingTables kCrc32Tables = BuildCrc32SlicingTables();

inline constexpr bool IsLittleEndianHost() noexcept {
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__)
    return __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__;
#elif defined(_WIN32) || defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86) || defined(__aarch64__)
    return true;
#else
    return false;
#endif
}

inline constexpr bool IsConstantEvaluated() noexcept {
#if defined(__cpp_lib_is_constant_evaluated) && __cpp_lib_is_constant_evaluated >= 201811L
    return std::is_constant_evaluated();
#elif defined(__has_builtin)
#if __has_builtin(__builtin_is_constant_evaluated)
    return __builtin_is_constant_evaluated();
#else
    return true;
#endif
#elif defined(_MSC_VER) && _MSC_VER >= 1925
    return __builtin_is_constant_evaluated();
#else
    return true;
#endif
}

constexpr uint32_t MakeHashConstexprBytes(const char* str, std::size_t len) noexcept {
    if (!str) return 0u;
    uint32_t h = 0xFFFFFFFFu;
    for (std::size_t i = 0u; i < len; ++i) {
        const uint32_t b = static_cast<uint32_t>(static_cast<unsigned char>(str[i]));
        h = (h >> 8) ^ kCrc32Tables.entry[0][(h ^ b) & 0xFFu];
    }
    return h;
}

constexpr uint32_t MakeHashConstexprCstr(const char* str) noexcept {
    if (!str) return 0u;
    uint32_t h = 0xFFFFFFFFu;
    for (std::size_t i = 0u; str[i] != '\0'; ++i) {
        const uint32_t b = static_cast<uint32_t>(static_cast<unsigned char>(str[i]));
        h = (h >> 8) ^ kCrc32Tables.entry[0][(h ^ b) & 0xFFu];
    }
    return h;
}

inline uint32_t MakeHashRuntimeBytes(const uint8_t* p, std::size_t len) noexcept {
    if (!p) return 0u;
#ifdef CIV6_XP2_ABI_USE_LIBDEFLATE
    return ~libdeflate_crc32(0u, p, len);
#else
    uint32_t h = 0xFFFFFFFFu;
    const auto& t = kCrc32Tables.entry;
    if constexpr (IsLittleEndianHost()) {
        while (len >= 8u) {
            uint32_t lo = 0u;
            uint32_t hi = 0u;
            std::memcpy(&lo, p, 4u);
            std::memcpy(&hi, p + 4u, 4u);
            h ^= lo;
            h = t[7][h & 0xFFu] ^
                t[6][(h >> 8) & 0xFFu] ^
                t[5][(h >> 16) & 0xFFu] ^
                t[4][(h >> 24) & 0xFFu] ^
                t[3][hi & 0xFFu] ^
                t[2][(hi >> 8) & 0xFFu] ^
                t[1][(hi >> 16) & 0xFFu] ^
                t[0][(hi >> 24) & 0xFFu];
            p += 8u;
            len -= 8u;
        }
        if (len >= 4u) {
            uint32_t lo = 0u;
            std::memcpy(&lo, p, 4u);
            h ^= lo;
            h = t[3][h & 0xFFu] ^
                t[2][(h >> 8) & 0xFFu] ^
                t[1][(h >> 16) & 0xFFu] ^
                t[0][(h >> 24) & 0xFFu];
            p += 4u;
            len -= 4u;
        }
    }
    while (len > 0u) {
        h = (h >> 8) ^ t[0][(h ^ static_cast<uint32_t>(*p++)) & 0xFFu];
        --len;
    }
    return h;
#endif
}

}  // namespace detail

// Runtime Slicing-by-8 (or libdeflate) CRC-32 over raw bytes (nullptr -> 0u).
inline uint32_t MakeHashBytes(const uint8_t* data, std::size_t len) noexcept {
    return detail::MakeHashRuntimeBytes(data, len);
}

// Runtime Slicing-by-8 (or libdeflate) CRC-32 over a NUL-terminated string (nullptr -> 0u).
inline uint32_t MakeHashRuntime(const char* str) noexcept {
    if (!str) return 0u;
    return detail::MakeHashRuntimeBytes(reinterpret_cast<const uint8_t*>(str), std::strlen(str));
}

// Compile-time / runtime CRC-32 over a sized string (nullptr -> 0u).
constexpr uint32_t MakeHash(const char* str, std::size_t len) noexcept {
    if (!str) return 0u;
    if (detail::IsConstantEvaluated()) {
        return detail::MakeHashConstexprBytes(str, len);
    }
    return detail::MakeHashRuntimeBytes(reinterpret_cast<const uint8_t*>(str), len);
}

// Compile-time / runtime CRC-32 over a NUL-terminated string (nullptr -> 0u).
constexpr uint32_t MakeHash(const char* str) noexcept {
    if (!str) return 0u;
    if (detail::IsConstantEvaluated()) {
        return detail::MakeHashConstexprCstr(str);
    }
    return detail::MakeHashRuntimeBytes(reinterpret_cast<const uint8_t*>(str), std::strlen(str));
}

// Compile-time self-check against standard IEEE 802.3 CRC-32 vectors (without final XOR).
static_assert(MakeHash(nullptr) == 0u, "MakeHash(nullptr) must return 0");
static_assert(MakeHash("") == 0xFFFFFFFFu, "MakeHash(\"\") must equal 0xFFFFFFFF");
static_assert(MakeHash("123456789") == 0x340BC6D9u, "MakeHash(\"123456789\") must equal 0x340BC6D9");
static_assert(MakeHash("123456789", 9u) == 0x340BC6D9u, "Sized MakeHash(\"123456789\", 9) mismatch");

}  // namespace civ6_xp2_abi
