#pragma once
#include <cstddef>
#include <cstring>
#include <string>
#include "enc_blobs.hpp"

// String/constant protection: RC4 with a per-build key split across two
// arrays (replaces the old single-byte XOR 0x55). Plaintext only exists on
// the heap for as long as the caller keeps it.

namespace obf {

inline void wipe(void* p, size_t n) {
    volatile unsigned char* v = (volatile unsigned char*)p;
    while (n--) *v++ = 0;
}

inline void build_key(unsigned char* key, size_t klen) {
    for (size_t i = 0; i < klen; i++)
        key[i] = (unsigned char)(OBK_A[i] ^ OBK_B[(i * 7 + 3) % klen]);
}

inline void rc4(const unsigned char* key, size_t klen,
                const unsigned char* in, unsigned char* out, size_t len) {
    unsigned char S[256];
    for (int i = 0; i < 256; i++) S[i] = (unsigned char)i;
    unsigned j = 0;
    for (int i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % klen]) & 0xFF;
        unsigned char t = S[i]; S[i] = S[j]; S[j] = t;
    }
    unsigned x = 0, y = 0;
    for (size_t i = 0; i < len; i++) {
        x = (x + 1) & 0xFF;
        y = (y + S[x]) & 0xFF;
        unsigned char t = S[x]; S[x] = S[y]; S[y] = t;
        out[i] = (unsigned char)(in[i] ^ S[(S[x] + S[y]) & 0xFF]);
    }
}

inline std::string dec(const unsigned char* ct, size_t len) {
    unsigned char key[32];
    build_key(key, 32);
    std::string out(len, '\0');
    if (len) rc4(key, 32, ct, (unsigned char*)out.data(), len);
    wipe(key, 32);
    return out;
}

inline void wipe_string(std::string& s) {
    if (!s.empty()) wipe(&s[0], s.size());
    s.clear();
}

} // namespace obf

// ---- Compile-time literal encryption ---------------------------------------
// K("...") keeps plaintext out of the binary: the literal is consumed entirely
// at compile time as a character pack (user-defined literal template), XOR'd
// into ciphertext (only ciphertext can reach .data/.text), decrypted once at
// runtime and cached on the heap. Requires -std=c++20.
// Example: text == K("/healthcheck")
namespace ksm {
constexpr unsigned char kc(unsigned i) {
    return (unsigned char)(0x5A + (i * 131u)) ^ (unsigned char)((i * i * 17u) + 0xC3u);
}
template <typename T, T... C>
struct Pack {
    // Phase 1 (compile time): the character pack is XOR'd into a ciphertext
    // array. volatile keeps the optimizer from folding the second XOR back
    // into plaintext constants.
    template <size_t... I>
    static const volatile char* store(std::index_sequence<I...>) {
        static const volatile char e[sizeof...(C) ? sizeof...(C) : 1] = {
            (char)((char)C ^ kc((unsigned)I))...
        };
        return e;
    }
    // Phase 2 (runtime): second XOR recovers the plaintext on the heap only.
    static std::string get() {
        const volatile char* e = store(std::index_sequence_for<decltype(C)...>{});
        const size_t n = sizeof...(C);
        std::string r(n, '\0');
        for (size_t i = 0; i < n; i++) r[i] = (char)(e[i] ^ kc((unsigned)i));
        return r;
    }
};
} // namespace ksm

template <typename T, T... C>
inline const char* operator""_k() {
    static const std::string v = ksm::Pack<T, C...>::get();
    return v.c_str();
}
#define K(lit) (lit##_k)
