#include "oryx.h"
#include "crack_oryx.h"

#include <algorithm>
#include <iostream>
#include<iomanip>       // setw
#include <vector>

const int sB[] = { 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2 };
const uint32_t mA[] = { 0, 0, 0x80000000, 0x80000000, 0, 0, 0, 0, 0x80000000, 0x80000000, 0x80000000, 0x80000000 };
const uint32_t mB[] = { 0, 0x80000000, 0, 0x80000000, 0, 0x40000000, 0x80000000, 0xc0000000, 0, 0x40000000, 0x80000000, 0xc0000000 };

static uint8_t* _L;
static uint32_t _An[64];
static uint32_t _Bn[64];
static uint32_t _Kn[64];

bool is_keystream_match(uint8_t* z, int count, int offset, uint32_t A, uint32_t B, uint32_t K) {
    if (count <= 0) return false;
    uint8_t* ztest = new uint8_t[count];
    ORYX* oryx = new ORYX(false);
    oryx->init(A, B, K, _L);
    oryx->genkeystream(ztest, count);
    bool success = true;
    for (int i = 0; i < count; ++i) {
        if (ztest[i] != z[offset + i]) {
            success = false;
            break;
        }
    }
    delete oryx;
    delete[] ztest;
    return (success);
}

bool is_path_consistent(uint32_t A, uint32_t B, uint32_t K, uint8_t* z, int iter, int zcount) {
    _An[iter] = A;
    _Bn[iter] = B;
    _Kn[iter] = K;
    if (iter == 24 || iter == zcount - 1) {
        int pathLength = zcount - 25;
        if (pathLength > 0) {
            // we guess the full internal state based on at least 25 bytes,
            // so all known plaintext bytes from 25th must be decrypted successfully
            return is_keystream_match(z, pathLength, 25, _An[24], _Bn[24], _Kn[24]);
        }
        return true;
    }
    uint32_t K0 = (K >> 1); // extend K with 0
    uint32_t K1 = K0 | 0x80000000; // extend K with 1
    uint8_t HK0 = high(K0);
    uint8_t HK1 = high(K1);
    for (int j = 0; j < 12; ++j) { // for each possible extension
        uint32_t Aj = (A >> 1) | mA[j];
        uint32_t Bj = (B >> sB[j]) | mB[j];
        uint8_t HKj = (z[iter + 1] - _L[high(Aj)] - _L[high(Bj)]) & 0xff;
        if (HKj & 0x40) { // B had to be shifted twice
            if (sB[j] != 2) continue;
        } else if (sB[j] != 1)
            continue; // B had to be shifted only once
        if (HKj == HK0) {
            if (is_path_consistent(Aj, Bj, K0, z, iter + 1, zcount))
                return true;
        } else if (HKj == HK1) {
            if (is_path_consistent(Aj, Bj, K1, z, iter + 1, zcount))
                return true;
        }
    }
    return false;
}

bool search_state_oryx_fibonacci(uint8_t* z, int count, uint8_t* L, uint32_t& A, uint32_t& B, uint32_t& K,
    uint32_t* pairIndex)
{
    _L = L;
    const int last = (count < 25 ? count : 25) - 1; // index of the last byte used by the search
    for (uint32_t index = 0; index < 65536U; ++index) {
        uint32_t A1 = (index & 0xff00) << 16;
        uint32_t B1 = (index & 0x00ff) << 24;
        uint32_t K1 = ((z[0] - L[high(A1)] - L[high(B1)]) & 0xff) << 24;
        if (is_path_consistent(A1, B1, K1, z, 0, count)) {
            A = _An[last];
            B = _Bn[last];
            K = _Kn[last];
            if (pairIndex)
                *pairIndex = index;
            return true;
        }
    }
    return false;
}

void consistent_paths_oryx_fibonacci(uint8_t* z, int count, uint8_t* L, std::vector<HighPartsPath>& paths)
{
    _L = L;
    for (uint32_t index = 0; index < 65536U; ++index) {
        uint32_t A1 = (index & 0xff00) << 16;
        uint32_t B1 = (index & 0x00ff) << 24;
        uint32_t K1 = ((z[0] - L[high(A1)] - L[high(B1)]) & 0xff) << 24;
        // with count <= 25, the search stops at z[count-1]; _An.. then hold the states along the path
        if (is_path_consistent(A1, B1, K1, z, 0, count)) {
            HighPartsPath path(count);
            for (int t = 0; t < count; ++t)
                path[t] = { high(_An[t]), high(_Bn[t]), high(_Kn[t]) };
            paths.push_back(path);
        }
    }
}

bool crack_oryx_fibonacci(uint8_t* ciphertext, int lengthCiphertext, uint8_t* plaintext, int lengthPlaintext, uint8_t* L)
{
    std::vector<uint8_t> z(lengthPlaintext); // keystream (use only from known plaintext)
    for (int i = 0; i < lengthPlaintext; ++i) {
        z[i] = plaintext[i] ^ ciphertext[i];
    }

    uint32_t A, B, K;
    if (!search_state_oryx_fibonacci(z.data(), lengthPlaintext, L, A, B, K))
        return false;

    // double-check if success using full plaintext: the state found must decrypt
    // all the bytes that follow the last one used by the search
    const int next = (lengthPlaintext < 25) ? lengthPlaintext : 25;
    std::vector<uint8_t> decrypted(lengthCiphertext - next);
    ORYX oryx(false);
    oryx.init(A, B, K, L);
    oryx.encrypt(&ciphertext[next], decrypted.data(), lengthCiphertext - next);
    return std::equal(decrypted.begin(), decrypted.end(), &plaintext[next]);
}