#ifndef _HEADER_CRACK_ORYX_H
#define _HEADER_CRACK_ORYX_H

#include <cstdint>
#include <functional>
#include <vector>

// ------------------------------------------------------------------ known-plaintext attack

// Searches the internal state of ORYX from the keystream z[0..count-1] (z[0] is z_1 of the book)
// and the S-box L. On success, A, B and K receive the state that generated z[last], with
// last = min(count, 25) - 1: if count >= 25, the full state at rank 25 of the book, checked against
// z[25..count-1]; otherwise a partial state, whose unknown bits are 0. pairIndex, if not null,
// receives the index i of the initial guess (H(A_1), H(B_1)) = (i >> 8, i & 0xff).
bool search_state_oryx_fibonacci(uint8_t* z, int count, uint8_t* L, uint32_t& A, uint32_t& B, uint32_t& K,
    uint32_t* pairIndex = nullptr);

bool search_state_oryx_galois(uint8_t* z, int count, uint8_t* L, uint32_t& A, uint32_t& B, uint32_t& K,
    uint32_t* pairIndex = nullptr);

// Known-plaintext attack: succeeds if the state found decrypts the rest of the ciphertext.
bool crack_oryx_fibonacci(uint8_t* ciphertext, int lengthCiphertext, uint8_t* plaintext, int lengthPlaintext, uint8_t* L);

bool crack_oryx_galois(uint8_t* ciphertext, int lengthCiphertext, uint8_t* plaintext, int lengthPlaintext, uint8_t* L);

// ------------------------------------------------------------------ ciphertext-only attack
// (section "Attaque a chiffre seul" of the book)

// High parts H(A_t), H(B_t), H(K_t) of the registers at one rank of a path of the search
struct HighParts {
    uint8_t A, B, K;
};
typedef std::vector<HighParts> HighPartsPath;

// ConsistentPath of the book for each of the 2^16 initial guesses: appends to paths the high parts
// along the first path consistent with z[0..count-1], 2 <= count <= 25, of every guess that has one.
void consistent_paths_oryx_fibonacci(uint8_t* z, int count, uint8_t* L, std::vector<HighPartsPath>& paths);

void consistent_paths_oryx_galois(uint8_t* z, int count, uint8_t* L, std::vector<HighPartsPath>& paths);

// Correspondence of the probable word: the word starts at byte p (from 1) of the message, so that
// path[t] holds the high parts of the registers at rank p + t, t = 0..N-1.
struct Correspondence {
    int position;
    HighPartsPath path;
};

// FindProbableWord (algorithm algo-oryx-mot-probable): slides the probable word along the ciphertext
// and returns the correspondences, in increasing order of position. progress(done, total), if set,
// is called after each position.
std::vector<Correspondence> find_probable_word(bool galois, const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& word, uint8_t* L, const std::function<void(int, int)>& progress = nullptr);

enum class SolveResult {
    Solved,
    Inconsistent,   // an equation 0 = 1: false correspondence
    Underdetermined // rank below 32: too few correspondences, or overlapping ones
};

// SolveKeyORYX (algorithms algo-oryx-cle-chiffre-seul and algo-oryx-solve-register): key (A0, B0, K0)
// from correspondences at disjoint positions; three are enough.
SolveResult solve_key_oryx(bool galois, const std::vector<Correspondence>& matches, int wordLength,
    uint32_t& A0, uint32_t& B0, uint32_t& K0);

// Tries SolveKeyORYX on the triples of correspondences at disjoint positions, in increasing order of
// position, until plausible(A0, B0, K0) accepts the key (the plaintext it decrypts looks right).
// used receives the indexes of the three correspondences in matches; tried and rejected, if not
// null, receive the number of triples tried and of keys refused by plausible.
bool solve_key_from_correspondences(bool galois, const std::vector<Correspondence>& matches, int wordLength,
    const std::function<bool(uint32_t, uint32_t, uint32_t)>& plausible,
    uint32_t& A0, uint32_t& B0, uint32_t& K0, int used[3], int* tried = nullptr, int* rejected = nullptr);

#endif