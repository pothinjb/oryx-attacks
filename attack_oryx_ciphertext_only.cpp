// Ciphertext-only attack against ORYX (section "Attaque a chiffre seul" of the book):
// - FindProbableWord: the probable word slides along the ciphertext; at each position, the depth-first
//   search of the known-plaintext attack, stopped at the N-th byte, gives the correspondences;
// - SolveKeyORYX and SolveRegister: along the correspondences, the high parts of the registers are
//   linear functions of the key over GF(2); K is solved first, then A and B.

#include "oryx.h"
#include "crack_oryx.h"

#include <algorithm>
#include <utility>

namespace {

// Equation over GF(2): parity(row & X0) = rhs
struct Equation {
    uint32_t row;
    uint32_t rhs;
};

// Gauss-Jordan elimination of an overdetermined system: the pivot of each column is searched among all
// the remaining equations (GF2GaussianSolve of the book needs a square invertible matrix).
SolveResult gf2_solve(std::vector<Equation> eqs, uint32_t& x)
{
    size_t rank = 0;
    for (int col = 0; col < 32; ++col) {
        size_t pivot = rank;
        while (pivot < eqs.size() && !((eqs[pivot].row >> col) & 1u))
            ++pivot;
        if (pivot == eqs.size())
            continue; // no pivot: this bit of X0 is free
        std::swap(eqs[rank], eqs[pivot]);
        for (size_t i = 0; i < eqs.size(); ++i) {
            if (i != rank && ((eqs[i].row >> col) & 1u)) {
                eqs[i].row ^= eqs[rank].row;
                eqs[i].rhs ^= eqs[rank].rhs;
            }
        }
        ++rank;
    }
    // the equations beyond the rank are reduced to 0 = rhs
    for (size_t i = rank; i < eqs.size(); ++i) {
        if (eqs[i].rhs)
            return SolveResult::Inconsistent;
    }
    if (rank < 32)
        return SolveResult::Underdetermined;
    // full rank: every column has a pivot, and equation i is reduced to x_i = rhs
    x = 0;
    for (int i = 0; i < 32; ++i)
        x |= eqs[i].rhs << i;
    return SolveResult::Solved;
}

// SolveRegister (algorithm algo-oryx-solve-register). step(s, X) advances the register from rank s-1
// to rank s. The step being linear, column c of M_s (X_s = M_s X_0) is the state reached from the basis
// vector e_c: the matrices come from the steppers of the cipher itself.
template <typename Step>
SolveResult solve_register(const std::vector<Correspondence>& matches, int wordLength, int lastRank,
    uint8_t HighParts::* part, Step step, uint32_t& x0)
{
    uint32_t column[32];
    for (int c = 0; c < 32; ++c)
        column[c] = 1u << c;
    std::vector<Equation> eqs;
    for (int s = 1; s <= lastRank; ++s) {
        for (int c = 0; c < 32; ++c)
            column[c] = step(s, column[c]);
        for (const Correspondence& m : matches) {
            if (s < m.position || s >= m.position + wordLength)
                continue; // rank not covered by this correspondence
            const uint32_t h = m.path[s - m.position].*part; // H(X_s)
            for (int b = 24; b < 32; ++b) { // one equation per bit of H(X_s): row b of M_s
                uint32_t row = 0;
                for (int c = 0; c < 32; ++c)
                    row |= ((column[c] >> b) & 1u) << c;
                eqs.push_back({ row, (h >> (b - 24)) & 1u });
            }
        }
    }
    return gf2_solve(eqs, x0);
}

bool disjoint(const Correspondence& a, const Correspondence& b, int wordLength)
{
    const int gap = a.position - b.position;
    return gap >= wordLength || -gap >= wordLength;
}

} // namespace

std::vector<Correspondence> find_probable_word(bool galois, const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& word, uint8_t* L, const std::function<void(int, int)>& progress)
{
    const int N = static_cast<int>(word.size());
    const int positions = static_cast<int>(ciphertext.size()) - N + 1;
    std::vector<Correspondence> matches;
    std::vector<uint8_t> z(N);
    std::vector<HighPartsPath> paths;
    for (int p = 1; p <= positions; ++p) {
        for (int t = 0; t < N; ++t)
            z[t] = ciphertext[p - 1 + t] ^ word[t]; // keystream if the word starts at byte p
        paths.clear();
        if (galois)
            consistent_paths_oryx_galois(z.data(), N, L, paths);
        else
            consistent_paths_oryx_fibonacci(z.data(), N, L, paths);
        for (HighPartsPath& path : paths)
            matches.push_back({ p, std::move(path) });
        if (progress)
            progress(p, positions);
    }
    return matches;
}

SolveResult solve_key_oryx(bool galois, const std::vector<Correspondence>& matches, int wordLength,
    uint32_t& A0, uint32_t& B0, uint32_t& K0)
{
    int lastRank = 0; // s_max
    for (const Correspondence& m : matches)
        lastRank = std::max(lastRank, m.position + wordLength - 1);

    // K evolves on its own
    SolveResult result = solve_register(matches, wordLength, lastRank, &HighParts::K,
        [galois](int, uint32_t X) { return ORYX::stepRegister(galois, ORYX::Feedback::K, X); }, K0);
    if (result != SolveResult::Solved)
        return result;

    // K known: k31 and k30 of K_s give the steps of A and B at each rank
    std::vector<uint32_t> Ks(lastRank + 1);
    Ks[0] = K0;
    for (int s = 1; s <= lastRank; ++s)
        Ks[s] = ORYX::stepRegister(galois, ORYX::Feedback::K, Ks[s - 1]);

    result = solve_register(matches, wordLength, lastRank, &HighParts::A,
        [galois, &Ks](int s, uint32_t X) {
            const ORYX::Feedback f = (Ks[s] & 0x80000000u) ? ORYX::Feedback::A1 : ORYX::Feedback::A2;
            return ORYX::stepRegister(galois, f, X);
        }, A0);
    if (result != SolveResult::Solved)
        return result;

    return solve_register(matches, wordLength, lastRank, &HighParts::B,
        [galois, &Ks](int s, uint32_t X) {
            X = ORYX::stepRegister(galois, ORYX::Feedback::B, X);
            if (Ks[s] & 0x40000000u) // B moves twice
                X = ORYX::stepRegister(galois, ORYX::Feedback::B, X);
            return X;
        }, B0);
}

bool solve_key_from_correspondences(bool galois, const std::vector<Correspondence>& matches, int wordLength,
    const std::function<bool(uint32_t, uint32_t, uint32_t)>& plausible,
    uint32_t& A0, uint32_t& B0, uint32_t& K0, int used[3], int* tried, int* rejected)
{
    const int n = static_cast<int>(matches.size());
    int ntried = 0;
    int nrejected = 0;
    bool found = false;
    for (int i = 0; i < n && !found; ++i) {
        for (int j = i + 1; j < n && !found; ++j) {
            if (!disjoint(matches[i], matches[j], wordLength))
                continue;
            for (int k = j + 1; k < n && !found; ++k) {
                if (!disjoint(matches[i], matches[k], wordLength) || !disjoint(matches[j], matches[k], wordLength))
                    continue;
                ++ntried;
                const std::vector<Correspondence> triple = { matches[i], matches[j], matches[k] };
                uint32_t a = 0, b = 0, c = 0;
                if (solve_key_oryx(galois, triple, wordLength, a, b, c) != SolveResult::Solved)
                    continue; // a false correspondence makes a system inconsistent
                if (!plausible(a, b, c)) {
                    ++nrejected;
                    continue;
                }
                A0 = a;
                B0 = b;
                K0 = c;
                used[0] = i;
                used[1] = j;
                used[2] = k;
                found = true;
            }
        }
    }
    if (tried)
        *tried = ntried;
    if (rejected)
        *rejected = nrejected;
    return found;
}
