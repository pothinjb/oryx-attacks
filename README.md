# ORYX attacks

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![C++](https://img.shields.io/badge/language-C%2B%2B-00599C.svg)
![Python 3](https://img.shields.io/badge/Python-3-3776AB.svg)

Companion code for the ORYX chapter of the book *Cryptanalyse pratique* (in French): the ORYX stream cipher, the known-plaintext attack of Wagner et al., key recovery, and a ciphertext-only attack.

## ORYX in a nutshell

ORYX is a stream cipher proposed by the TIA (*Telecommunications Industry Association*) to protect data transmissions in North American digital cellular telephony. It combines three 32-bit linear feedback shift registers (LFSRs), `A`, `B` and `K`, with a substitution table `L`, a permutation of the 256 byte values built from a seed `RAND`.

At each iteration, `K` steps once, then `A` steps once (with the polynomial f1 or f2, depending on bit 31 of `K`), then `B` steps once or twice (depending on bit 30 of `K`). The generator then outputs the byte

```
z = H(K) + L[H(A)] + L[H(B)]  mod 256
```

where `H(x)` is the most significant byte of `x`. The key is the initial state `(A0, B0, K0)` of the registers, 96 bits in all; the table `L` is assumed to be known to the attacker.

The code implements two configurations of the registers:

- **Galois**: follows the specification (`A` and `B` shift up, `K` shifts down);
- **Fibonacci**: an unofficial variant in which all three registers use the same Fibonacci step. This is the configuration of the book's detailed example.

The attack works in both configurations.

## What the program does

`ORYX-Cracker` has three modes.

1. **Success rate** (default mode). Each simulation encrypts a random 64-byte plaintext under a random key and a random table `L`, then recovers the state of the registers from the first `N` bytes of known plaintext. The attack succeeds if the recovered state decrypts the remaining bytes. This is the guess-and-determine attack of Wagner et al.: 2<sup>16</sup> guesses of `H(A1)` and `H(B1)`, each extended by a depth-first search. With `N ≥ 25` bytes, the state is fully determined.
2. **Key recovery** (`-r`). The program finds the state of the registers at rank 25 from a keystream, then steps the registers back 25 iterations to the key `(A0, B0, K0)`.
3. **Ciphertext-only attack** (`-c`). A probable word (`login: ` by default) slides along the ciphertext; each position where a path of the search survives every byte of the word gives a correspondence. Three correspondences at disjoint positions give the key by Gaussian elimination over GF(2). A key is accepted if at least 90% of the bytes it decrypts are printable ASCII characters.

## Repository contents

| File | Purpose |
|---|---|
| `oryx.h`, `oryx.cpp` | the ORYX cipher: register steps (Galois and Fibonacci), construction of the table `L`, stepping the registers back |
| `crack_oryx.h` | interface of the attacks |
| `attack_oryx_fibonacci.cpp` | known-plaintext attack, Fibonacci configuration |
| `attack_oryx_galois.cpp` | known-plaintext attack, Galois configuration |
| `attack_oryx_ciphertext_only.cpp` | ciphertext-only attack: probable word, then solving over GF(2) |
| `random.h`, `random.cpp` | random generator of the simulations |
| `main.cpp` | the `ORYX-Cracker` program: command line and the three modes |
| `exemple_oryx.py` | recomputes in Python every value of the book's detailed example |
| `oryx.sln`, `crypto.vcxproj`, `crypto.vcxproj.filters` | Visual Studio solution |

## Building

The code is standard C++ with no dependencies. Build with optimizations (Release configuration, or `-O2`) before running simulations.

### Windows (Visual Studio)

Open `oryx.sln` in Visual Studio 2022 or later, with the *Desktop development with C++* workload. Select the **Release | x64** configuration, then *Build Solution*. The executable is written to `x64\Release\ORYX-Cracker.exe`.

From the command line, in a *Developer PowerShell for VS*:

```
msbuild oryx.sln -p:Configuration=Release -p:Platform=x64
```

### Linux, macOS

```
g++ -std=c++17 -O2 -o ORYX-Cracker *.cpp
```

`clang++` takes the same options.

## Usage

`ORYX-Cracker --help` lists every option. The durations below are orders of magnitude on a recent desktop PC.

| Command | Effect | Duration |
|---|---|---|
| `ORYX-Cracker -r` | recovers the key of the book's detailed example | 2 s |
| `ORYX-Cracker -c` | ciphertext-only attack on a demonstration text that contains `login: ` three times | 5 s |
| `ORYX-Cracker -c -m galois --word Password:` | the same attack, in the Galois configuration, with another probable word | 25 s |
| `ORYX-Cracker -m galois -n 25 -t 1` | a single known-plaintext attack, in the Galois configuration | 1 s |
| `ORYX-Cracker` | success rate for `N = 26`, with 10,000 simulations per configuration | a few minutes |
| `ORYX-Cracker -n 21-30 -t 100000` | protocol of the book's results table | 4 h |

Example: recovering the key of the detailed example.

```
$ ORYX-Cracker -r
ORYX-Cracker: key recovery, fibonacci configuration, example of the book
S-box seed     RAND = 0xa54ff53a
keystream      z1..z32 = 0d f9 c7 46 cc e6 88 2c 82 4d 24 f1 7b ce 02 84
                         f2 2c 29 23 a8 90 e8 56 bd 42 41 c3 46 04 33 f8
initial guess  i = 0xb55d, H(A1) = b5, H(B1) = 5d
state t=25     A25 = 0x97a43bb5  B25 = 0x44ee691e  K25 = 0xcd0b651e
prediction     z26..z32 = 42 41 c3 46 04 33 f8 (matches the keystream)
key            A0 = 0x6a09e667  B0 = 0xbb67ae85  K0 = 0x3c6ef372
check          the key generates z1..z32: yes
               key of the book: recovered
```

### Attacking your own data

- Key recovery from at least 25 bytes of keystream `z = plaintext xor ciphertext`:

  ```
  ORYX-Cracker -r -m galois --lseed 0x1234abcd --keystream "0d f9 c7 46 ..."
  ```

- Ciphertext-only attack:

  ```
  ORYX-Cracker -c --lseed 0x1234abcd --ciphertext "8a 3f ..." --word "login: "
  ```

  The probable word is 7 to 25 bytes long; it accepts the escapes `\n`, `\r`, `\t`, `\\` and `\xHH`.

### Reproducibility of the simulations

Each run (configuration, `N`) restarts from the seed printed at the top of the output, so every run uses the same keys; `-s <seed>` replays a run. Since the keys come from `rand()`, the same seed gives the same keys only with the same compiler and C library: the percentages vary slightly from one platform to another.

## The detailed example script

`exemple_oryx.py` reimplements ORYX in the Fibonacci configuration, and the attack, in Python, independently of the C++ code. It prints every value of the section "Exemple détaillé" of the book (in French, like the book):

- the keystream bytes `z1` to `z32` generated by the key of the example;
- the computation of `H(K1)` for the right pair `(H(A1), H(B1))`;
- the twelve extensions of the first iteration, for the right pair and for a wrong pair;
- the high parts of the registers along the path kept by the search, and its branchings;
- the number of consistent paths after each projection;
- the full state at `t = 25`, then the key recovered by stepping the registers back.

```
python exemple_oryx.py
```

Python 3, no dependencies, a few seconds. Changing the key at the top of the script changes every number of the example.

## Mapping to the book

The code comments cite the sections and algorithms of the ORYX chapter by their French titles.

| Book | Code |
|---|---|
| Construction of the table `L` | `ORYX::init`, in `oryx.cpp` |
| Algorithms "attaque" and "IsConsistent" | `search_state_oryx_fibonacci`, `search_state_oryx_galois` and `is_path_consistent` |
| Table "Bits entrants dans la partie haute des registres A et B" (bits entering the high part of registers A and B) | arrays `sB`, `mA` and `mB` of `attack_oryx_fibonacci.cpp` |
| Section "Retrouver la clé" (key recovery) | `ORYX::rewind`, in `oryx.cpp` |
| Section "Exemple détaillé" (detailed example) | `exemple_oryx.py` and `ORYX-Cracker -r` |
| Section "Résultats expérimentaux" (experimental results) | default mode of `ORYX-Cracker` |
| Section "Attaque à chiffré seul" (ciphertext-only attack): FindProbableWord | `find_probable_word` |
| SolveKeyORYX and SolveRegister | `solve_key_oryx` and `solve_register`, in `attack_oryx_ciphertext_only.cpp` |

## Reference

D. Wagner, L. Simpson, E. Dawson, J. Kelsey, W. Millan and B. Schneier, "Cryptanalysis of ORYX", *Selected Areas in Cryptography (SAC '98)*, LNCS 1556, Springer, 1999.

## License

Released under the [MIT License](LICENSE).
