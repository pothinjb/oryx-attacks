#ifndef _ORYX_H
#define _ORYX_H

#include <cstdint>

#define high(x) (uint8_t)(0xffU & (x >> 24)) // leftmost byte of a uint32_t word

class ORYX {
public:
	// feedback of a step: K with fK, A with f1 or f2, B with fB
	enum class Feedback { K, A1, A2, B };

	// If lsfrModeGalois is set, then the bitstream satisfies the specifications (registers A & B are shift up, while K is shift down)
	// Otherwise (unofficial bitstreaming), we use the same fibonacci stepper for both A, B and K
	ORYX(const bool lsfrModeGalois);

	// One step of a register alone, which is a linear map of GF(2)^32 (unlike stepK,
	// it does not reset K from 0 to 0x31415926)
	static uint32_t stepRegister(const bool galois, const Feedback feedback, const uint32_t X);

	void init(const uint32_t A, const uint32_t B, const uint32_t K, const uint32_t LSEED);
	void init(const uint32_t A, const uint32_t B, const uint32_t K, const uint8_t* L0);

	void encrypt(uint8_t* dataIn, uint8_t* dataOut, const int length);

	void genkeystream(uint8_t* outZ, const int count);
	void exportsbox(uint8_t* buffer);

	// Undoes count iterations (section "Retrouver la cle" of the book): B moves back once
	// or twice (k30), then A with f1 or f2 (k31), then K. An iteration that reset K from 0 to
	// 0x31415926 is undone as 0x31415926, which gives the same keystream as 0.
	void rewind(const int count);
	void getstate(uint32_t& outA, uint32_t& outB, uint32_t& outK) const;

private:
	uint32_t A;
	uint32_t B;
	uint32_t K;
	uint8_t L[256];

	void stepK();
	void stepA();
	void stepB();

	void stepBackK();
	void stepBackA();
	void stepBackB();

	bool isGalois;
};

#endif
