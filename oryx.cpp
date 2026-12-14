#include "oryx.h"

#include <stdio.h>
#include <iostream>
#include <iomanip>

#define mFK		0x8ce56011L
#define mFA1	0xdb710641L
#define mFA2	0xc3e887e1L
#define mFB		0xa4031803L

// galois masks: A and B are shifted up, K is shifted down
#define gFK		0xc672b008u
#define gFA1	0x04c11db7u
#define gFA2	0x0fc22f87u
#define gFB		0x8031804bu

// parity of the bits of y
static uint32_t parity(uint32_t y)
{
	y ^= (y >> 16);
	y ^= (y >> 8);
	y ^= (y >> 4);
	y ^= (y >> 2);
	y ^= (y >> 1);
	return y & 1;
}

// fibonacci stepper
// the register is shift down (less signicant bit - pos 0 is the discarded bit)
// and the discarded bit is reinjected in the most significant bit (position 31)
uint32_t step_fibonacci(uint32_t X, uint32_t mask)
{
	return (X >> 1) | (parity(X & mask) << 31);
}

// fibonacci stepper, backward: bits 30..0 of X are bits 31..1 of the previous state, and the
// discarded bit x0 is the reinjected bit x'31 xor the parity of the other tapped bits
// (bit 0 of the mask is always set)
static uint32_t step_fibonacci_backward(uint32_t X, uint32_t mask)
{
	const uint32_t previous = X << 1; // bit 0 to be found
	return previous | ((X >> 31) ^ parity(previous & mask));
}

// galois stepper of A and B, backward: bit 0 of the mask is set, so bit 0 of X is
// the bit shifted out of position 31 by the forward step
static uint32_t galois_step_backward(uint32_t X, uint32_t mask)
{
	const uint32_t bit31 = X & 1;
	if (bit31)
		X ^= mask;
	return (X >> 1) | (bit31 << 31);
}

// galois stepper of K, backward: bit 31 of the mask is set, so bit 31 of K is
// the bit shifted out of position 0 by the forward step
static uint32_t galois_step_backward_K(uint32_t K)
{
	const uint32_t bit0 = K >> 31;
	if (bit0)
		K ^= gFK;
	return (K << 1) | bit0;
}

// galois stepper of A and B (shift up): the bit shifted out of position 31 selects the feedback mask
static uint32_t galois_step(uint32_t X, uint32_t mask)
{
	return (X & 0x80000000u) ? (X << 1) ^ mask : X << 1;
}

// galois stepper of K (shift down): the bit shifted out of position 0 selects the feedback mask
static uint32_t galois_step_K(uint32_t K)
{
	return (K & 1) ? (K >> 1) ^ gFK : K >> 1;
}

uint32_t ORYX::stepRegister(const bool galois, const Feedback feedback, const uint32_t X)
{
	switch (feedback) {
	case Feedback::K:
		return galois ? galois_step_K(X) : step_fibonacci(X, mFK);
	case Feedback::A1:
		return galois ? galois_step(X, gFA1) : step_fibonacci(X, mFA1);
	case Feedback::A2:
		return galois ? galois_step(X, gFA2) : step_fibonacci(X, mFA2);
	default:
		return galois ? galois_step(X, gFB) : step_fibonacci(X, mFB);
	}
}

ORYX::ORYX(const bool lsfrModeGalois) {
	isGalois = lsfrModeGalois;
	A = 0;
	B = 0;
	K = 0;
	for (int i = 0; i < 256; ++i) { // initialize the S-box to identity
		L[i] = (uint8_t)i;
	}
}

void ORYX::init(const uint32_t A0, const uint32_t B0, const uint32_t K0, const uint32_t LSEED) {
	// build the S-box L from LSEED (algorithm algo-oryx-table-L of the book)
	for (int i = 0; i < 256; ++i) {
		L[i] = (uint8_t)i;
	}
	K = LSEED;
	for (int i = 0; i < 256; ++i) {
		stepK();
		int j = high(K); // use high octet of K to permute 0 through 255
		uint8_t temp = L[i];
		L[i] = L[j];
		L[j] = temp;
	}
	// set the registers
	A = A0;
	B = B0;
	K = K0;
}

void ORYX::init(const uint32_t A0, const uint32_t B0, const uint32_t K0, const uint8_t* L0) {
	A = A0;
	B = B0;
	K = K0;
	for (int i = 0; i < 256; ++i) {
		L[i] = L0[i];
	}
}

void ORYX::stepK()
{
	if (K == 0)
		K = 0x31415926;
	K = stepRegister(isGalois, Feedback::K, K);
}

void ORYX::stepA()
{
	// k31 = (new) high order bit of K selects the feedback
	A = stepRegister(isGalois, (K & 0x80000000u) ? Feedback::A1 : Feedback::A2, A);
}

void ORYX::stepB()
{
	const int trips = (K & 0x40000000u) ? 2 : 1; // test k30
	for (int i = 0; i < trips; ++i)
		B = stepRegister(isGalois, Feedback::B, B);
}

void ORYX::encrypt(uint8_t* dataIn, uint8_t* dataOut, const int length) {
	for (int i = 0; i < length; ++i) {
		// bytestream generation
		stepK();
		stepA();
		stepB();
		uint8_t z = (high(K) + L[high(A)] + L[high(B)]) & 0xff;
		// xor-output
		dataOut[i] = dataIn[i] ^ z;
		/*
		std::cout << "A" << std::dec << (int)(i) << "=0x" << std::hex << A << '\t';
		std::cout << "B" << std::dec << (int)(i) << "=0x" << std::hex << B << '\t';
		std::cout << "K" << std::dec << (int)(i) << "=0x" << std::hex << K << '\n';
		*/	
	}
}

// bytestream generation
void ORYX::genkeystream(uint8_t* outZ, const int count) {
	for (int i = 0; i < count; ++i) {
		stepK();
		stepA();
		stepB();
		outZ[i] = (high(K) + L[high(A)] + L[high(B)]) & 0xff;
	}
}

// copy the content of the sbox L to buffer
void ORYX::exportsbox(uint8_t* buffer) {
	for (int i = 0; i < 256; ++i) {
		buffer[i] = L[i];
	}
}

// the steps back read k31 and k30 in K before it moves back:
// the state of K after its step drives the steps of A and B
void ORYX::stepBackK()
{
	if (isGalois)
		K = galois_step_backward_K(K);
	else
		K = step_fibonacci_backward(K, mFK);
}

void ORYX::stepBackA()
{
	if (isGalois)
		A = galois_step_backward(A, (K & 0x80000000u) ? gFA1 : gFA2);
	else
		A = step_fibonacci_backward(A, (K & 0x80000000u) ? mFA1 : mFA2);
}

void ORYX::stepBackB()
{
	const int trips = (K & 0x40000000u) ? 2 : 1; // test k30
	for (int i = 0; i < trips; ++i) {
		if (isGalois)
			B = galois_step_backward(B, gFB);
		else
			B = step_fibonacci_backward(B, mFB);
	}
}

// an iteration is undone in the reverse order of stepK, stepA, stepB
void ORYX::rewind(const int count) {
	for (int i = 0; i < count; ++i) {
		stepBackB();
		stepBackA();
		stepBackK();
	}
}

void ORYX::getstate(uint32_t& outA, uint32_t& outB, uint32_t& outK) const {
	outA = A;
	outB = B;
	outK = K;
}