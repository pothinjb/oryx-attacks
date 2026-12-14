#ifndef _RANDOM_H
#define _RANDOM_H

#include <cstdint>

uint32_t rnd32();

void random_permutation(uint8_t* S, int N);

void randomizer(uint8_t* buffer, int count);
void randomizer_09(uint8_t* buffer, int count);
void randomizer_az(uint8_t* buffer, int count);
void randomizer_AZ(uint8_t* buffer, int count);
void randomizer_base64(uint8_t* buffer, int count);

void seed();                    // initialize random seed with current time
void seed(unsigned int value);  // initialize random seed with a given value

#endif
