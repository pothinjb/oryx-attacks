#include "random.h"
#include <stdlib.h>     // srand
#include <time.h>       // time

// initialize random seed with current time
void seed() {
    srand(time(NULL));
}

// initialize random seed with a given value (reproducible sequence)
void seed(unsigned int value) {
    srand(value);
}

uint32_t rnd32()
{
    // rand() is in range 0-0x7fff (15 bits): bits 17..31, 2..16 and 0..1
    uint32_t v = ((uint32_t)rand()) << 17;
    v |= ((uint32_t)rand()) << 2;
    v |= (rand() & 3);
    return v;
}

void random_permutation(uint8_t* S, int N)
{
    for (int i = 0; i < N; ++i) {
        S[i] = (uint8_t)i;
    }
    for (int i = N - 1; i > 0; --i) {
        int j = rand() % (i + 1); // Fisher-Yates: j in [0, i], so S[i] may stay in place
        uint8_t c = S[i];
        S[i] = S[j];
        S[j] = c;
    }
}

void randomizer(uint8_t* buffer, int count)
{
    for (int i = 0; i < count; ++i) {
        int k = (rand() % 256);
        buffer[i] = (uint8_t)(k);
    }
}

// random key made of digits '0'-'9'
void randomizer_09(uint8_t* buffer, int count)
{
    for (int i = 0; i < count; ++i) {
        int k = (rand() % 10);
        buffer[i] = (uint8_t)('0' + k);
    }
}

// random key made of lowercase letters 'a'-'z'
void randomizer_az(uint8_t* buffer, int count)
{
    for (int i = 0; i < count; ++i) {
        int k = (rand() % 26);
        buffer[i] = (uint8_t)('a' + k);
    }
}

// random key made of uppercase letters 'A'-'Z'
void randomizer_AZ(uint8_t* buffer, int count)
{
    for (int i = 0; i < count; ++i) {
        int k = (rand() % 26);
        buffer[i] = (uint8_t)('A' + k);
    }
}

void randomizer_base64(uint8_t* buffer, int count)
{
    char base64[] = { "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" };
    for (int i = 0; i < count; ++i) {
        int k = (rand() % 64);
        buffer[i] = (uint8_t)base64[k];
    }
}