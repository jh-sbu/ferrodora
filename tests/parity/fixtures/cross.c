// Freestanding leaf functions. Use pointer-sized words even on LLP64.
typedef __UINTPTR_TYPE__ word;
typedef __INTPTR_TYPE__ signed_word;

word mix_ten(word a, word b, word c, word d, word e,
             word f, word g, word h, word i, word j) {
    return a ^ b ^ c ^ d ^ e ^ f ^ g ^ h ^ i ^ j;
}

#if __SIZEOF_POINTER__ == 8
typedef int half_word;
#else
typedef short half_word;
#endif

signed_word extend_signed(half_word value) {
    return value;
}

_Bool is_below(word a, word b) {
    return a < b;
}

word read_word(const word *p) {
    return *p;
}

void write_word(unsigned *p, unsigned value) {
    *p = value;
}

unsigned *store_and_return(unsigned *p, unsigned value) {
    *p = value;
    return p;
}

word add_words(word a, word b) {
    return a + b;
}

word difference(word a, word b) {
    return a - b;
}
