// Freestanding ILP32 functions. Each entry is analyzed independently.
typedef unsigned int word;

word mix_eight(word a, word b, word c, word d, word e, word f, word g, word h) {
    return a ^ b ^ c ^ d ^ e ^ f ^ g ^ h;
}

int extend_signed(short value) {
    return value;
}

_Bool is_below(unsigned a, unsigned b) {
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
