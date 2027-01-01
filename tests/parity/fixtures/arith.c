// Freestanding integer arithmetic, shifts, conversions and comparisons.
#include <stdbool.h>
#include <stdint.h>

typedef __UINTPTR_TYPE__ uword;
typedef __INTPTR_TYPE__ sword;

sword sdiv_word(sword a, sword b) {
    return a / b;
}

sword srem_word(sword a, sword b) {
    return a % b;
}

uword udiv_word(uword a, uword b) {
    return a / b;
}

uword urem_word(uword a, uword b) {
    return a % b;
}

sword div_const_s(sword a) {
    return a / 7;
}

uword div_const_u(uword a) {
    return a / 10u;
}

sword sar_var(sword a, unsigned n) {
    return a >> (n & 31u);
}

uword shl_var(uword a, unsigned n) {
    return a << (n & 31u);
}

uword shr_var(uword a, unsigned n) {
    return a >> (n & 31u);
}

sword sar_const(sword a) {
    return a >> 5;
}

sword mul_neg_not(sword a, sword b) {
    return (~a) * (-b);
}

uword bit_ops(uword a, uword b, uword c) {
    return (a & b) | (a ^ c);
}

sword widen_i8(uword a) {
    return (sword)(int8_t)a;
}

uword widen_u16(uword a) {
    return (uword)(uint16_t)a;
}

sword narrow_sext_i16(uword a) {
    return (sword)(int16_t)(a + 3u);
}

bool scmp_le(int32_t a, int32_t b) {
    return a <= b;
}

bool scmp_gt(int32_t a, int32_t b) {
    return a > b;
}

bool ucmp_le(uint32_t a, uint32_t b) {
    return a <= b;
}
