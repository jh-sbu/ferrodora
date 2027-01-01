#include <stdint.h>

/* Nested if / else-if / else branches. */
int32_t classify_nested(int32_t x, int32_t y) {
    if (x < 0) {
        if (y < 0) {
            return (x * 3) - y;
        } else if (y == 0) {
            return (x ^ 0x55) + 7;
        } else {
            return (x + y) * 5;
        }
    } else if (x == 0) {
        if (y > 10) {
            return y - 10;
        } else {
            return (y * 2) + 1;
        }
    } else {
        if (x > y) {
            return (x - y) ^ 0x13;
        } else {
            return (y - x) + 0x29;
        }
    }
}

/* Conditional select / ternary (compiles to cmov at -O1..-O3). */
int32_t clamp_cmov(int32_t x, int32_t lo, int32_t hi) {
    int32_t v = x < lo ? lo : x;
    return v > hi ? hi : v;
}

/* Short-circuit && and || where the guarded division cannot be speculated. */
uint32_t short_circuit(uint32_t a, uint32_t b, uint32_t c) {
    if ((b != 0u && (a / b) > 3u) || ((c & 1u) != 0u && (a % (c | 2u)) == 1u)) {
        return (a ^ b) + c + 11u;
    }
    return (a + b) ^ (c * 3u);
}

/* Bounded while loop with a non-linear recurrence that does not fold closed-form. */
uint32_t sum_while(uint32_t n, uint32_t seed) {
    uint32_t count = n & 31u;
    uint32_t acc = seed ^ 0x9e3779b9u;
    while (count != 0u) {
        acc = ((acc ^ count) * 3u) + (acc >> 5) + 1u;
        count -= 1u;
    }
    return acc ^ seed;
}

/* For loop with both continue and early break. */
uint32_t loop_break_continue(uint32_t n, uint32_t skip, uint32_t stop) {
    uint32_t limit = n & 31u;
    uint32_t acc = 0x12345678u;
    for (uint32_t i = 0u; i < limit; i += 1u) {
        if ((i & 3u) == (skip & 3u)) {
            continue;
        }
        acc = ((acc * 5u) + i) ^ (acc >> 3);
        if ((acc & 0xffu) == (stop & 0xffu)) {
            break;
        }
    }
    return acc ^ 0x3c3c3c3cu;
}

/* Bounded do-while loop executing at least once. */
uint32_t do_while_bits(uint32_t x) {
    uint32_t acc = 17u;
    do {
        acc = ((acc * 3u) ^ (x & 7u)) + (acc >> 4);
        x >>= 2;
    } while (x != 0u);
    return acc ^ 0x5a5a5a5au;
}

/* Bounded nested loops with cross-level data dependence. */
uint32_t nested_loops(uint32_t rows, uint32_t cols, uint32_t seed) {
    uint32_t r = rows & 15u;
    uint32_t c = cols & 15u;
    uint32_t acc = seed + 3u;
    for (uint32_t i = 0u; i < r; i += 1u) {
        for (uint32_t j = 0u; j < c; j += 1u) {
            acc = ((acc ^ (i * 11u + j)) * 3u) + 7u;
        }
        acc ^= (acc >> 5) + i;
    }
    return acc ^ seed;
}

/* Dense zero-based switch with shared cases and distinct arithmetic to keep a jump table. */
uint32_t switch_dense(uint32_t sel, uint32_t a, uint32_t b) {
    switch (sel) {
        case 0u:
            return (a * 3u) + b + 1u;
        case 1u:
            return (a ^ b) - (a >> 3);
        case 2u:
        case 5u:
            return ((a + b) * 7u) ^ 0x5au;
        case 3u:
            return (a / (b | 1u)) + 9u;
        case 4u:
            return ((a << (b & 7u)) ^ b) + 4u;
        case 6u:
            return (a % (b | 1u)) ^ (a + 13u);
        case 7u:
            return ((a - b) * (b | 3u)) + 2u;
        default:
            return (a ^ 0xdeadbeefu) + (b >> 2);
    }
}

/* Offset-base switch (cases 10..17) exercising selector subtraction before bounds check. */
uint32_t switch_offset(int32_t sel, uint32_t a, uint32_t b) {
    switch (sel) {
        case 10:
            return (a * 5u) ^ b;
        case 11:
            return (a + (b >> 1)) * 3u;
        case 12:
        case 15:
            return (a ^ (b + 7u)) - 11u;
        case 13:
            return (a / (b | 1u)) ^ 0x33u;
        case 14:
            return ((a >> (b & 7u)) + b) * 9u;
        case 16:
            return (a % (b | 1u)) + (b * 2u);
        case 17:
            return ((a + 1u) * (b | 5u)) ^ a;
        default:
            return (a - b) ^ 0x13572468u;
    }
}

/* Irreducible two-entry loop via jump into the middle of the cycle. */
uint32_t irreducible_loop(uint32_t x, uint32_t y, uint32_t entry) {
    uint32_t n = (x & 15u) + 1u;
    uint32_t acc = y ^ 0x1111u;
    if ((entry & 1u) != 0u) {
        acc = (acc * 7u) + 3u;
        goto mid;
    }
top:
    acc = ((acc ^ n) * 5u) + (acc >> 3);
    if ((acc & 7u) == 0u) {
        acc ^= 0x55aa55aau;
    }
mid:
    acc = ((acc + y) ^ (n * 13u)) + 1u;
    n -= 1u;
    if (n != 0u) {
        goto top;
    }
    return acc ^ y;
}
