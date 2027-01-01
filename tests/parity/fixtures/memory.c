#include <stdint.h>

struct Inner {
    uint32_t lo;
    uint32_t hi;
};

struct Outer {
    uint8_t tag;
    uint16_t count;
    int32_t bias;
    struct Inner inner;
    uint64_t total;
};

struct StrideItem {
    uint32_t key;
    int32_t delta;
    uint32_t flags;
};

union WordBytes {
    uint32_t u32;
    uint16_t halves[2];
    uint8_t bytes[4];
};

struct PackedBits {
    uint32_t mode : 3;
    int32_t offset : 5;
    uint32_t level : 7;
    int32_t signed_val : 9;
    uint32_t tag : 8;
};

/* Pointer arithmetic and scaled array indexing inside a 64-byte buffer. */
uint32_t ptr_arith_index(const uint32_t *base, uint32_t idx, int32_t step) {
    uint32_t i = idx & 7u;
    uint32_t j = (idx + (uint32_t)(step & 7)) & 15u;
    const uint32_t *p = base + i;
    return (p[0] * 3u) ^ base[j] ^ (p[2] + (uint32_t)step);
}

/* In-place array traversal reading and modifying elements. */
uint32_t array_accumulate(uint32_t *arr, uint32_t n) {
    uint32_t limit = n & 15u;
    uint32_t acc = 0x13579bdfu;
    for (uint32_t i = 0u; i < limit; i += 1u) {
        uint32_t v = arr[i];
        uint32_t next = ((v ^ acc) * 3u) + i;
        arr[i] = next;
        acc = (acc >> 3) ^ next;
    }
    return acc ^ 0x2468ace0u;
}

/* Pointer aliasing: store through a may alias load/store through b. */
uint32_t alias_update(uint32_t *a, uint32_t *b, uint32_t x) {
    uint32_t old_a = *a;
    *a = old_a + x;
    uint32_t seen_b = *b;
    *b = seen_b ^ 0x5a5a5a5au;
    return (*a + *b) ^ seen_b;
}

/* Mixed-width nested struct field reads and updates. */
uint32_t struct_nested_rw(struct Outer *p, uint32_t k) {
    uint32_t base = (uint32_t)p->tag + (uint32_t)p->count * 7u;
    int32_t adj = p->bias + (int32_t)(k & 0xffu);
    p->bias = adj;
    uint32_t lo = p->inner.lo ^ k;
    uint32_t hi = p->inner.hi + (uint32_t)adj;
    p->inner.lo = lo;
    p->inner.hi = hi;
    uint64_t total = p->total + (uint64_t)lo + (uint64_t)hi;
    p->total = total;
    p->tag = (uint8_t)(p->tag ^ (uint8_t)k);
    return (base ^ lo) + hi + (uint32_t)total + (uint32_t)(total >> 32);
}

/* Array of 12-byte structs (non-power-of-two stride). */
uint32_t struct_array_stride(struct StrideItem *items, uint32_t n) {
    uint32_t limit = n & 3u;
    uint32_t acc = 19u;
    for (uint32_t i = 0u; i < limit; i += 1u) {
        int32_t d = items[i].delta;
        uint32_t k = items[i].key ^ (uint32_t)d;
        items[i].key = k + 5u;
        items[i].flags ^= (k >> 2) + i;
        acc = (acc * 5u) ^ items[i].flags ^ (uint32_t)d;
    }
    return acc ^ 0x77777777u;
}

/* Union with overlapping 8-bit, 16-bit, and 32-bit accesses. */
uint32_t union_overlap(union WordBytes *u, uint32_t b1, uint32_t hi) {
    u->bytes[1] = (uint8_t)(u->bytes[1] ^ (uint8_t)b1);
    u->halves[1] = (uint16_t)(u->halves[1] + (uint16_t)hi);
    uint32_t whole = u->u32;
    u->bytes[0] = (uint8_t)(u->bytes[0] + u->bytes[2]);
    return whole ^ u->u32 ^ (uint32_t)u->bytes[3];
}

/* Signed and unsigned bit-field extraction. */
int32_t bitfield_read(const struct PackedBits *f) {
    int32_t a = (int32_t)f->mode * 11;
    int32_t b = f->offset * 7;
    int32_t c = (int32_t)f->level;
    int32_t d = f->signed_val;
    int32_t e = (int32_t)f->tag;
    return ((a + b) ^ (c - d)) + e;
}

/* Signed and unsigned bit-field read-modify-write update. */
uint32_t bitfield_update(struct PackedBits *f, uint32_t mode, int32_t delta) {
    f->mode = (f->mode + mode) & 7u;
    f->offset = (int32_t)(f->offset + (delta & 7));
    f->level = (f->level ^ (mode * 9u)) & 0x7fu;
    f->signed_val = (int32_t)(f->signed_val - (delta & 15));
    return ((uint32_t)f->mode << 24) ^ ((uint32_t)(f->offset & 0x1f) << 16)
           ^ ((uint32_t)f->level << 8) ^ (uint32_t)(f->signed_val & 0x1ff);
}

/* Dynamically indexed local stack array (forces a live stack frame). */
uint32_t local_array_stack(uint32_t seed, uint32_t idx, uint32_t val) {
    uint32_t buf[8];
    uint32_t n = (idx & 3u) + 5u;
    uint32_t cur = seed ^ 0x42424242u;
    for (uint32_t i = 0u; i < n; i += 1u) {
        cur = (cur * 3u) + i + 1u;
        buf[i] = cur;
    }
    uint32_t pos = idx & 3u;
    buf[pos] ^= val;
    buf[(pos + 2u) & 3u] += val * 5u;
    uint32_t sum = 0u;
    for (uint32_t i = 0u; i < n; i += 1u) {
        sum = ((sum * 7u) ^ buf[i]) + i;
    }
    return sum ^ seed;
}

/* Byte-wise pointer copy/transform exercising potential dst/src overlap. */
uint32_t byte_copy_alias(uint8_t *dst, const uint8_t *src, uint32_t n) {
    uint32_t limit = n & 31u;
    uint32_t acc = 0x55u;
    for (uint32_t i = 0u; i < limit; i += 1u) {
        uint8_t b = (uint8_t)(src[i] ^ (uint8_t)(i * 3u + 1u));
        dst[i] = b;
        acc = ((acc * 3u) + (uint32_t)b) ^ (acc >> 2);
    }
    return acc ^ 0xaa00aa00u;
}
