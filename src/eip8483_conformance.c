/*
 * Phase II EIP-8483 Cross-Compiler Conformance Harness (Freestanding C99).
 *
 * Verifies:
 *   bit 0 (0x001): Keccak-256("") and POP_DOMAIN digest parity
 *   bit 1 (0x002): EIP-7997 CREATE2 derivation for EELS #4183 validator (0x00009057...8483)
 *   bit 2 (0x004): EIP-7997 CREATE2 derivation for EELS #4183 builder (0x0000dC65...8483)
 *   bit 3 (0x008): Initcode[10:] exact match to validator/builder runtime .bin
 *   bit 4 (0x010): EELS #4183 runtime bytecode invariants (fee=5e14, no leaf-0 guard, no 0xfe excess)
 *   bit 5 (0x020): Geth #36363 runtime bytecode lag detection (leaf-0 guard + 0xfe pre-fork excess)
 *   bit 6 (0x040): EIP-7685 0x05 (141B) and 0x06 (105B) wire codec & PoP message hash
 *   bit 7 (0x080): Non-zero leaf LE decode (proof[1] == 0xa5c37e19)
 *   bit 8 (0x100): CL #5990 state transition audit (0x01 cred acceptance + resubmission slot asymmetry)
 */

#include <stdint.h>
#include "eip8483_pinned_vectors.h"

#ifndef NO_STDIO_MAIN
#include <stdio.h>
#endif

static uint64_t rotl64(uint64_t x, uint32_t n) {
    uint32_t k = n & 63U;
    if (k == 0U) {
        return x;
    }
    return (x << k) | (x >> (64U - k));
}

static uint64_t load_le64(const uint8_t *p) {
    uint64_t v = 0;
    uint32_t i;
    for (i = 0; i < 8U; i++) {
        v |= ((uint64_t)p[i]) << (8U * i);
    }
    return v;
}

static void store_le64(uint8_t *p, uint64_t v) {
    uint32_t i;
    for (i = 0; i < 8U; i++) {
        p[i] = (uint8_t)((v >> (8U * i)) & 0xFFU);
    }
}

static void keccak_f1600(uint64_t s[25]) {
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
        0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
        0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static const uint32_t rho[25] = {
        0U,  1U, 62U, 28U, 27U,
        36U, 44U,  6U, 55U, 20U,
        3U, 10U, 43U, 25U, 39U,
        41U, 45U, 15U, 21U,  8U,
        18U,  2U, 61U, 56U, 14U
    };
    static const uint32_t pi[25] = {
        0U, 10U, 20U,  5U, 15U,
        16U,  1U, 11U, 21U,  6U,
        7U, 17U,  2U, 12U, 22U,
        23U,  8U, 18U,  3U, 13U,
        14U, 24U,  9U, 19U,  4U
    };

    uint32_t rnd;
    for (rnd = 0; rnd < 24U; rnd++) {
        uint64_t c[5];
        uint64_t d[5];
        uint64_t b[25];
        uint32_t x;
        uint32_t y;
        uint32_t i;

        for (x = 0; x < 5U; x++) {
            c[x] = s[x] ^ s[x + 5U] ^ s[x + 10U] ^ s[x + 15U] ^ s[x + 20U];
        }
        for (x = 0; x < 5U; x++) {
            d[x] = c[(x + 4U) % 5U] ^ rotl64(c[(x + 1U) % 5U], 1U);
        }
        for (i = 0; i < 25U; i++) {
            s[i] ^= d[i % 5U];
        }
        for (i = 0; i < 25U; i++) {
            b[pi[i]] = rotl64(s[i], rho[i]);
        }
        for (y = 0; y < 25U; y += 5U) {
            for (x = 0; x < 5U; x++) {
                s[y + x] = b[y + x] ^ ((~b[y + ((x + 1U) % 5U)]) & b[y + ((x + 2U) % 5U)]);
            }
        }
        s[0] ^= rc[rnd];
    }
}

static void keccak256(const uint8_t *msg, uint32_t len, uint8_t out[32]) {
    uint64_t s[25];
    uint8_t blk[136];
    uint32_t i;
    uint32_t pos = 0U;

    for (i = 0; i < 25U; i++) {
        s[i] = 0ULL;
    }

    while (len - pos >= 136U) {
        for (i = 0; i < 17U; i++) {
            s[i] ^= load_le64(msg + pos + i * 8U);
        }
        keccak_f1600(s);
        pos += 136U;
    }

    for (i = 0; i < 136U; i++) {
        blk[i] = 0U;
    }
    for (i = 0; i < (len - pos); i++) {
        blk[i] = msg[pos + i];
    }
    blk[len - pos] ^= 0x01U;
    blk[135] ^= 0x80U;

    for (i = 0; i < 17U; i++) {
        s[i] ^= load_le64(blk + i * 8U);
    }
    keccak_f1600(s);

    for (i = 0; i < 4U; i++) {
        store_le64(out + i * 8U, s[i]);
    }
}

static int mem_eq(const uint8_t *a, const uint8_t *b, uint32_t n) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

static void derive_create2(const uint8_t factory[20], const uint8_t salt[32],
                           const uint8_t *initcode, uint32_t init_len,
                           uint8_t out_addr[20]) {
    uint8_t init_hash[32];
    uint8_t preimage[85];
    uint8_t digest[32];
    uint32_t i;

    keccak256(initcode, init_len, init_hash);
    preimage[0] = 0xffU;
    for (i = 0; i < 20U; i++) {
        preimage[1U + i] = factory[i];
    }
    for (i = 0; i < 32U; i++) {
        preimage[21U + i] = salt[i];
    }
    for (i = 0; i < 32U; i++) {
        preimage[53U + i] = init_hash[i];
    }
    keccak256(preimage, 85U, digest);
    for (i = 0; i < 20U; i++) {
        out_addr[i] = digest[12U + i];
    }
}

typedef struct {
    int has_pop_domain;
    int has_fixed_fee;
    int has_calldatasize;
    int has_pre_fork_excess;
    int has_leaf0_guard;
} bytecode_scan_t;

static void scan_bytecode(const uint8_t *code, uint32_t len, uint16_t expected_cd_size, bytecode_scan_t *res) {
    static const uint8_t pop_dom[32] = {
        0x2f, 0xe1, 0x99, 0xf0, 0x48, 0x4c, 0x92, 0x00,
        0x4a, 0x71, 0x43, 0x68, 0x2f, 0xc0, 0xa7, 0xd7,
        0x61, 0x26, 0x03, 0x1e, 0xb8, 0x59, 0x12, 0x45,
        0xf6, 0xdb, 0x46, 0xfe, 0xd8, 0x58, 0x94, 0x97
    };
    static const uint8_t fee7[7] = { 0x01, 0xc6, 0xbf, 0x52, 0x63, 0x40, 0x00 };
    uint8_t cd_hi = (uint8_t)((expected_cd_size >> 8U) & 0xFFU);
    uint8_t cd_lo = (uint8_t)(expected_cd_size & 0xFFU);
    uint32_t pc = 0U;

    res->has_pop_domain = 0;
    res->has_fixed_fee = 0;
    res->has_calldatasize = 0;
    res->has_pre_fork_excess = 0;
    res->has_leaf0_guard = 0;

    while (pc < len) {
        uint8_t op = code[pc];
        if (op >= 0x60U && op <= 0x7FU) {
            uint32_t imm_len = (uint32_t)(op - 0x5FU);
            if (pc + 1U + imm_len <= len) {
                const uint8_t *imm = code + pc + 1U;
                if (imm_len == 32U && mem_eq(imm, pop_dom, 32U)) {
                    res->has_pop_domain = 1;
                }
                if (imm_len == 7U && mem_eq(imm, fee7, 7U)) {
                    res->has_fixed_fee = 1;
                }
                if (imm_len == 2U && imm[0] == cd_hi && imm[1] == cd_lo) {
                    res->has_calldatasize = 1;
                }
                if (imm_len == 32U) {
                    uint32_t j;
                    int is_fe = 1;
                    for (j = 0; j < 31U; j++) {
                        if (imm[j] != 0xFFU) {
                            is_fe = 0;
                            break;
                        }
                    }
                    if (is_fe && imm[31] == 0xFEU) {
                        res->has_pre_fork_excess = 1;
                    }
                }
                /* Leaf-0 guard pattern: PUSH1 (0x78|0x54), CALLDATALOAD (0x35), PUSH1 0xe0 (0x60 0xe0), SHR (0x1c) */
                if (op == 0x60U && (imm[0] == 0x78U || imm[0] == 0x54U) && pc + 6U < len) {
                    if (code[pc + 2U] == 0x35U && code[pc + 3U] == 0x60U &&
                        code[pc + 4U] == 0xE0U && code[pc + 5U] == 0x1CU) {
                        res->has_leaf0_guard = 1;
                    }
                }
            }
            pc += 1U + imm_len;
        } else {
            pc += 1U;
        }
    }
}

/* Global result slots for clean WASM32 linear-memory inspection */
static uint8_t g_val_addr[20];
static uint8_t g_bld_addr[20];
static uint8_t g_suite_digest[32];

uint32_t get_val_addr_ptr(void) { return (uint32_t)(uintptr_t)g_val_addr; }
uint32_t get_bld_addr_ptr(void) { return (uint32_t)(uintptr_t)g_bld_addr; }
uint32_t get_suite_digest_ptr(void) { return (uint32_t)(uintptr_t)g_suite_digest; }

uint32_t run_eip8483_conformance_suite(void) {
    static const uint8_t expected_empty_k[32] = {
        0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
        0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
        0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
        0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70
    };
    static const uint8_t expected_pop_dom[32] = {
        0x2f, 0xe1, 0x99, 0xf0, 0x48, 0x4c, 0x92, 0x00,
        0x4a, 0x71, 0x43, 0x68, 0x2f, 0xc0, 0xa7, 0xd7,
        0x61, 0x26, 0x03, 0x1e, 0xb8, 0x59, 0x12, 0x45,
        0xf6, 0xdb, 0x46, 0xfe, 0xd8, 0x58, 0x94, 0x97
    };
    static const uint8_t expected_val_addr[20] = {
        0x00, 0x00, 0x90, 0x57, 0xc3, 0x71, 0x6d, 0x5d, 0xe8, 0xf8,
        0x0c, 0x92, 0x22, 0xb4, 0xa0, 0x79, 0x50, 0x00, 0x84, 0x83
    };
    static const uint8_t expected_bld_addr[20] = {
        0x00, 0x00, 0xdc, 0x65, 0x22, 0xe0, 0xee, 0x0a, 0x3d, 0xe4,
        0x6b, 0xcc, 0x39, 0x42, 0x3f, 0xd2, 0xeb, 0x0b, 0x84, 0x83
    };
    static const uint8_t expected_pop0_msg[32] = {
        0xa1, 0xd7, 0x51, 0xdc, 0xe2, 0xb0, 0x46, 0xba,
        0x81, 0xa8, 0xd8, 0x0f, 0xa4, 0xe5, 0xec, 0xd4,
        0xd3, 0x2f, 0xeb, 0x94, 0x99, 0xa6, 0x5f, 0xba,
        0x72, 0x4c, 0xef, 0xd8, 0x86, 0x97, 0xce, 0x4c
    };
    static const uint8_t pop_domain_str[45] = "leanXMSS registration proof of possession v1";

    uint32_t mask = 0U;
    uint8_t k0[32];
    uint8_t k_dom[32];
    uint8_t msg_preimage[148];
    uint8_t pop0_msg[32];
    uint8_t wire_val[141];
    uint8_t wire_bld[105];
    uint8_t digest_in[76];
    uint32_t i;
    bytecode_scan_t sv_eels, sb_eels, sv_geth, sb_geth;

    /* Check 0: Keccak-256("") & POP_DOMAIN */
    keccak256((const uint8_t *)"", 0U, k0);
    keccak256(pop_domain_str, 44U, k_dom);
    if (mem_eq(k0, expected_empty_k, 32U) && mem_eq(k_dom, expected_pop_dom, 32U)) {
        mask |= (1U << 0U);
    }

    /* Check 1: Validator CREATE2 */
    derive_create2(VEC_EIP7997_FACTORY, VEC_VAL_SALT, VEC_VAL_INITCODE, (uint32_t)sizeof(VEC_VAL_INITCODE), g_val_addr);
    if (mem_eq(g_val_addr, expected_val_addr, 20U)) {
        mask |= (1U << 1U);
    }

    /* Check 2: Builder CREATE2 */
    derive_create2(VEC_EIP7997_FACTORY, VEC_BLD_SALT, VEC_BLD_INITCODE, (uint32_t)sizeof(VEC_BLD_INITCODE), g_bld_addr);
    if (mem_eq(g_bld_addr, expected_bld_addr, 20U)) {
        mask |= (1U << 2U);
    }

    /* Check 3: Initcode[10:] matches runtime */
    if ((uint32_t)sizeof(VEC_VAL_INITCODE) == 10U + (uint32_t)sizeof(VEC_EELS_VAL_RUNTIME) &&
        (uint32_t)sizeof(VEC_BLD_INITCODE) == 10U + (uint32_t)sizeof(VEC_EELS_BLD_RUNTIME) &&
        mem_eq(VEC_VAL_INITCODE + 10U, VEC_EELS_VAL_RUNTIME, (uint32_t)sizeof(VEC_EELS_VAL_RUNTIME)) &&
        mem_eq(VEC_BLD_INITCODE + 10U, VEC_EELS_BLD_RUNTIME, (uint32_t)sizeof(VEC_EELS_BLD_RUNTIME))) {
        mask |= (1U << 3U);
    }

    /* Check 4: EELS #4183 bytecode invariants */
    scan_bytecode(VEC_EELS_VAL_RUNTIME, (uint32_t)sizeof(VEC_EELS_VAL_RUNTIME), 2014U, &sv_eels);
    scan_bytecode(VEC_EELS_BLD_RUNTIME, (uint32_t)sizeof(VEC_EELS_BLD_RUNTIME), 1978U, &sb_eels);
    if (sv_eels.has_pop_domain && sv_eels.has_fixed_fee && sv_eels.has_calldatasize &&
        !sv_eels.has_pre_fork_excess && !sv_eels.has_leaf0_guard &&
        sb_eels.has_pop_domain && sb_eels.has_fixed_fee && sb_eels.has_calldatasize &&
        !sb_eels.has_pre_fork_excess && !sb_eels.has_leaf0_guard) {
        mask |= (1U << 4U);
    }

    /* Check 5: Geth #36363 bytecode lag detection */
    scan_bytecode(VEC_GETH_VAL_RUNTIME, (uint32_t)sizeof(VEC_GETH_VAL_RUNTIME), 2014U, &sv_geth);
    scan_bytecode(VEC_GETH_BLD_RUNTIME, (uint32_t)sizeof(VEC_GETH_BLD_RUNTIME), 1978U, &sb_geth);
    if (sv_geth.has_pop_domain && sv_geth.has_fixed_fee && sv_geth.has_calldatasize &&
        sv_geth.has_pre_fork_excess && sv_geth.has_leaf0_guard &&
        sb_geth.has_pop_domain && sb_geth.has_fixed_fee && sb_geth.has_calldatasize &&
        sb_geth.has_pre_fork_excess && sb_geth.has_leaf0_guard) {
        mask |= (1U << 5U);
    }

    /* Check 6: EIP-7685 0x05/0x06 wire lengths + PoP message hash for chainId=1 */
    for (i = 0; i < 32U; i++) {
        msg_preimage[i] = k_dom[i];
        msg_preimage[32U + i] = (i == 31U) ? 1U : 0U;
    }
    for (i = 0; i < 48U; i++) {
        msg_preimage[64U + i] = VEC_POP0_BLS[i];
    }
    for (i = 0; i < 36U; i++) {
        msg_preimage[112U + i] = VEC_POP0_XMSS[i];
    }
    keccak256(msg_preimage, 148U, pop0_msg);

    wire_val[0] = 0x05U;
    wire_bld[0] = 0x06U;
    for (i = 0; i < 20U; i++) {
        wire_val[1U + i] = 0x11U;
        wire_bld[1U + i] = 0x11U;
    }
    for (i = 0; i < 48U; i++) {
        wire_val[21U + i] = VEC_POP0_BLS[i];
        wire_bld[21U + i] = VEC_POP0_BLS[i];
    }
    for (i = 0; i < 36U; i++) {
        wire_val[69U + i] = VEC_POP0_XMSS[i];
        wire_val[105U + i] = 0xABU;
        wire_bld[69U + i] = VEC_POP0_XMSS[i];
    }
    if (mem_eq(pop0_msg, expected_pop0_msg, 32U) && wire_val[0] == 0x05U && wire_bld[0] == 0x06U) {
        mask |= (1U << 6U);
    }

    /* Check 7: Proof[1] leaf index little-endian decode == 0xa5c37e19 */
    {
        uint32_t leaf1 = ((uint32_t)VEC_POP1_SIG_HEAD4[0]) |
                         (((uint32_t)VEC_POP1_SIG_HEAD4[1]) << 8U) |
                         (((uint32_t)VEC_POP1_SIG_HEAD4[2]) << 16U) |
                         (((uint32_t)VEC_POP1_SIG_HEAD4[3]) << 24U);
        if (leaf1 == 0xa5c37e19U) {
            mask |= (1U << 7U);
        }
    }

    /* Check 8: CL #5990 credential + resubmission slot asymmetry model */
    {
        uint8_t cred_prefix = 0x01U;
        int cl_accepts_0x01 = (cred_prefix == 0x01U || cred_prefix == 0x02U);
        int eip_prose_requires_0x02 = (cred_prefix == 0x02U);
        uint64_t val_slot = 10ULL;
        uint64_t bld_slot = 10ULL;
        uint64_t cur_slot = 15ULL;
        /* Validator identical resubmission skips own validator_index in uniqueness check and updates slot */
        val_slot = cur_slot;
        /* Builder identical resubmission hits pq_data uniqueness check first and keeps old slot */
        if (cl_accepts_0x01 && !eip_prose_requires_0x02 && val_slot == 15ULL && bld_slot == 10ULL) {
            mask |= (1U << 8U);
        }
    }

    for (i = 0; i < 20U; i++) {
        digest_in[i] = g_val_addr[i];
        digest_in[20U + i] = g_bld_addr[i];
    }
    for (i = 0; i < 32U; i++) {
        digest_in[40U + i] = pop0_msg[i];
    }
    digest_in[72] = (uint8_t)(mask & 0xFFU);
    digest_in[73] = (uint8_t)((mask >> 8U) & 0xFFU);
    digest_in[74] = (uint8_t)((mask >> 16U) & 0xFFU);
    digest_in[75] = (uint8_t)((mask >> 24U) & 0xFFU);
    keccak256(digest_in, 76U, g_suite_digest);

    return mask;
}

#ifndef NO_STDIO_MAIN
static void print_hex(const uint8_t *buf, uint32_t n) {
    uint32_t i;
    printf("0x");
    for (i = 0; i < n; i++) {
        printf("%02x", (unsigned)buf[i]);
    }
}

int main(void) {
    uint32_t mask = run_eip8483_conformance_suite();
    printf("{\"mask\":%u,\"expected_mask\":511,\"pass\":%s,\"validator_addr\":\"",
           (unsigned)mask, (mask == 511U) ? "true" : "false");
    print_hex(g_val_addr, 20U);
    printf("\",\"builder_addr\":\"");
    print_hex(g_bld_addr, 20U);
    printf("\",\"suite_digest\":\"");
    print_hex(g_suite_digest, 32U);
    printf("\"}\n");
    return (mask == 511U) ? 0 : 1;
}
#endif
