/* SPDX-License-Identifier: Apache-2.0
 * tests/test_c_abiv2.c
 *
 * Native C ABI v2 verification harness linking directly against the generated
 * `libtf_omega_native.a` (x86_64 via `native c x86linux` or aarch64 via `native c`).
 *
 * Exercises every exported `omega2_*` symbol live:
 *   1. omega2_ident_tf_omega_unit() + omega2_tf_omega_ident()
 *   2. omega2_tf_arboris_observe() + omega2_tf_arboris_predict()
 *      - top-K prefetch hints, multi-query aggregation, zero mutation of all
 *        read-only inputs, out-buffer isolation on Trap 9, and alias/null checks
 *   3. omega2_tf_sm121_check_stall()
 *      - positive raw_floor=6 PASS
 *      - negative raw_floor=5 / raw_floor=0 Trap-9 REQUIRES refusal
 *      - fixed-ALU underflow (4), RAW stall underflow (1), BB escape (2),
 *        non-monotonic BB (3)
 *      - null pointer and aliased result/insns OMEGA_BAD_ARG (32) refusals
 *   4. omega2_tf_egp3_check_cert()
 *      - valid EGP3 cert PASS (zero input mutation)
 *      - tampered cert refusals (bad magic, truncated, tampered RHS, bogus rule,
 *        out-of-range rule, disconnected roots, zero-trace distinct roots)
 *      - null pointer and aliased result/cert OMEGA_BAD_ARG (32) refusals
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/tf_omega_plugin.h"

static const uint64_t RES_SENTINEL = 0xDEADBEEFCAFEBABEULL;

static void fail_u64(const char *msg, uint64_t got, uint64_t want, int line) {
    fprintf(stderr, "C_ABIV2_FAIL (line %d): %s (got=%llu want=%llu)\n",
            line, msg, (unsigned long long)got, (unsigned long long)want);
    exit(1);
}

#define EXPECT_EQ(msg, got, want) \
    do { \
        uint64_t _g = (uint64_t)(got); \
        uint64_t _w = (uint64_t)(want); \
        if (_g != _w) fail_u64((msg), _g, _w, __LINE__); \
    } while (0)

static uint64_t pack_flags(uint16_t bb, uint16_t orig_bb, uint64_t extra) {
    return extra | ((uint64_t)bb << 8) | ((uint64_t)orig_bb << 24);
}

static uint64_t pack_srcs(uint8_t s0, uint8_t s1, uint8_t s2) {
    return (uint64_t)s0 | ((uint64_t)s1 << 8) | ((uint64_t)s2 << 16);
}

static void put_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void build_valid_egp3_cert(uint8_t cert[240]) {
    static const uint32_t nodes[6][8] = {
        { 2, 0, 0, 0, 0, 0, 64, 0 }, /* 0: var a */
        { 2, 0, 0, 0, 1, 0, 64, 0 }, /* 1: var b */
        { 2, 0, 0, 0, 2, 0, 64, 0 }, /* 2: var c */
        { 5, 0, 1, 0, 0, 0, 64, 0 }, /* 3: mul(a, b) */
        { 3, 3, 2, 0, 0, 0, 64, 0 }, /* 4: add(mul(a, b), c) */
        { 6, 0, 1, 2, 0, 0, 64, 0 }  /* 5: fma(a, b, c) */
    };
    memset(cert, 0, 240);
    memcpy(cert, "EGP3", 4);
    put_u32_le(cert + 4, 1);   /* cert_count */
    put_u32_le(cert + 16, 64); /* width_bits */
    put_u32_le(cert + 20, 6);  /* node_count */
    put_u32_le(cert + 24, 4);  /* root_before */
    put_u32_le(cert + 28, 5);  /* root_after */
    put_u32_le(cert + 32, 1);  /* trace_count */
    for (size_t i = 0; i < 6; i++) {
        for (size_t f = 0; f < 8; f++) {
            put_u32_le(cert + 36 + i * 32 + f * 4, nodes[i][f]);
        }
    }
    put_u32_le(cert + 228, 1); /* rule 1: add(mul(a,b),c) = fma(a,b,c) */
    put_u32_le(cert + 232, 4); /* lhs */
    put_u32_le(cert + 236, 5); /* rhs */
}

int main(int argc, char **argv) {
    uint64_t res = RES_SENTINEL;
    uint32_t st = 0;
    int checks = 0;

    /* ---- 1. omega2_ident_tf_omega_unit() & omega2_tf_omega_ident() ---- */
    const char *ident = omega2_ident_tf_omega_unit();
    if (!ident || strncmp(ident, "omega-ident 1 unit=tf_omega_unit abi=2 profile=OM-2 src=", 56) != 0 ||
        strstr(ident, " omc=") == NULL) {
        fail_u64("bad omega2_ident_tf_omega_unit string", 0, 1, __LINE__);
    }
    if (argc >= 3 && strcmp(ident, argv[2]) != 0) {
        fprintf(stderr, "C_ABIV2_FAIL: ident mismatch\n  got : %s\n  want: %s\n", ident, argv[2]);
        return 1;
    }
    checks++;

    uint64_t meta[6] = { 0 };
    res = RES_SENTINEL;
    st = omega2_tf_omega_ident(&res, meta);
    EXPECT_EQ("tf_omega_ident status", st, OMEGA_OK);
    EXPECT_EQ("tf_omega_ident result", res, TF_OMEGA_MAGIC);
    EXPECT_EQ("meta[0] magic", meta[0], TF_OMEGA_MAGIC);
    EXPECT_EQ("meta[1] abi_ver", meta[1], 2);
    EXPECT_EQ("meta[2] profile", meta[2], 2);
    EXPECT_EQ("meta[3] caps", meta[3], 7);
    EXPECT_EQ("meta[4] min_raw_floor", meta[4], TF_OMEGA_MIN_RAW_FLOOR);
    EXPECT_EQ("meta[5] export_count", meta[5], 5);
    checks++;

    /* Alias & null controls on omega2_tf_omega_ident */
    uint64_t meta_guard[6] = { 11, 22, 33, 44, 55, 66 };
    st = omega2_tf_omega_ident(&meta_guard[0], meta_guard);
    EXPECT_EQ("ident aliased result/out -> BAD_ARG", st, OMEGA_BAD_ARG);
    EXPECT_EQ("ident aliased out untouched", meta_guard[0], 11);
    st = omega2_tf_omega_ident(NULL, meta_guard);
    EXPECT_EQ("ident null result -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_omega_ident(&res, NULL);
    EXPECT_EQ("ident null meta -> BAD_ARG", st, OMEGA_BAD_ARG);
    checks += 3;

    /* ---- 2. omega2_tf_arboris_observe() & omega2_tf_arboris_predict() ---- */
    uint32_t table[128 * 8];
    uint32_t table_snap[128 * 8];
    memset(table, 0, sizeof(table));

    const uint64_t cfg[4] = { 128, 8, 4, 60000 };
    uint64_t cfg_buf[4];
    memcpy(cfg_buf, cfg, sizeof(cfg));

    const uint32_t obs_a_ref[2] = { 17, 42 };
    const uint32_t obs_b_ref[2] = { 17, 99 };
    const uint32_t obs_c_ref[2] = { 42, 88 };
    uint32_t obs_a[2] = { 17, 42 };
    uint32_t obs_b[2] = { 17, 99 };
    uint32_t obs_c[2] = { 42, 88 };

    st = omega2_tf_arboris_observe(&res, table, 1024, cfg_buf, 4, 3, obs_a, 2);
    EXPECT_EQ("observe #1 status", st, OMEGA_OK);
    EXPECT_EQ("observe #1 updated", res, 2);

    st = omega2_tf_arboris_observe(&res, table, 1024, cfg_buf, 4, 3, obs_a, 2);
    EXPECT_EQ("observe #2 status", st, OMEGA_OK);
    EXPECT_EQ("observe #2 updated", res, 2);

    st = omega2_tf_arboris_observe(&res, table, 1024, cfg_buf, 4, 3, obs_b, 2);
    EXPECT_EQ("observe #3 status", st, OMEGA_OK);
    EXPECT_EQ("observe #3 updated", res, 2);

    st = omega2_tf_arboris_observe(&res, table, 1024, cfg_buf, 4, 5, obs_c, 2);
    EXPECT_EQ("observe #4 status", st, OMEGA_OK);
    EXPECT_EQ("observe #4 updated", res, 2);

    /* Read-only inputs to observe must remain byte-identical */
    EXPECT_EQ("observe mutated cfg", memcmp(cfg_buf, cfg, sizeof(cfg)), 0);
    EXPECT_EQ("observe mutated obs_a", memcmp(obs_a, obs_a_ref, sizeof(obs_a)), 0);
    EXPECT_EQ("observe mutated obs_b", memcmp(obs_b, obs_b_ref, sizeof(obs_b)), 0);
    EXPECT_EQ("observe mutated obs_c", memcmp(obs_c, obs_c_ref, sizeof(obs_c)), 0);
    checks += 4;

    /* Pure read-only predict: top-K ranking + zero mutation of table, cfg, query */
    memcpy(table_snap, table, sizeof(table));
    uint32_t q1[1] = { 3 };
    uint32_t q1_snap[1] = { 3 };
    uint32_t pred[TF_OMEGA_PRED_CAP];
    memset(pred, 0xaa, sizeof(pred));

    st = omega2_tf_arboris_predict(&res, table, 1024, cfg_buf, 4, q1, 1, pred);
    EXPECT_EQ("predict q={3} status", st, OMEGA_OK);
    EXPECT_EQ("predict q={3} count", res, 3);
    EXPECT_EQ("predict top-1", pred[0], 17);
    EXPECT_EQ("predict top-2", pred[1], 42);
    EXPECT_EQ("predict top-3", pred[2], 99);
    for (unsigned i = 3; i < TF_OMEGA_PRED_CAP; i++) {
        EXPECT_EQ("predict pad TF_OMEGA_NONE", pred[i], TF_OMEGA_NONE);
    }
    EXPECT_EQ("predict mutated read-only table", memcmp(table, table_snap, sizeof(table)), 0);
    EXPECT_EQ("predict mutated read-only cfg", memcmp(cfg_buf, cfg, sizeof(cfg)), 0);
    EXPECT_EQ("predict mutated read-only query", memcmp(q1, q1_snap, sizeof(q1)), 0);
    checks += 3;

    /* Multi-query aggregation across active experts {3, 5}: 17(3), 42(3), 99(1), 88(1) */
    uint32_t q2[2] = { 3, 5 };
    uint32_t q2_snap[2] = { 3, 5 };
    st = omega2_tf_arboris_predict(&res, table, 1024, cfg_buf, 4, q2, 2, pred);
    EXPECT_EQ("predict q={3,5} status", st, OMEGA_OK);
    EXPECT_EQ("predict q={3,5} count", res, 4);
    EXPECT_EQ("predict q={3,5} zero table mutation", memcmp(table, table_snap, sizeof(table)), 0);
    EXPECT_EQ("predict q={3,5} zero query mutation", memcmp(q2, q2_snap, sizeof(q2)), 0);
    checks++;

    /* Trap 9 (REQUIRES) + out-buffer isolation on bad_cfg (top_k=0) */
    uint64_t bad_cfg[4] = { 128, 8, 0, 60000 };
    uint32_t guard_pred[TF_OMEGA_PRED_CAP];
    for (unsigned i = 0; i < TF_OMEGA_PRED_CAP; i++) guard_pred[i] = 0x55555555u;
    res = RES_SENTINEL;
    st = omega2_tf_arboris_predict(&res, table, 1024, bad_cfg, 4, q1, 1, guard_pred);
    EXPECT_EQ("predict bad_cfg -> Trap 9", st, OMEGA_TRAP_REQ);
    EXPECT_EQ("predict Trap 9 result untouched", res, RES_SENTINEL);
    for (unsigned i = 0; i < TF_OMEGA_PRED_CAP; i++) {
        EXPECT_EQ("predict Trap 9 out buffer untouched", guard_pred[i], 0x55555555u);
    }
    checks++;

    /* Alias & null & bad-length controls on Arboris */
    st = omega2_tf_arboris_observe(&res, table, 1024, cfg_buf, 3, 3, obs_a, 2);
    EXPECT_EQ("observe wrong fixed cfg len -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_arboris_observe(&res, table, 1024, cfg_buf, 4, 3, table, 2);
    EXPECT_EQ("observe aliased edit/view -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_arboris_observe(&res, NULL, 1024, cfg_buf, 4, 3, obs_a, 2);
    EXPECT_EQ("observe null table -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_arboris_predict((uint64_t *)(void *)pred, table, 1024, cfg_buf, 4, q1, 1, pred);
    EXPECT_EQ("predict aliased result/out -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_arboris_predict(&res, table, 1024, cfg_buf, 4, q1, 1, NULL);
    EXPECT_EQ("predict null out -> BAD_ARG", st, OMEGA_BAD_ARG);
    checks += 5;

    /* ---- 3. omega2_tf_sm121_check_stall() ---- */
    uint64_t ok_insns[8] = {
        6, 4, pack_srcs(255, 255, 255), pack_flags(0, 0, TF_SM121_FLAG_FIX_ALU),
        2, 5, pack_srcs(4, 255, 255),   pack_flags(0, 0, 0)
    };
    uint64_t ok_insns_snap[8];
    memcpy(ok_insns_snap, ok_insns, sizeof(ok_insns));

    res = RES_SENTINEL;
    st = omega2_tf_sm121_check_stall(&res, ok_insns, 8, 2, 6);
    EXPECT_EQ("sm121 valid raw_floor=6 status", st, OMEGA_OK);
    EXPECT_EQ("sm121 valid raw_floor=6 verdict", res, 0);
    EXPECT_EQ("sm121 read-only insns untouched", memcmp(ok_insns, ok_insns_snap, sizeof(ok_insns)), 0);
    checks++;

    /* Negative control: raw_floor=5 and raw_floor=0 MUST trap 9 (REQUIRES) */
    res = RES_SENTINEL;
    st = omega2_tf_sm121_check_stall(&res, ok_insns, 8, 2, 5);
    EXPECT_EQ("sm121 raw_floor=5 -> Trap 9", st, OMEGA_TRAP_REQ);
    EXPECT_EQ("sm121 raw_floor=5 result untouched", res, RES_SENTINEL);

    res = RES_SENTINEL;
    st = omega2_tf_sm121_check_stall(&res, ok_insns, 8, 2, 0);
    EXPECT_EQ("sm121 raw_floor=0 -> Trap 9", st, OMEGA_TRAP_REQ);
    EXPECT_EQ("sm121 raw_floor=0 result untouched", res, RES_SENTINEL);
    checks += 2;

    /* Negative controls: schedule refusals 4, 1, 2, 3 */
    uint64_t bad_fix[8] = {
        5, 4, pack_srcs(255, 255, 255), pack_flags(0, 0, TF_SM121_FLAG_FIX_ALU),
        2, 5, pack_srcs(4, 255, 255),   pack_flags(0, 0, 0)
    };
    st = omega2_tf_sm121_check_stall(&res, bad_fix, 8, 2, 6);
    EXPECT_EQ("sm121 fixed-ALU underflow status", st, OMEGA_OK);
    EXPECT_EQ("sm121 fixed-ALU underflow code 4", res, 4);

    uint64_t bad_raw[8] = {
        3, 4, pack_srcs(255, 255, 255), pack_flags(0, 0, 0),
        2, 5, pack_srcs(4, 255, 255),   pack_flags(0, 0, 0)
    };
    st = omega2_tf_sm121_check_stall(&res, bad_raw, 8, 2, 6);
    EXPECT_EQ("sm121 RAW stall underflow status", st, OMEGA_OK);
    EXPECT_EQ("sm121 RAW stall underflow code 1", res, 1);

    uint64_t bad_bb[8] = {
        6, 4, pack_srcs(255, 255, 255), pack_flags(1, 0, 0),
        6, 5, pack_srcs(4, 255, 255),   pack_flags(1, 1, 0)
    };
    st = omega2_tf_sm121_check_stall(&res, bad_bb, 8, 2, 6);
    EXPECT_EQ("sm121 BB pin escape status", st, OMEGA_OK);
    EXPECT_EQ("sm121 BB pin escape code 2", res, 2);

    uint64_t bad_mono[8] = {
        6, 4, pack_srcs(255, 255, 255), pack_flags(2, 2, 0),
        6, 5, pack_srcs(255, 255, 255), pack_flags(1, 1, 0)
    };
    st = omega2_tf_sm121_check_stall(&res, bad_mono, 8, 2, 6);
    EXPECT_EQ("sm121 BB non-monotonic status", st, OMEGA_OK);
    EXPECT_EQ("sm121 BB non-monotonic code 3", res, 3);
    checks += 4;

    /* Alias & null controls on omega2_tf_sm121_check_stall -> OMEGA_BAD_ARG (32) */
    st = omega2_tf_sm121_check_stall(&res, NULL, 8, 2, 6);
    EXPECT_EQ("sm121 null insns -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_sm121_check_stall(NULL, ok_insns, 8, 2, 6);
    EXPECT_EQ("sm121 null result -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_sm121_check_stall(&ok_insns[0], ok_insns, 8, 2, 6);
    EXPECT_EQ("sm121 aliased result/insns -> BAD_ARG", st, OMEGA_BAD_ARG);
    checks += 3;

    /* ---- 4. omega2_tf_egp3_check_cert() ---- */
    _Alignas(8) uint8_t orig_cert[256];
    _Alignas(8) uint8_t cert[256];
    size_t cert_len = 240;

    if (argc >= 2) {
        FILE *fp = fopen(argv[1], "rb");
        if (!fp) fail_u64("open egp3 cert file", 0, 1, __LINE__);
        cert_len = fread(orig_cert, 1, sizeof(orig_cert), fp);
        fclose(fp);
        EXPECT_EQ("egp3 cert file size", cert_len, 240);
    } else {
        build_valid_egp3_cert(orig_cert);
    }

    memcpy(cert, orig_cert, cert_len);
    res = RES_SENTINEL;
    st = omega2_tf_egp3_check_cert(&res, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 valid cert status", st, OMEGA_OK);
    EXPECT_EQ("egp3 valid cert verdict", res, 0);
    EXPECT_EQ("egp3 read-only cert untouched", memcmp(cert, orig_cert, cert_len), 0);
    checks++;

    /* Negative controls on EGP3 cert */
    st = omega2_tf_egp3_check_cert(&res, cert, 16);
    EXPECT_EQ("egp3 truncated status", st, OMEGA_OK);
    EXPECT_EQ("egp3 truncated code 1", res, 1);

    cert[0] ^= 0x10;
    st = omega2_tf_egp3_check_cert(&res, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 bad magic status", st, OMEGA_OK);
    EXPECT_EQ("egp3 bad magic code 2", res, 2);

    memcpy(cert, orig_cert, cert_len);
    cert[36 + 5 * 32 + 3 * 4] ^= 1;
    st = omega2_tf_egp3_check_cert(&res, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 tampered RHS status", st, OMEGA_OK);
    EXPECT_EQ("egp3 tampered RHS code 8", res, 8);

    cert[228] = 3;
    st = omega2_tf_egp3_check_cert(&res, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 bogus rule 3 status", st, OMEGA_OK);
    EXPECT_EQ("egp3 bogus rule 3 code 8", res, 8);

    cert[228] = 19;
    st = omega2_tf_egp3_check_cert(&res, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 invalid rule 19 status", st, OMEGA_OK);
    EXPECT_EQ("egp3 invalid rule 19 code 7", res, 7);

    memcpy(cert, orig_cert, cert_len);
    put_u32_le(cert + 24, 0);
    put_u32_le(cert + 28, 1);
    st = omega2_tf_egp3_check_cert(&res, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 disconnected roots status", st, OMEGA_OK);
    EXPECT_EQ("egp3 disconnected roots code 11", res, 11);

    memcpy(cert, orig_cert, 228);
    put_u32_le(cert + 32, 0);
    st = omega2_tf_egp3_check_cert(&res, cert, 228);
    EXPECT_EQ("egp3 zero-trace distinct roots status", st, OMEGA_OK);
    EXPECT_EQ("egp3 zero-trace distinct roots code 11", res, 11);
    checks += 7;

    /* Alias & null controls on omega2_tf_egp3_check_cert */
    memcpy(cert, orig_cert, cert_len);
    st = omega2_tf_egp3_check_cert(&res, NULL, 36);
    EXPECT_EQ("egp3 null cert -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_egp3_check_cert(NULL, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 null result -> BAD_ARG", st, OMEGA_BAD_ARG);
    st = omega2_tf_egp3_check_cert((uint64_t *)(void *)cert, cert, (uint64_t)cert_len);
    EXPECT_EQ("egp3 aliased result/cert -> BAD_ARG", st, OMEGA_BAD_ARG);
    checks += 3;

    printf("TEST_C_ABIV2_PASS exports=6 checks=%d ident=%s\n", checks, ident);
    return 0;
}
