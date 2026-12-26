/*
 * opcode-gym core harness definitions (MIT License).
 *
 * Written in a clean C11 subset that compiles BOTH with host GCC/Clang
 * (for native unit testing under ASan/UBSan) and with tools/minicc.
 *
 * Struct layout rule: all uint64_t fields come first (at fixed 8-byte offsets
 * identical across 32-bit and 64-bit targets), followed by pointer fields.
 */

#ifndef OPCODE_GYM_HARNESS_H
#define OPCODE_GYM_HARNESS_H

#ifdef __MINICC__
typedef unsigned long long uint64_t;
typedef long long int64_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned short uint16_t;
typedef unsigned char uint8_t;
#else
#include <stdint.h>
#endif

/* Execution mode */
#define OG_MODE_USER        0
#define OG_MODE_STANDALONE  1

/* Runtime flags */
#define OG_FLAG_CAPTURE     1
#define OG_FLAG_ALL_FAILS   2
#define OG_FLAG_PRIVILEGED  4

/* Group flags */
#define OG_GRP_PRIV         1

/* High-level trap kinds (shared across standalone vectors and POSIX signals) */
#define OG_TRAP_NONE        0
#define OG_TRAP_ARITH       1
#define OG_TRAP_ILLEGAL     2
#define OG_TRAP_UNALIGN     3
#define OG_TRAP_FEN         4
#define OG_TRAP_MEM         5
#define OG_TRAP_PRIV        6
#define OG_TRAP_OTHER       7

#define OG_MAX_FAILS_PER_GROUP 16

struct og_cpu_info {
    uint64_t caps;          /* +0  */
    uint64_t quirks;        /* +8  */
    uint64_t raw_id0;       /* +16 */
    uint64_t raw_id1;       /* +24 */
    uint64_t mode;          /* +32 */
    uint64_t mask_rev;      /* +40 */
    uint64_t word_bits;     /* +48 */
    uint64_t endian_be;     /* +56 */
    const char *arch_name;  /* +64 */
    const char *cpu_name;   /* +64 + P */
    const char *board_name; /* +64 + 2P */
};

struct og_trap_info {
    uint64_t occurred;      /* +0  */
    uint64_t kind;          /* +8  */
    uint64_t vector;        /* +16 */
    uint64_t pc;            /* +24 */
    uint64_t addr;          /* +32 */
    uint64_t status;        /* +40 */
    uint64_t extra0;        /* +48 */
    uint64_t extra1;        /* +56 */
};

struct og_eval_ctx {
    uint64_t in0;           /* +0  */
    uint64_t in1;           /* +8  */
    uint64_t in2;           /* +16 */
    uint64_t out0;          /* +24 */
    uint64_t out1;          /* +32 */
    uint64_t scratch;       /* +40 */
    uint64_t opcode;        /* +48 */
};

typedef void (*og_eval_fn)(struct og_eval_ctx *ctx);
typedef void (*og_putc_fn)(uint64_t ch);
typedef void (*og_exit_fn)(uint64_t code);
typedef void (*og_detect_fn)(struct og_cpu_info *info);
typedef uint64_t (*og_trap_try_fn)(og_eval_fn fn, struct og_eval_ctx *ctx,
                                   struct og_trap_info *trap);

struct og_rt_ops {
    uint64_t flags;         /* +0  */
    uint64_t scratch_ptr;   /* +8  */
    uint64_t scratch_size;  /* +16 */
    og_putc_fn putc;        /* +24 */
    og_exit_fn exit;        /* +24 + P */
    og_detect_fn detect;    /* +24 + 2P */
    og_trap_try_fn trap_try;/* +24 + 3P */
};

struct og_case {
    uint64_t in0;           /* +0  */
    uint64_t in1;           /* +8  */
    uint64_t in2;           /* +16 */
    uint64_t exp0;          /* +24 (or exact standalone trap vector if exp_trap != 0) */
    uint64_t exp_trap;      /* +32 */
    uint64_t quirk_mask;    /* +40 */
    uint64_t quirk_exp0;    /* +48 */
    uint64_t opcode;        /* +56 */
    og_eval_fn fn;          /* +64 */
    const char *id;         /* +64 + P */
    const char *spec;       /* +64 + 2P */
};

struct og_group {
    uint64_t req_caps;      /* +0  */
    uint64_t excl_caps;     /* +8  */
    uint64_t n_cases;       /* +16 */
    uint64_t flags;         /* +24 */
    const char *name;       /* +32 */
    const struct og_case *cases; /* +32 + P */
};

struct og_suite {
    uint64_t n_groups;      /* +0  */
    uint64_t inst_tested;   /* +8  */
    uint64_t inst_total;    /* +16 */
    uint64_t behav_tested;  /* +24 */
    uint64_t behav_total;   /* +32 */
    const char *arch_name;  /* +40 */
    const struct og_group *groups; /* +40 + P */
};

uint64_t og_run_suite(const struct og_rt_ops *rt, const struct og_suite *suite);

#endif
