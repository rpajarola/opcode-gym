/*
 * Host unit test for core/harness.c (compiled with host gcc + ASan/UBSan).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

#include "../core/harness.h"

static char outbuf[65536];
static size_t outlen = 0;
static uint64_t last_exit_code = 99;

static void host_putc(uint64_t ch)
{
    assert(outlen + 1 < sizeof(outbuf));
    outbuf[outlen++] = (char)ch;
    outbuf[outlen] = '\0';
}

static void host_exit(uint64_t code)
{
    last_exit_code = code;
}

static uint64_t fake_quirks = 0;

static void host_detect(struct og_cpu_info *info)
{
    info->caps = 0x3;
    info->quirks = fake_quirks;
    info->raw_id0 = 0x1122334455667788ULL;
    info->raw_id1 = 0x99aabbccddeeff00ULL;
    info->mode = OG_MODE_STANDALONE;
    info->mask_rev = 11;
    info->word_bits = 64;
    info->endian_be = 0;
    info->arch_name = "mock";
    info->cpu_name = "mock-v1";
    info->board_name = "host-unit";
}

static void fn_add(struct og_eval_ctx *ctx)
{
    ctx->out0 = ctx->in0 + ctx->in1;
}

static void fn_bad(struct og_eval_ctx *ctx)
{
    ctx->out0 = ctx->in0 ^ 1;
}

static void fn_trap_arith(struct og_eval_ctx *ctx)
{
    /* Sentinel value for mock trap_try */
    ctx->out1 = 0xdead0001ULL;
}

static uint64_t host_trap_try(og_eval_fn fn, struct og_eval_ctx *ctx,
                              struct og_trap_info *trap)
{
    fn(ctx);
    if (ctx->out1 == 0xdead0001ULL) {
        trap->occurred = 1;
        trap->kind = OG_TRAP_ARITH;
        trap->vector = 0x0060;
        trap->pc = 0x1000;
        trap->status = 0x42;
        return 1;
    }
    return 0;
}

int main(void)
{
    static uint8_t scratch[4096];

    struct og_case cases_pass[] = {
        { 10, 20, 0, 30, 0, 0, 0, 0x12345678, fn_add, "add.10_20", "mock.inst.add" },
        /* Quirk override test: normal exp=999, quirk 0x1 exp=30 */
        { 10, 20, 0, 999, 0, 0x1, 30, 0x12345678, fn_add, "add.quirk", "mock.inst.add" },
        /* Trap test expecting OG_TRAP_ARITH vector 0x60 */
        { 1, 2, 0, 0x0060, OG_TRAP_ARITH, 0, 0, 0x87654321, fn_trap_arith, "trap.arith", "mock.behav.ovf" },
    };

    struct og_case cases_fail[] = {
        { 10, 20, 0, 30, 0, 0, 0, 0x11111111, fn_bad, "bad.1", "mock.inst.bad" },
    };

    struct og_group groups_ok[] = {
        { 0x1, 0, 3, 0, "basic", cases_pass },
        { 0x80, 0, 1, 0, "needs_cap", cases_fail },
        { 0x0, 0, 1, OG_GRP_PRIV, "priv_skip", cases_fail },
    };

    struct og_suite suite_ok = {
        3, 10, 20, 3, 10, "mock", groups_ok
    };

    struct og_rt_ops rt = {
        0, (uint64_t)(uintptr_t)scratch, sizeof(scratch),
        host_putc, host_exit, host_detect, host_trap_try
    };

    /* 1. Passing run with quirk enabled */
    fake_quirks = 0x1;
    outlen = 0;
    last_exit_code = 99;
    assert(og_run_suite(&rt, &suite_ok) == 0);
    assert(last_exit_code == 0);
    assert(strstr(outbuf, "@SUITE opcode-gym v0.1 arch=mock\n") != NULL);
    assert(strstr(outbuf, "@TARGET arch=mock mode=standalone board=host-unit endian=le cpu=mock-v1 mask=11") != NULL);
    assert(strstr(outbuf, "PASS  basic (3/3)") != NULL);
    assert(strstr(outbuf, "SKIP  needs_cap (missing caps=0x00000080)") != NULL);
    assert(strstr(outbuf, "SKIP  priv_skip (requires privileged/standalone)") != NULL);
    assert(strstr(outbuf, "@VERDICT PASS groups_pass=1 groups_fail=0 groups_skip=2 checks_pass=3 checks_fail=0\n") != NULL);
    assert(strstr(outbuf, "@COVERAGE arch=mock inst_tested=10 inst_total=20 behav_tested=3 behav_total=10\n") != NULL);

    /* 2. Failing run when quirk is off + capture mode */
    fake_quirks = 0;
    rt.flags = OG_FLAG_CAPTURE;
    outlen = 0;
    last_exit_code = 99;
    assert(og_run_suite(&rt, &suite_ok) == 1);
    assert(last_exit_code == 1);
    assert(strstr(outbuf, "@REC group=basic idx=0 id=add.10_20") != NULL);
    assert(strstr(outbuf, "@FAIL group=basic idx=1 id=add.quirk spec=mock.inst.add") != NULL);
    assert(strstr(outbuf, "FAIL  basic (2/3)") != NULL);
    assert(strstr(outbuf, "@VERDICT FAIL groups_pass=0 groups_fail=1 groups_skip=2 checks_pass=2 checks_fail=1\n") != NULL);

    printf("host harness unit test PASSED\n");
    return 0;
}
