/*
 * opcode-gym freestanding core test harness (MIT License).
 *
 * Uses a deliberately simple C subset so tools/minicc can compile it for
 * every target architecture while host GCC/Clang can also compile and
 * unit-test it directly under ASan/UBSan.
 */

#include "harness.h"

static void og_puts(const struct og_rt_ops *rt, const char *s)
{
    uint64_t i;
    uint8_t ch;
    i = 0;
    while (1) {
        ch = (uint8_t)s[i];
        if (ch == 0) {
            break;
        }
        rt->putc((uint64_t)ch);
        i = i + 1;
    }
}

static void og_put_hex(const struct og_rt_ops *rt, uint64_t val, uint64_t digits)
{
    uint64_t shift;
    uint64_t nib;
    uint64_t ch;

    shift = (digits - 1) * 4;
    while (1) {
        nib = (val >> shift) & 15;
        if (nib < 10) {
            ch = 48 + nib;
        } else {
            ch = 87 + nib;
        }
        rt->putc(ch);
        if (shift == 0) {
            break;
        }
        shift = shift - 4;
    }
}

static uint64_t og_udiv10(uint64_t n)
{
    uint64_t q;
    uint64_t r;

    q = (n >> 1) + (n >> 2);
    q = q + (q >> 4);
    q = q + (q >> 8);
    q = q + (q >> 16);
    q = q + (q >> 32);
    q = q >> 3;
    r = n - (((q << 2) + q) << 1);
    if (r > 9) {
        q = q + 1;
    }
    return q;
}

static void og_put_u64_dec(const struct og_rt_ops *rt, uint64_t val)
{
    uint8_t buf[24];
    uint64_t n;
    uint64_t q;
    uint64_t r;

    if (val == 0) {
        rt->putc(48);
        return;
    }
    n = 0;
    while (val > 0) {
        q = og_udiv10(val);
        r = val - (((q << 2) + q) << 1);
        buf[n] = (uint8_t)(48 + r);
        n = n + 1;
        val = q;
    }
    while (n > 0) {
        n = n - 1;
        rt->putc((uint64_t)buf[n]);
    }
}

static uint64_t og_fnv1a_u64(uint64_t h, uint64_t v)
{
    uint64_t i;
    uint64_t b;
    /* FNV-1a 64-bit prime = 0x100000001b3 */
    i = 0;
    while (i < 8) {
        b = (v >> (i * 8)) & 255;
        h = h ^ b;
        h = h * 1099511628211ULL;
        i = i + 1;
    }
    return h;
}

static void og_print_target(const struct og_rt_ops *rt,
                            const struct og_cpu_info *cpu)
{
    og_puts(rt, "@TARGET arch=");
    og_puts(rt, cpu->arch_name);
    og_puts(rt, " mode=");
    if (cpu->mode == OG_MODE_STANDALONE) {
        og_puts(rt, "standalone");
    } else {
        og_puts(rt, "user");
    }
    og_puts(rt, " board=");
    og_puts(rt, cpu->board_name);
    og_puts(rt, " endian=");
    if (cpu->endian_be != 0) {
        og_puts(rt, "be");
    } else {
        og_puts(rt, "le");
    }
    og_puts(rt, " cpu=");
    og_puts(rt, cpu->cpu_name);
    og_puts(rt, " mask=");
    og_put_u64_dec(rt, cpu->mask_rev);
    og_puts(rt, " raw0=0x");
    og_put_hex(rt, cpu->raw_id0, 16);
    og_puts(rt, " raw1=0x");
    og_put_hex(rt, cpu->raw_id1, 16);
    og_puts(rt, " caps=0x");
    og_put_hex(rt, cpu->caps, 16);
    og_puts(rt, " quirks=0x");
    og_put_hex(rt, cpu->quirks, 16);
    rt->putc(10);
}

static void og_print_fail(const struct og_rt_ops *rt,
                          const char *gname,
                          uint64_t idx,
                          const struct og_case *c,
                          const struct og_eval_ctx *ctx,
                          const struct og_trap_info *trap,
                          uint64_t exp0)
{
    uint64_t got_trap;

    got_trap = 0;
    if (trap->occurred != 0) {
        got_trap = trap->kind;
    }

    og_puts(rt, "@FAIL group=");
    og_puts(rt, gname);
    og_puts(rt, " idx=");
    og_put_u64_dec(rt, idx);
    og_puts(rt, " id=");
    og_puts(rt, c->id);
    og_puts(rt, " spec=");
    og_puts(rt, c->spec);
    og_puts(rt, " op=0x");
    og_put_hex(rt, c->opcode, 8);
    og_puts(rt, " in0=0x");
    og_put_hex(rt, c->in0, 16);
    og_puts(rt, " in1=0x");
    og_put_hex(rt, c->in1, 16);
    og_puts(rt, " in2=0x");
    og_put_hex(rt, c->in2, 16);
    og_puts(rt, " exp=0x");
    og_put_hex(rt, exp0, 16);
    og_puts(rt, " got=0x");
    og_put_hex(rt, ctx->out0, 16);
    og_puts(rt, " trap_exp=");
    og_put_u64_dec(rt, c->exp_trap);
    og_puts(rt, " trap_got=");
    og_put_u64_dec(rt, got_trap);
    if (trap->occurred != 0) {
        og_puts(rt, " tvec=0x");
        og_put_hex(rt, trap->vector, 8);
        og_puts(rt, " tpc=0x");
        og_put_hex(rt, trap->pc, 16);
        og_puts(rt, " taddr=0x");
        og_put_hex(rt, trap->addr, 16);
        og_puts(rt, " tstat=0x");
        og_put_hex(rt, trap->status, 16);
    }
    rt->putc(10);
}

static void og_print_rec(const struct og_rt_ops *rt,
                         const char *gname,
                         uint64_t idx,
                         const struct og_case *c,
                         const struct og_eval_ctx *ctx,
                         const struct og_trap_info *trap)
{
    uint64_t got_trap;

    got_trap = 0;
    if (trap->occurred != 0) {
        got_trap = trap->kind;
    }

    og_puts(rt, "@REC group=");
    og_puts(rt, gname);
    og_puts(rt, " idx=");
    og_put_u64_dec(rt, idx);
    og_puts(rt, " id=");
    og_puts(rt, c->id);
    og_puts(rt, " op=0x");
    og_put_hex(rt, c->opcode, 8);
    og_puts(rt, " in0=0x");
    og_put_hex(rt, c->in0, 16);
    og_puts(rt, " in1=0x");
    og_put_hex(rt, c->in1, 16);
    og_puts(rt, " in2=0x");
    og_put_hex(rt, c->in2, 16);
    og_puts(rt, " got=0x");
    og_put_hex(rt, ctx->out0, 16);
    og_puts(rt, " trap=");
    og_put_u64_dec(rt, got_trap);
    og_puts(rt, " tvec=0x");
    og_put_hex(rt, trap->vector, 8);
    rt->putc(10);
}

static void og_clear_trap(struct og_trap_info *t)
{
    t->occurred = 0;
    t->kind = 0;
    t->vector = 0;
    t->pc = 0;
    t->addr = 0;
    t->status = 0;
    t->extra0 = 0;
    t->extra1 = 0;
}

uint64_t og_run_suite(const struct og_rt_ops *rt, const struct og_suite *suite)
{
    struct og_cpu_info cpu;
    struct og_eval_ctx ctx;
    struct og_trap_info trap;
    uint64_t gi;
    uint64_t ci;
    uint64_t g_pass;
    uint64_t g_fail;
    uint64_t g_skip;
    uint64_t c_pass_total;
    uint64_t c_fail_total;
    uint64_t grp_pass;
    uint64_t grp_fail;
    uint64_t crc;
    uint64_t exp0;
    uint64_t got_trap;
    uint64_t ok;
    uint64_t missing_caps;
    uint64_t bad_caps;
    const struct og_group *grp;
    const struct og_case *c;

    cpu.caps = 0;
    cpu.quirks = 0;
    cpu.raw_id0 = 0;
    cpu.raw_id1 = 0;
    cpu.mode = OG_MODE_STANDALONE;
    cpu.mask_rev = 0;
    cpu.word_bits = 64;
    cpu.endian_be = 0;
    cpu.arch_name = suite->arch_name;
    cpu.cpu_name = "unknown";
    cpu.board_name = "unknown";

    if (rt->detect != 0) {
        rt->detect(&cpu);
    }

    og_puts(rt, "@SUITE opcode-gym v0.1 arch=");
    og_puts(rt, suite->arch_name);
    rt->putc(10);
    og_print_target(rt, &cpu);

    g_pass = 0;
    g_fail = 0;
    g_skip = 0;
    c_pass_total = 0;
    c_fail_total = 0;

    gi = 0;
    while (gi < suite->n_groups) {
        grp = &suite->groups[gi];

        missing_caps = grp->req_caps & (~cpu.caps);
        bad_caps = grp->excl_caps & cpu.caps;

        if (((grp->flags & OG_GRP_PRIV) != 0) && ((rt->flags & OG_FLAG_PRIVILEGED) == 0)) {
            og_puts(rt, "SKIP  ");
            og_puts(rt, grp->name);
            og_puts(rt, " (requires privileged/standalone)");
            rt->putc(10);
            g_skip = g_skip + 1;
            gi = gi + 1;
            continue;
        }
        if (missing_caps != 0) {
            og_puts(rt, "SKIP  ");
            og_puts(rt, grp->name);
            og_puts(rt, " (missing caps=0x");
            og_put_hex(rt, missing_caps, 8);
            og_puts(rt, ")");
            rt->putc(10);
            g_skip = g_skip + 1;
            gi = gi + 1;
            continue;
        }
        if (bad_caps != 0) {
            og_puts(rt, "SKIP  ");
            og_puts(rt, grp->name);
            og_puts(rt, " (excluded caps=0x");
            og_put_hex(rt, bad_caps, 8);
            og_puts(rt, ")");
            rt->putc(10);
            g_skip = g_skip + 1;
            gi = gi + 1;
            continue;
        }

        /* FNV-1a 64-bit offset basis = 0xcbf29ce484222325 */
        crc = 14695981039346656037ULL;
        grp_pass = 0;
        grp_fail = 0;

        ci = 0;
        while (ci < grp->n_cases) {
            c = &grp->cases[ci];

            if ((c->exp_trap != 0) && (rt->trap_try == 0)) {
                /* Cannot run trap-expecting case without trap_try support */
                ci = ci + 1;
                continue;
            }

            ctx.in0 = c->in0;
            ctx.in1 = c->in1;
            ctx.in2 = c->in2;
            ctx.out0 = 6148914691236517205ULL; /* 0x5555555555555555 sentinel */
            ctx.out1 = 0;
            ctx.scratch = rt->scratch_ptr;
            ctx.opcode = c->opcode;

            og_clear_trap(&trap);
            if (rt->trap_try != 0) {
                rt->trap_try(c->fn, &ctx, &trap);
            } else {
                c->fn(&ctx);
            }

            got_trap = 0;
            if (trap.occurred != 0) {
                got_trap = trap.kind;
            }

            if (trap.occurred != 0) {
                crc = og_fnv1a_u64(crc, (got_trap << 32) | trap.vector);
            } else {
                crc = og_fnv1a_u64(crc, ctx.out0);
            }

            if ((rt->flags & OG_FLAG_CAPTURE) != 0) {
                og_print_rec(rt, grp->name, ci, c, &ctx, &trap);
            }

            exp0 = c->exp0;
            if ((c->quirk_mask != 0) && ((cpu.quirks & c->quirk_mask) != 0)) {
                exp0 = c->quirk_exp0;
            }

            ok = 1;
            if (got_trap != c->exp_trap) {
                ok = 0;
            } else {
                if (c->exp_trap == 0) {
                    if (ctx.out0 != exp0) {
                        ok = 0;
                    }
                } else {
                    /* In standalone mode, if exp0 != 0, also check exact hardware vector */
                    if ((cpu.mode == OG_MODE_STANDALONE) && (exp0 != 0)) {
                        if (trap.vector != exp0) {
                            ok = 0;
                        }
                    }
                }
            }

            if (ok != 0) {
                grp_pass = grp_pass + 1;
            } else {
                grp_fail = grp_fail + 1;
                if ((grp_fail <= OG_MAX_FAILS_PER_GROUP) ||
                    ((rt->flags & OG_FLAG_ALL_FAILS) != 0)) {
                    og_print_fail(rt, grp->name, ci, c, &ctx, &trap, exp0);
                }
            }

            ci = ci + 1;
        }

        c_pass_total = c_pass_total + grp_pass;
        c_fail_total = c_fail_total + grp_fail;

        if (grp_fail == 0) {
            og_puts(rt, "PASS  ");
            g_pass = g_pass + 1;
        } else {
            og_puts(rt, "FAIL  ");
            g_fail = g_fail + 1;
        }
        og_puts(rt, grp->name);
        og_puts(rt, " (");
        og_put_u64_dec(rt, grp_pass);
        og_puts(rt, "/");
        og_put_u64_dec(rt, grp_pass + grp_fail);
        og_puts(rt, ") crc=");
        og_put_hex(rt, crc, 16);
        rt->putc(10);

        gi = gi + 1;
    }

    og_puts(rt, "@VERDICT ");
    if (g_fail == 0) {
        og_puts(rt, "PASS");
    } else {
        og_puts(rt, "FAIL");
    }
    og_puts(rt, " groups_pass=");
    og_put_u64_dec(rt, g_pass);
    og_puts(rt, " groups_fail=");
    og_put_u64_dec(rt, g_fail);
    og_puts(rt, " groups_skip=");
    og_put_u64_dec(rt, g_skip);
    og_puts(rt, " checks_pass=");
    og_put_u64_dec(rt, c_pass_total);
    og_puts(rt, " checks_fail=");
    og_put_u64_dec(rt, c_fail_total);
    rt->putc(10);

    og_puts(rt, "@COVERAGE arch=");
    og_puts(rt, suite->arch_name);
    og_puts(rt, " inst_tested=");
    og_put_u64_dec(rt, suite->inst_tested);
    og_puts(rt, " inst_total=");
    og_put_u64_dec(rt, suite->inst_total);
    og_puts(rt, " behav_tested=");
    og_put_u64_dec(rt, suite->behav_tested);
    og_puts(rt, " behav_total=");
    og_put_u64_dec(rt, suite->behav_total);
    rt->putc(10);

    if (rt->exit != 0) {
        if (g_fail == 0) {
            rt->exit(0);
        } else {
            rt->exit(1);
        }
    }
    return g_fail;
}
