/*
 * Portable POSIX user-mode runtime wrapper for opcode-gym (MIT License).
 *
 * Expects OG_PAYLOAD_* macros, og_payload_bytes[], and og_payload_relocs[]
 * prepended by tools/img/posix_c.py.
 *
 * Works on Linux, OpenBSD, NetBSD, OSF/1, Ultrix, IRIX, AIX with any C compiler.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <setjmp.h>
#include <unistd.h>
#include <sys/mman.h>

#ifndef MAP_ANONYMOUS
#ifdef MAP_ANON
#define MAP_ANONYMOUS MAP_ANON
#endif
#endif

struct og_cpu_info {
    uint64_t caps;
    uint64_t quirks;
    uint64_t raw_id0;
    uint64_t raw_id1;
    uint64_t mode;
    uint64_t mask_rev;
    uint64_t word_bits;
    uint64_t endian_be;
    const char *arch_name;
    const char *cpu_name;
    const char *board_name;
};

struct og_trap_info {
    uint64_t occurred;
    uint64_t kind;
    uint64_t vector;
    uint64_t pc;
    uint64_t addr;
    uint64_t status;
    uint64_t extra0;
    uint64_t extra1;
};

struct og_eval_ctx {
    uint64_t in0;
    uint64_t in1;
    uint64_t in2;
    uint64_t out0;
    uint64_t out1;
    uint64_t scratch;
    uint64_t opcode;
};

typedef void (*og_eval_fn)(struct og_eval_ctx *ctx);
typedef void (*og_putc_fn)(uint64_t ch);
typedef void (*og_exit_fn)(uint64_t code);
typedef void (*og_detect_fn)(struct og_cpu_info *info);
typedef uint64_t (*og_trap_try_fn)(og_eval_fn fn, struct og_eval_ctx *ctx,
                                   struct og_trap_info *trap);

struct og_rt_ops {
    uint64_t flags;
    uint64_t scratch_ptr;
    uint64_t scratch_size;
    og_putc_fn putc;
    og_exit_fn exit;
    og_detect_fn detect;
    og_trap_try_fn trap_try;
};

typedef uint64_t (*og_payload_entry_fn)(const struct og_rt_ops *rt);

static sigjmp_buf g_trap_jmp;
static volatile sig_atomic_t g_in_trap_try = 0;
static struct og_trap_info *g_active_trap = NULL;

static void posix_sig_handler(int sig, siginfo_t *si, void *uc)
{
    (void)uc;
    if (!g_in_trap_try) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    if (g_active_trap != NULL) {
        g_active_trap->occurred = 1;
        g_active_trap->vector = (uint64_t)sig;
        if (si != NULL) {
            g_active_trap->addr = (uint64_t)(uintptr_t)si->si_addr;
            g_active_trap->status = (uint64_t)(unsigned int)si->si_code;
        }
        switch (sig) {
        case SIGFPE:  g_active_trap->kind = 1; break; /* OG_TRAP_ARITH */
        case SIGILL:  g_active_trap->kind = 2; break; /* OG_TRAP_ILLEGAL */
        case SIGBUS:  g_active_trap->kind = 3; break; /* OG_TRAP_UNALIGN */
        case SIGSEGV: g_active_trap->kind = 5; break; /* OG_TRAP_MEM */
        default:      g_active_trap->kind = 7; break; /* OG_TRAP_OTHER */
        }
    }
    siglongjmp(g_trap_jmp, 1);
}

static void posix_putc(uint64_t ch)
{
    unsigned char c = (unsigned char)ch;
    if (write(1, &c, 1) < 0) {
        /* ignore */
    }
}

static void posix_exit(uint64_t code)
{
    _exit((int)code);
}

static uint64_t posix_trap_try(og_eval_fn fn, struct og_eval_ctx *ctx,
                               struct og_trap_info *trap)
{
    g_active_trap = trap;
    g_in_trap_try = 1;
    if (sigsetjmp(g_trap_jmp, 1) == 0) {
        fn(ctx);
        g_in_trap_try = 0;
        g_active_trap = NULL;
        return 0;
    }
    g_in_trap_try = 0;
    g_active_trap = NULL;
    return 1;
}

static void flush_icache_range(void *start, size_t len)
{
#if defined(__GNUC__) || defined(__clang__)
    __builtin___clear_cache((char *)start, (char *)start + len);
#else
    (void)start;
    (void)len;
#endif
}

int main(int argc, char **argv)
{
    struct sigaction sa;
    struct og_rt_ops ops;
    unsigned char *mem;
    unsigned char *scratch;
    size_t total_sz;
    unsigned long i;
    int sigs[4] = { SIGFPE, SIGILL, SIGBUS, SIGSEGV };
    uint64_t flags = 0;
    og_payload_entry_fn entry;

    for (i = 1; i < (unsigned long)argc; i++) {
        if (strcmp(argv[i], "--capture") == 0) {
            flags |= 1; /* OG_FLAG_CAPTURE */
        } else if (strcmp(argv[i], "--all-fails") == 0) {
            flags |= 2; /* OG_FLAG_ALL_FAILS */
        }
    }

    total_sz = (size_t)(OG_PAYLOAD_DATA_SIZE + OG_PAYLOAD_BSS_SIZE + 4096UL);
    mem = (unsigned char *)mmap(NULL, total_sz,
                                PROT_READ | PROT_WRITE | PROT_EXEC,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap payload");
        return 2;
    }
    memset(mem, 0, total_sz);
    memcpy(mem, og_payload_bytes, (size_t)OG_PAYLOAD_DATA_SIZE);

    /* Apply base relocations */
    for (i = 0; i < OG_PAYLOAD_N_RELOCS; i++) {
        unsigned long off = og_payload_relocs[i];
#if OG_PAYLOAD_PTR_BITS == 64
        uint64_t val = 0;
        int b;
        for (b = 0; b < 8; b++) {
#if OG_PAYLOAD_BIG_ENDIAN
            val = (val << 8) | mem[off + (unsigned long)b];
#else
            val |= ((uint64_t)mem[off + (unsigned long)b]) << (b * 8);
#endif
        }
        val += (uint64_t)(uintptr_t)mem;
        for (b = 0; b < 8; b++) {
#if OG_PAYLOAD_BIG_ENDIAN
            mem[off + (unsigned long)(7 - b)] = (unsigned char)(val >> (b * 8));
#else
            mem[off + (unsigned long)b] = (unsigned char)(val >> (b * 8));
#endif
        }
#else
        uint32_t val = 0;
        int b;
        for (b = 0; b < 4; b++) {
#if OG_PAYLOAD_BIG_ENDIAN
            val = (val << 8) | mem[off + (unsigned long)b];
#else
            val |= ((uint32_t)mem[off + (unsigned long)b]) << (b * 8);
#endif
        }
        val += (uint32_t)(uintptr_t)mem;
        for (b = 0; b < 4; b++) {
#if OG_PAYLOAD_BIG_ENDIAN
            mem[off + (unsigned long)(3 - b)] = (unsigned char)(val >> (b * 8));
#else
            mem[off + (unsigned long)b] = (unsigned char)(val >> (b * 8));
#endif
        }
#endif
    }

    flush_icache_range(mem, total_sz);

    scratch = (unsigned char *)mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (scratch == MAP_FAILED) {
        perror("mmap scratch");
        return 2;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = posix_sig_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    for (i = 0; i < 4; i++) {
        sigaction(sigs[i], &sa, NULL);
    }

    memset(&ops, 0, sizeof(ops));
    ops.flags = flags;
    ops.scratch_ptr = (uint64_t)(uintptr_t)scratch;
    ops.scratch_size = 8192;
    ops.putc = posix_putc;
    ops.exit = posix_exit;
    ops.detect = NULL; /* filled in by payload entry stub */
    ops.trap_try = posix_trap_try;

    entry = (og_payload_entry_fn)(uintptr_t)(mem + OG_PAYLOAD_ENTRY_OFF);
    return (int)entry(&ops);
}
