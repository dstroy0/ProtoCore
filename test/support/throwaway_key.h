// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Test-only throwaway key material. A functional test that needs "a host key"
// (as opposed to a fixed known-answer vector) should not depend on one embedded
// private key: generate a fresh one each run so no test silently relies on a
// specific key, and so no private bytes live in the repo.
//
// This borrows the discipline from fuzzing and not fixed-fixture unit tests:
// the seed is fresh-random per run BUT is logged and can be pinned via the
// PROTOCORE_TEST_KEY_SEED environment variable (64 hex chars). Thus any failure
// reproduces exactly - which keeps a randomized input honest in a suite that is
// otherwise deterministic. Known-answer vectors (test_crypto_kat, RFC vectors)
// stay fixed and must never use this.
//
// Ed25519 only: a seed is 32 random bytes, which a test can draw for itself. The RSA-2048 half of
// the same pairing is generated at build time instead, into
// test/fixtures/ssh_test_host_key/ssh_test_keys.h by tools/crypto/gen_ssh_test_keys.py -
// PROTOCORE_SSH_THROWAWAY_KEY_* new per run beside PROTOCORE_SSH_BASELINE_KEY_* from the committed fixture.

#ifndef PROTOCORE_TEST_THROWAWAY_KEY_H
#define PROTOCORE_TEST_THROWAWAY_KEY_H

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/mmgr_config.h" // MMGR_CARCER_MAX: the read bound of a text with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "shared/console/console.h" // protocore_console_put: the text of the program to the console

// Value of one hex digit, or -1 if the character is not one.
static inline int throwaway_nib(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

// Fill out[32] with a throwaway Ed25519 seed. If PROTOCORE_TEST_KEY_SEED holds 64 hex
// chars it is used verbatim (reproduce a run); otherwise a fresh random seed is
// drawn. Either way the seed is logged with the exact re-pin command.
static inline void throwaway_ed25519_seed(embed_u8 out[32])
{
    char pin[80];
    embed_bool pinned = EMBED_FALSE;
    if (protocore_platform_env_get("PROTOCORE_TEST_KEY_SEED", pin, EMBED_SIZEOF(pin)) &&
        EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = (pin), .cap = EMBED_SIZEOF(pin)) >= 64)
    {
        embed_u8 tmp[32]; // parse into a scratch buffer; only commit to out[] once fully valid
        pinned = EMBED_TRUE;
        for (int i = 0; i < 32 && pinned; i++)
        {
            int hi = throwaway_nib(pin[2 * i]), lo = throwaway_nib(pin[2 * i + 1]);
            if (hi < 0 || lo < 0)
            {
                pinned = EMBED_FALSE; // not valid hex -> fall back to random (out[] never saw pin bytes)
            }
            else
            {
                tmp[i] = (embed_u8)((hi << 4) | lo);
            }
        }
        if (pinned)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (out), .src = (tmp), .bytes = (32));
        }
    }
    if (pinned)
    {
        // Reproduced from the caller-supplied seed - it is already known to them. Thus do not echo it
        // back (echoing getenv-sourced bytes to stdout is what a taint scan flags, and adds nothing).
        protocore_console_put(
            PROTOCORE_CONSOLE_OUT,
            (const mmgr_field[]){
                {MMGR_FK_LIT, 0u,
                 (embed_u16)(EMBED_SIZEOF("[throwaway-key] ed25519 seed pinned via PROTOCORE_TEST_KEY_SEED\n") - 1u),
                 "[throwaway-key] ed25519 seed pinned via PROTOCORE_TEST_KEY_SEED\n"},
                MMGR_END},
            EMBED_NULL, 0u);
        return;
    }

    // OS entropy on the host. A seed the kernel did not supply is not a throwaway key. Thus a read
    // that comes up short aborts the run and not handing back a partly-filled buffer.
    const embed_i64 urandom = protocore_platform_file_open("/dev/urandom", PROTOCORE_FILE_READ);
    if (urandom == -1 || protocore_platform_file_read(urandom, out, 32u) != 32)
    {
        static const char fail[] = "[throwaway-key] no OS entropy: /dev/urandom unreadable\n";
        protocore_console_write(PROTOCORE_CONSOLE_OUT, fail, EMBED_SIZEOF(fail) - 1u);
        if (urandom != -1)
        {
            protocore_platform_file_close(urandom);
        }
        protocore_platform_exit(134);
    }
    protocore_platform_file_close(urandom);

    char hex[65];
    static const char *H = "0123456789abcdef";
    for (int i = 0; i < 32; i++)
    {
        hex[2 * i] = H[out[i] >> 4];
        hex[2 * i + 1] = H[out[i] & 0x0f];
    }
    hex[64] = '\0';
    protocore_console_put(
        PROTOCORE_CONSOLE_OUT,
        (const mmgr_field[]){{MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF("[throwaway-key] ed25519 seed=") - 1u),
                              "[throwaway-key] ed25519 seed="},
                             MMGR_STR,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(" (re-pin: PROTOCORE_TEST_KEY_SEED=") - 1u),
                              " (re-pin: PROTOCORE_TEST_KEY_SEED="},
                             MMGR_STR,
                             {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(")\n") - 1u), ")\n"},
                             MMGR_END},
        (const mmgr_fval[]){MMGR_VSTR((const char *)(hex)), MMGR_VSTR((const char *)(hex))}, 2u);
}

#endif // PROTOCORE_TEST_THROWAWAY_KEY_H
