// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file extension.c
 * @brief RFC 8308 extension negotiation.
 */

#include "octetus_introitus_exitus/octetus_introitus_exitus.h"
#include "protocore_config.h" // the entry point: the widths
#include "spatium/spatium.h"

#if PROTOCORE_ENABLE_SSH

#include "network_drivers/presentation/ssh/common/common.h"
#include "network_drivers/presentation/ssh/transport/extension/extension.h"
#include "network_drivers/presentation/ssh/transport/transport/transport.h" // ssh_kex_prefer_rsa()

// sec 2.2: the indicator each role offers. A client sends the first, a server the second, and each
// looks for the other's.
#define EXT_INFO_C "ext-info-c"
#define EXT_INFO_S "ext-info-s"

// The indicator of the strict key exchange, one for each role. OpenSSH defines the names (PROTOCOL sec 1.10).
#define STRICT_C "kex-strict-c-v00@openssh.com"
#define STRICT_S "kex-strict-s-v00@openssh.com"

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

const char *protocore_extension_info_indicator(const embed_u8 *work, embed_bool client_role)
{
    (void)work;

    return client_role ? EXT_INFO_C : EXT_INFO_S;
}

const char *protocore_extension_strict_indicator(const embed_u8 *work, embed_bool client_role)
{
    (void)work;

    return client_role ? STRICT_C : STRICT_S;
}

const char *protocore_extension_indicators(const embed_u8 *work, embed_bool client_role)
{
    (void)work;

    return client_role ? EXT_INFO_C "," STRICT_C : EXT_INFO_S "," STRICT_S;
}

int protocore_extension_build(const embed_u8 *work, embed_u8 *out, embed_word *len, embed_word cap)
{
    (void)work;

    // byte SSH_MSG_EXT_INFO || uint32 nr-extensions || (string name, string value)*
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg, .buf = out, .cap = cap);
    EMBED_CALL(byteio.put, OctetusCfg, .write_span = &w, .byte = SSH_MSG_EXT_INFO);
    EMBED_CALL(byteio.put_be, OctetusCfg, .write_span = &w, .value = 1, .bytes = 4); // one extension
    protocore_ssh_wr_cstr(&w, "server-sig-algs");                                    // extension name
    // The client public-key signature algorithms that userauth accepts. The verifier can always
    // verify each of them, for any host key of this end. The order is the preference of this end.
    // Thus a modern client picks the preferred type. The list has both RSA hashes (rsa-sha2-512
    // first, RFC 8332). The verifier picks the hash from the algorithm name that the client chose.
    const char *siglist = ssh_kex_prefer_rsa() ? "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"
                                               : "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";
    protocore_ssh_wr_cstr(&w, siglist); // value: accepted client-sig algorithms
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return -1;
    }
    *len = w.pos;
    return 0;
}

#endif // PROTOCORE_ENABLE_SSH
