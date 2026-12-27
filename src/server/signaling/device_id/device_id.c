// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file device_id.c
 * @brief Stable MAC-derived device UUID - implementation. See device_id.h.
 */

#include "server/signaling/device_id/device_id.h"
#include "shared/hex/hex.h"

#if PROTOCORE_ENABLE_DEVICE_ID

#include "server/core/worker/worker.h" // protocore_secure_guard: the cellblock the digest borrow comes from
#include "src/sha1.h"                  // sha1: the digest of the name

EMBED_BEGIN_DECLS

// RFC 4122 DNS namespace UUID (6ba7b810-9dad-11d1-80b4-00c04fd430c8).
static const embed_u8 NS_DNS[16] = {0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
                                    0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8};

// The lowercase hex character for one nibble.
static char hex_digit(const embed_u8 *work, embed_u8 nibble)
{
    HexV.args.nibble = nibble;
    HexV.args.upper = EMBED_FALSE;
    Hex.digit(work);
    return HexV.ch;
}

void protocore_device_id_from_mac(const embed_u8 *work)
{
    (void)work;
    const embed_u8 *mac = DeviceIdV.args.mac;
    char *out = DeviceIdV.args.out;

    // UUIDv5 name = lowercase MAC hex (12 chars, no separators).
    embed_u8 input[16 + 12];
    for (int i = 0; i < 16; i++)
    {
        input[i] = NS_DNS[i];
    }
    for (int i = 0; i < 6; i++)
    {
        input[16 + i * 2] = (embed_u8)hex_digit(work, (embed_u8)(mac[i] >> 4));
        input[16 + i * 2 + 1] = (embed_u8)hex_digit(work, (embed_u8)(mac[i] & 0x0F));
    }

    embed_u8 h[IDEMIP_SHA1_LEN];
    const MaxSecurityGuard *guard = protocore_secure_guard();
    embed_u8 *w = (embed_u8 *)guard->temporary_buf_alloc(IDEMIP_SHA1_WORK_BYTES, protocore_secure_owner());
    if (!w)
    {
        out[0] = '\0';
        return;
    }
    sha1.begin(w);
    sha1.take(w, input, EMBED_SIZEOF(input));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = h, .at = sha1.finish(w), .size = EMBED_SIZEOF(h));
    guard->buf_release(w, protocore_secure_owner());
    h[6] = (embed_u8)((h[6] & 0x0F) | 0x50); // version 5
    h[8] = (embed_u8)((h[8] & 0x3F) | 0x80); // RFC 4122 variant

    // Format as 8-4-4-4-12 (16 bytes -> 32 hex + 4 dashes).
    static const int groups[5] = {4, 2, 2, 2, 6};
    int hi = 0;
    int oi = 0;
    for (int g = 0; g < 5; g++)
    {
        if (g)
        {
            out[oi++] = '-';
        }
        for (int b = 0; b < groups[g]; b++)
        {
            out[oi++] = hex_digit(work, (embed_u8)(h[hi] >> 4));
            out[oi++] = hex_digit(work, (embed_u8)(h[hi] & 0x0F));
            hi++;
        }
    }
    out[oi] = '\0';
}

#if PROTOCORE_HAS_VENDOR_MAC
void protocore_device_id_uuid(const embed_u8 *work)
{
    embed_u8 mac[6] = {0};
    (void)protocore_platform_mac_read(mac); // the stable factory address; leaves zeros when it has none
    DeviceIdV.args.mac = mac;
    protocore_device_id_from_mac(work);
}
#endif

/** @brief The operands and the outcome. */
DeviceIdVars DeviceIdV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DEVICE_ID
