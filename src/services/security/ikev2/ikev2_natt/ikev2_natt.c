// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ikev2_natt.c
 * @brief IKEv2 NAT traversal (RFC 7296 sec 2.23, RFC 3948 sec 2) - see ikev2_natt.h.
 */

#include "services/security/ikev2/ikev2_natt/ikev2_natt.h"
#include "memoria_operor/memoria_operor.h"

#if PROTOCORE_ENABLE_IKEV2

#include "server/core/worker/worker.h" // the pool the digest borrow comes from
#include "spatium/spatium.h"           // mmgr_span, spat.ok
#include "src/sha1.h"                  // sha1: the digest of a detection payload

// ---------------------------------------------------------------------------
// Literals
// ---------------------------------------------------------------------------

EMBED_BEGIN_DECLS

// SPIi(8) | SPIr(8) | IP(4 or 16) | Port(2): the largest detection digest input (RFC 7296 sec 2.23).
#define PROTOCORE_NATD_INPUT_MAX (PROTOCORE_IKE_SPI_LEN + PROTOCORE_IKE_SPI_LEN + 16 + 2)

// ---------------------------------------------------------------------------
// The handle's state
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// NAT detection (RFC 7296 sec 2.23)
// ---------------------------------------------------------------------------

// The SPIs go in first in header order, then the address octets, then the port big endian.
static embed_word natd_input(uint8_t *buf, const uint8_t *init_spi, const uint8_t *resp_spi, const uint8_t *ip,
                             embed_word ip_len, uint16_t port)
{
    if (!init_spi || !resp_spi || !ip || (ip_len != 4 && ip_len != 16))
    {
        return 0;
    }
    embed_word n = 0;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = init_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    n += PROTOCORE_IKE_SPI_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = resp_spi, .bytes = PROTOCORE_IKE_SPI_LEN);
    n += PROTOCORE_IKE_SPI_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = buf + n, .src = ip, .bytes = ip_len);
    n += ip_len;
    buf[n++] = (uint8_t)(port >> 8);
    buf[n++] = (uint8_t)port;
    return n;
}

static embed_word natd_hash(const uint8_t *init_spi, const uint8_t *resp_spi, const uint8_t *ip, embed_word ip_len,
                            uint16_t port, uint8_t *out)
{
    if (!out)
    {
        return 0;
    }
    uint8_t in[PROTOCORE_NATD_INPUT_MAX];
    embed_word n = natd_input(in, init_spi, resp_spi, ip, ip_len, port);
    if (n == 0)
    {
        return 0;
    }
    mmgr_span w = EMBED_CALL(spat.from, SpatiumCfg,
                             .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_SHA1_WORK_BYTES,
                                                                                             protocore_secure_owner()),
                             .cap = IDEMIP_SHA1_WORK_BYTES);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = w))
    {
        return 0;
    }
    sha1.begin(w.buf);
    sha1.take(w.buf, in, n);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha1.finish(w.buf),
               .size = (embed_word)PROTOCORE_IKE_NATD_HASH_LEN);
    protocore_secure_guard()->buf_release(w.buf, protocore_secure_owner());
    return PROTOCORE_IKE_NATD_HASH_LEN;
}

// A detection payload is a Notify with Protocol ID and SPI Size zero (RFC 7296 sec 3.10).
static embed_word natd_notify_build(const uint8_t *work, uint16_t notify_type, const uint8_t *hash)
{
    IkeV.out.buf = IkeNattV.out.buf;
    IkeV.out.cap = IkeNattV.out.cap;
    IkeV.pl.next_payload = IkeNattV.out.next_payload;
    IkeV.pl.data = hash;
    IkeV.pl.data_len = PROTOCORE_IKE_NATD_HASH_LEN;
    IkeV.prop.protocol_id = IKE_PROTO_NONE;
    IkeV.prop.spi = NULL;
    IkeV.prop.spi_size = 0;
    IkeV.notify.notify_type = notify_type;
    Ike.notify_build(work);
    return IkeV.n;
}

// The digest matches when nothing on that axis was translated.
static embed_bool natd_match(void)
{
    if (!IkeNattV.digest.received)
    {
        return EMBED_FALSE;
    }
    uint8_t expect[PROTOCORE_IKE_NATD_HASH_LEN];
    if (natd_hash(IkeNattV.spi.init_spi, IkeNattV.spi.resp_spi, IkeNattV.addr.ip, IkeNattV.addr.ip_len,
                  IkeNattV.addr.port, expect) == 0)
    {
        return EMBED_FALSE;
    }
    return EMBED_CALL(memor.cmp, MemoriaCfg, .src = expect, .other = IkeNattV.digest.received,
                      .bytes = PROTOCORE_IKE_NATD_HASH_LEN) == 0;
}

void protocore_ike_natt_hash(const uint8_t *work)
{
    (void)work;
    IkeNattV.n = natd_hash(IkeNattV.spi.init_spi, IkeNattV.spi.resp_spi, IkeNattV.addr.ip, IkeNattV.addr.ip_len,
                           IkeNattV.addr.port, IkeNattV.digest.out);
}

// The digest covers the address and port this packet was sent from (sec 2.23).
void protocore_ike_natt_source_build(const uint8_t *work)
{
    uint8_t h[PROTOCORE_IKE_NATD_HASH_LEN];
    IkeNattV.n = 0;
    if (natd_hash(IkeNattV.spi.init_spi, IkeNattV.spi.resp_spi, IkeNattV.addr.ip, IkeNattV.addr.ip_len,
                  IkeNattV.addr.port, h) == 0)
    {
        return;
    }
    IkeNattV.n = natd_notify_build(work, PROTOCORE_IKE_N_NAT_DETECTION_SOURCE_IP, h);
}

// The digest covers the address and port this packet was sent to (sec 2.23).
void protocore_ike_natt_dest_build(const uint8_t *work)
{
    uint8_t h[PROTOCORE_IKE_NATD_HASH_LEN];
    IkeNattV.n = 0;
    if (natd_hash(IkeNattV.spi.init_spi, IkeNattV.spi.resp_spi, IkeNattV.addr.ip, IkeNattV.addr.ip_len,
                  IkeNattV.addr.port, h) == 0)
    {
        return;
    }
    IkeNattV.n = natd_notify_build(work, PROTOCORE_IKE_N_NAT_DETECTION_DESTINATION_IP, h);
}

void protocore_ike_natt_match(const uint8_t *work)
{
    (void)work;
    IkeNattV.ok = natd_match();
}

// No match against the source the packet was observed to come from: someone on the route rewrote it.
void protocore_ike_natt_peer_behind_nat(const uint8_t *work)
{
    (void)work;
    IkeNattV.ok = !natd_match();
}

// No match against our own address: the peer sent to a translated destination.
void protocore_ike_natt_self_behind_nat(const uint8_t *work)
{
    (void)work;
    IkeNattV.ok = !natd_match();
}

// ---------------------------------------------------------------------------
// UDP encapsulation demux on port 4500 (RFC 3948 sec 2)
// ---------------------------------------------------------------------------

void protocore_ike_natt_is_keepalive(const uint8_t *work)
{
    (void)work;
    IkeNattV.ok = IkeNattV.pkt.p && IkeNattV.pkt.len == 1 && IkeNattV.pkt.p[0] == PROTOCORE_NATT_KEEPALIVE_BYTE;
}

// The Non-ESP Marker is four zero octets aligned with the ESP SPI, and that SPI is never zero
// (RFC 3948 sec 2.1, sec 2.2). Thus a leading zero word means the datagram carries IKE.
void protocore_ike_natt_is_ike(const uint8_t *work)
{
    (void)work;
    const uint8_t *p = IkeNattV.pkt.p;
    IkeNattV.ok = EMBED_FALSE;
    if (!p || IkeNattV.pkt.len < PROTOCORE_NATT_NON_ESP_MARKER_LEN)
    {
        return;
    }
    IkeNattV.ok = p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0;
}

// Designated. Thus a member's position in the struct does not decide what it binds to.
/** @brief The operands and the outcome. */
IkeNattVars IkeNattV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_IKEV2
