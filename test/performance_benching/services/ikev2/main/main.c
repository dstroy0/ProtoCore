// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// On-device CCOUNT microbenchmark for the IKEv2 (RFC 7296) message + payload codec (services/security/ikev2):
// the 28-octet IKE header build/parse, the SA -> proposal -> transform tree (incl. the key-length
// attribute) build and parse, and a forward walk of a full IKE_SA_INIT payload chain (SA + KE +
// Nonce). Every call here exercises the real production wire codec - it is pure (build/parse into
// caller buffers, no sockets and no crypto). Thus this is a "pure protocol codec" bench like
// performance_benching/device/modbus, not a peripheral driver. The Diffie-Hellman math, SKEYSEED / SK_* derivation,
// the AEAD encrypt/decrypt of the SK payload, and the IKE_SA_INIT -> IKE_AUTH state machine are later
// tiers of the stack and are deliberately out of scope here (this rig has no network/crypto to drive).
// The sample byte vectors are the scapy-generated golden vectors copied straight out of
// test/test_ikev2/test_ikev2.cpp (already known-good, spec-conformant).
//
// Build and flash (a JTAG-capable S3, over its USB-Serial/JTAG port):
//
// ```
//   idf.py -C test/performance_benching/ikev2 -t upload --upload-port COM7
// ```
//
// Then open the port, and capture the "DB ..." lines. Each run repeats every ~5 s. Thus a
// capture that opens at any time still gets a full cycle.
#include "device_bench.h"
#include "memoria_operor/memoria_operor.h"
#include "services/security/ikev2/ikev2/ikev2.h"

// memset

// ── scapy-generated golden vectors (from test/test_ikev2/test_ikev2.cpp) ────────────────────────
// Bare IKE header: init SPI 11..88, resp SPI 0, next=None, ver 2.0, IKE_SA_INIT, Initiator, msgid 0.
static const embed_u8 GV_HDR[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                  0x00, 0x00, 0x00, 0x20, 0x22, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c};
// SA with the first transform carrying a 256-bit key-length attribute (80 0e 01 00).
static const embed_u8 GV_SA_KEYLEN[] = {0x22, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x1c, 0x01, 0x01, 0x00,
                                        0x02, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x0c, 0x80, 0x0e,
                                        0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x05};
// Full IKE_SA_INIT: header (next=SA, len 92) + SA + KE + Nonce.
static const embed_u8 GV_FULL[] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x20, 0x22,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x5c, 0x22, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x18, 0x01, 0x01,
    0x00, 0x02, 0x03, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x05, 0x28,
    0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x00, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x00, 0x00, 0x14,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

static embed_u8 ike_work[16]; // the borrow an entry takes; the codec never reads it

// Reads the proposal of an SA payload, and then each of its transforms.
static embed_word ike_sa_parse_tree(const embed_u8 *body, embed_word body_len)
{
    IkeV.wire.msg = body;
    IkeV.wire.len = body_len;
    Ike.sa_first_proposal(ike_work);
    if (!IkeV.ok)
    {
        return 0;
    }
    const IkeProposalRef prop = IkeV.proposal;
    IkeTransformIter iter;
    IkeV.walk.transforms = &iter;
    IkeV.walk.proposal = &prop;
    Ike.transform_iter_init(ike_work);
    embed_word acc = prop.num_transforms;
    Ike.transform_next(ike_work);
    while (IkeV.ok)
    {
        // The key length is -1 where the transform has none. Thus the sum with 1 is not negative.
        acc += (embed_word)IkeV.transform.id + (embed_word)(IkeV.transform.key_length + 1);
        Ike.transform_next(ike_work);
    }
    return acc;
}

// Reads the header, and then each payload of an IKE_SA_INIT message.
static embed_word ike_chain_walk(const embed_u8 *msg, embed_word len)
{
    IkeV.wire.msg = msg;
    IkeV.wire.len = len;
    Ike.hdr_parse(ike_work);
    if (!IkeV.ok)
    {
        return 0;
    }
    IkePayloadIter iter;
    IkeV.walk.chain = &iter;
    IkeV.walk.first_type = IkeV.hdr.next_payload;
    IkeV.wire.msg = msg + PROTOCORE_IKE_HDR_LEN;
    IkeV.wire.len = len - PROTOCORE_IKE_HDR_LEN;
    Ike.payload_iter_init(ike_work);
    embed_word acc = 0;
    Ike.payload_next(ike_work);
    while (IkeV.ok)
    {
        acc += IkeV.payload.body_len + (embed_word)IkeV.payload.type;
        Ike.payload_next(ike_work);
    }
    return acc;
}

void dbench_run(void)
{
    // A header to build (mirrors GV_HDR: init SPI 0x11..0x88, IKE_SA_INIT, Initiator).
    IkeHeader hdr;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = (&hdr), .val = (embed_u8)(0), .bytes = (EMBED_SIZEOF(hdr)));
    for (int i = 0; i < PROTOCORE_IKE_SPI_LEN; i++)
    {
        hdr.init_spi[i] = (embed_u8)((i + 1) * 0x11);
    }
    hdr.next_payload = IKE_PL_NONE;
    hdr.version = PROTOCORE_IKE_VERSION;
    hdr.exchange = IKE_SA_INIT;
    hdr.flags = PROTOCORE_IKE_FLAG_INITIATOR;
    hdr.message_id = 0;
    hdr.length = PROTOCORE_IKE_HDR_LEN;

    // One IKE proposal, ENCR AES-CBC (256-bit key) + PRF HMAC-SHA2-256 - the GV_SA_KEYLEN tree.
    static const IkeTransform tr[2] = {{IKE_TRANSFORM_ENCR, IKE_ENCR_AES_CBC, 256},
                                       {IKE_TRANSFORM_PRF, IKE_PRF_HMAC_SHA2_256, -1}};

    static embed_u8 hbuf[64];
    static embed_u8 sabuf[64];

    for (;;)
    {
        DBENCH_BANNER("ikev2");
        volatile embed_word sink = 0;
        IkeV.hdr = hdr;
        IkeV.out.buf = hbuf;
        IkeV.out.cap = EMBED_SIZEOF(hbuf);
        DBENCH_OP("Ike.hdr_build", 200000, (Ike.hdr_build(ike_work), sink += IkeV.n));
        IkeV.wire.msg = GV_HDR;
        IkeV.wire.len = EMBED_SIZEOF(GV_HDR);
        DBENCH_OP("Ike.hdr_parse", 200000, (Ike.hdr_parse(ike_work), sink += IkeV.ok));
        IkeV.out.buf = sabuf;
        IkeV.out.cap = EMBED_SIZEOF(sabuf);
        IkeV.pl.next_payload = IKE_PL_KE;
        IkeV.prop.proposal_num = 1;
        IkeV.prop.protocol_id = IKE_PROTO_IKE;
        IkeV.prop.spi = EMBED_NULL;
        IkeV.prop.spi_size = 0;
        IkeV.prop.transforms = tr;
        IkeV.prop.num_transforms = 2;
        DBENCH_OP("Ike.sa_build (2 transforms)", 100000, (Ike.sa_build(ike_work), sink += IkeV.n));
        DBENCH_OP("protocore_ike_sa_parse (prop+tx tree)", 100000,
                  sink += ike_sa_parse_tree(GV_SA_KEYLEN + 4, EMBED_SIZEOF(GV_SA_KEYLEN) - 4));
        DBENCH_BULK("protocore_ike chain walk (SA_INIT)", 50000, EMBED_SIZEOF(GV_FULL),
                    sink += ike_chain_walk(GV_FULL, EMBED_SIZEOF(GV_FULL)));
        (void)sink;
        DBENCH_DONE();
    }
}

DBENCH_MAIN("ikev2")
