// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dtls_conn.c
 * @brief DTLS 1.3 server handshake state machine (RFC 9147 §5-6). See dtls_conn.h.
 */

#include "locus_carcerum/locus_carcerum.h"
#include "protocore_config.h" // the entry point: the enable gate below, and the widths

#if PROTOCORE_ENABLE_DTLS

#include "memoria_operor/memoria_operor.h"
#include "network_drivers/presentation/security/dtls/dtls_conn/dtls_conn.h"
#include "server/core/worker/worker.h" // mmgr_buf_zero
#include "src/common.h"                // span.eq: the compare in constant time

#include "network_drivers/tls/tls13_msg/tls13_msg.h"
#include "network_drivers/tls/tls13_rpk/tls13_rpk.h" // the RFC 7250 RawPublicKey Certificate
#include "server/clock/clock.h" // protocore_millis() stamps / checks the HelloRetryRequest cookie freshness
#include "src/crypto/asymmetric/ed25519.h"
#include "src/crypto/asymmetric/x25519.h"

EMBED_BEGIN_DECLS

// TLS alert codes used here (RFC 8446 §6).
static const embed_u8 ALERT_UNEXPECTED_MESSAGE = 10;
static const embed_u8 ALERT_HANDSHAKE_FAILURE = 40;
static const embed_u8 ALERT_UNSUPPORTED_CERTIFICATE = 43;
static const embed_u8 ALERT_ILLEGAL_PARAMETER = 47;
static const embed_u8 ALERT_DECODE_ERROR = 50;
static const embed_u8 ALERT_DECRYPT_ERROR = 51;
static const embed_u8 ALERT_PROTOCOL_VERSION = 70;
static const embed_u8 ALERT_INTERNAL_ERROR = 80;

// HelloRetryRequest cookie freshness window: the client must echo the cookie in this many milliseconds after its
// creation (RFC 9147 §5.1). protocore_millis() supplies both timestamps.
static const embed_u64 DTLS_HRR_COOKIE_MAX_AGE_MS = 60000;

// The record-layer demux (RFC 9147 §4): a first byte 0b001xxxxx is a DTLSCiphertext unified header.
static embed_bool is_ciphertext(embed_u8 b0)
{
    return (b0 & 0xE0) == 0x20;
}

// On-wire length of a DTLSCiphertext record from its (plaintext) header. Thus the code can walk a datagram with more
// than one record. Mirrors the header flags that DtlsRecord.protect writes. @p cid_len is the length of our negotiated
// connection id, or 0 if none. On the wire, the CID has no length prefix (RFC 9146).
static embed_word ciphertext_record_len(const embed_u8 *rec, embed_word avail, embed_word cid_len)
{
    if (avail < 1)
    {
        return 0;
    }
    embed_u8 b0 = rec[0];
    embed_word off = 1;
    if (b0 & 0x10) // C bit: connection id present, cid_len bytes (known only from negotiation)
    {
        off += cid_len;
    }
    off += (b0 & 0x08) ? 2 : 1; // S bit: 16- vs 8-bit sequence number
    if (b0 & 0x04)              // L bit: explicit length present
    {
        if (off + 2 > avail)
        {
            return 0;
        }
        embed_word enc = ((embed_word)rec[off] << 8) | rec[off + 1];
        off += 2;
        if (off + enc > avail)
        {
            return 0;
        }
        return off + enc;
    }
    return avail; // no length -> record runs to the end of the datagram
}

static int fail(DtlsConn *c, embed_u8 alert)
{
    c->state = DTLS_CONN_STATE_FAILED;
    c->alert = alert;
    return -1;
}

// The Transcript-Hash runs under the hash of the suite (RFC 8446 sec 4.4.1). Thus it goes through the key schedule that
// bound it, and does not name one here. The call names its schedule first, and that tells the entry which hash it is.

// Start a Transcript-Hash in @p ctx.
static void transcript_start(DtlsConn *c, embed_u8 *ctx)
{
    Tls13KsV.bind.ks = &c->ks;
    Tls13Ks.transcript_init(ctx);
}

// Fold @p len bytes of @p data into the transcript in @p ctx.
static void transcript_add(DtlsConn *c, embed_u8 *ctx, const embed_u8 *data, embed_word len)
{
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.transcript_args.data = data;
    Tls13KsV.transcript_args.len = len;
    Tls13Ks.transcript_update(ctx);
}

// The hash of the current transcript so far (RFC 8446 intermediate hashes). The final step compresses the padded blocks
// into a copy of the state. Thus the context does not change, and continues to take messages.
static void snapshot(DtlsConn *c, embed_u8 *ctx, embed_u8 *out)
{
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.transcript_args.out = out;
    Tls13Ks.transcript_peek(ctx);
}

// Begin a new outbound flight (RFC 9147 §5.8): drop the buffered bytes of the previous one.
static void flight_reset(DtlsConn *c)
{
    c->flight_count = 0;
    c->flight_len = 0;
}

// Append one TLS handshake message (@p tls_msg, 4-byte TLS header + body) to the current flight. Wrap it in a DTLS
// handshake header, and buffer the fragment for (re)transmission. The message_seq comes from the counter. Thus an
// optional HelloRetryRequest shifts every later message up by one. @p epoch is 0 (DTLSPlaintext) or 2 (DTLSCiphertext).
//
// flight_transmit builds the records, and this code does not. Thus a retransmission can use new record sequence
// numbers.
static embed_bool flight_add(const embed_u8 *work, DtlsConn *c, embed_u16 epoch, const embed_u8 *tls_msg,
                             embed_word tls_len)
{
    // tls_len < 4 is defensive. No input that the server accepts gets to it. Every caller passes the output of a
    // builder, and a TLS handshake message is never shorter than its own 4-byte header. Thus it, and every `if
    // (!flight_add(...))` at the call sites, carry coverage exclusions.
    if (tls_len < 4)
    {
        return EMBED_FALSE;
    }
    // sec 4.3: what one fragment may carry is the path's datagram less the record around it and the
    // fragment's own header. A path too small to carry any body cannot carry a handshake.
    if (c->pmtu <= PROTOCORE_DTLS_REC_OVERHEAD_MAX + PROTOCORE_DTLS_HS_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    const embed_u32 per_frag = (embed_u32)(c->pmtu - PROTOCORE_DTLS_REC_OVERHEAD_MAX - PROTOCORE_DTLS_HS_HDR_LEN);

    const embed_u8 msg_type = tls_msg[0];
    const embed_u32 body_len = (embed_u32)(tls_len - 4);
    const embed_u16 msg_seq = c->tx_msg_seq++;

    // A message longer than per_frag becomes several fragments, each with its own entry and its own record. An empty
    // body still makes one. Thus the code tests the offset after the append.
    embed_u32 off = 0;
    do
    {
        if (c->flight_count >= PROTOCORE_DTLS_FLIGHT_MSGS)
        {
            return EMBED_FALSE;
        }
        embed_u32 take = body_len - off;
        if (take > per_frag)
        {
            take = per_frag;
        }
        embed_word dtls_handshake_n =
            DtlsHandshake.frag_build(work, msg_type, msg_seq, body_len, off, tls_msg + 4 + off, take,
                                     c->flight_buf + c->flight_len, EMBED_SIZEOF(c->flight_buf) - c->flight_len);
        const embed_word flen = dtls_handshake_n;
        if (!flen)
        {
            return EMBED_FALSE;
        }
        c->flight_msgs[c->flight_count].off = c->flight_len;
        c->flight_msgs[c->flight_count].len = (embed_u16)flen;
        c->flight_msgs[c->flight_count].epoch = (embed_u8)epoch;
        c->flight_count++;
        c->flight_len = (embed_u16)(c->flight_len + flen);
        off += take;
    } while (off < body_len);
    return EMBED_TRUE;
}

// Protect the buffered flight into @p out with NEW record sequence numbers. RFC 9147 §5.8: a retransmission MUST use
// new sequence numbers. A number used again repeats an AEAD nonce, and the replay window of the peer drops it. Records
// the record number of the transmission of each message, for the ACK match. Used for both the initial send and every
// retransmission.
static embed_bool flight_transmit(const embed_u8 *work, DtlsConn *c, embed_u8 *out, embed_word out_cap,
                                  embed_word *out_len)
{
    for (embed_u8 i = 0; i < c->flight_count; i++)
    {
        const embed_u8 *frag = c->flight_buf + c->flight_msgs[i].off;
        embed_word flen = c->flight_msgs[i].len;
        embed_u8 epoch = c->flight_msgs[i].epoch;
        embed_u64 seq;
        embed_word rn;
        if (epoch == 0)
        {
            seq = c->tx_seq_ep0++;
            embed_word dtls_record_n = DtlsRecord.plaintext_build(work, PROTOCORE_DTLS_CT_HANDSHAKE, 0, seq, frag, flen,
                                                                  out + *out_len, out_cap - *out_len);
            rn = dtls_record_n;
        }
        else
        {
            seq = c->tx_seq_ep2++;
            embed_word dtls_record_n = DtlsRecord.protect(
                work, &c->ep2_srv, seq, PROTOCORE_DTLS_CT_HANDSHAKE, frag, flen, out + *out_len, out_cap - *out_len,
                c->cid_negotiated ? c->peer_cid : EMBED_NULL, c->cid_negotiated ? c->peer_cid_len : 0);
            rn = dtls_record_n;
        }
        if (!rn)
        {
            return EMBED_FALSE;
        }
        *out_len += rn;
        c->flight_rec[i].epoch = epoch;
        c->flight_rec[i].seq = seq;
    }
    return EMBED_TRUE;
}

// Arm the retransmission timer after the (re)send of a flight that expects a peer reply (RFC 9147 §5.8).
static void flight_arm(DtlsConn *c)
{
    c->awaiting_reply = EMBED_TRUE;
    c->retransmits = 0;
    c->pto_ms = PROTOCORE_DTLS_PTO_INITIAL_MS;
    c->flight_sent_ms = Clock.ms;
}

// Stop the retransmission timer: the expected reply arrived, or the peer acknowledged the flight.
static void flight_disarm(DtlsConn *c)
{
    c->awaiting_reply = EMBED_FALSE;
}

// Send a HelloRetryRequest (RFC 9147 §5.1, RFC 8446 §4.1.4). It asks the client to try again with an X25519 key_share,
// and binds a stateless return-routability cookie to the peer address. Per RFC 8446 §4.4.1, the transcript starts
// again as the synthetic message_hash(ClientHello1), before the HRR goes into it. Thus the final transcript is
// message_hash || HRR || ClientHello2 || ServerHello || ...
static int send_hello_retry(const embed_u8 *work, DtlsConn *c, const Tls13ClientHello *ch, const embed_u8 *ch1,
                            embed_word ch1_len, embed_u8 *out, embed_word out_cap, embed_word *out_len)
{
    embed_u8 ch1_hash[TLS13_SECRET_MAX];
    embed_u8 *h;
    h = c->hash_work2;
    transcript_start(c, h);
    transcript_add(c, h, ch1, ch1_len);
    snapshot(c, h, ch1_hash);

    c->transcript = c->hash_work;
    transcript_start(c, c->transcript); // restart: message_hash(Hash(CH1)) replaces ClientHello1
    Tls13MsgV.build_message_hash_args.out = c->msgbuf;
    Tls13MsgV.build_message_hash_args.cap = EMBED_SIZEOF(c->msgbuf);
    Tls13MsgV.build_message_hash_args.ch1_hash = ch1_hash;
    Tls13Msg.build_message_hash(work);
    embed_word n = Tls13MsgV.n;
    if (!n)
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }
    transcript_add(c, c->transcript, c->msgbuf, n); // transcript only; message_hash is never sent

    // Stateless cookie with an empty payload: this connection keeps its own transcript across the
    // retry. Thus the cookie only has to prove return-routability and bind the client address.
    embed_u8 cookie[PROTOCORE_DTLS_COOKIE_MAX];
    embed_word dtls_handshake_n =
        DtlsHandshake.cookie_make(work, c->mac_work, c->cfg.cookie_key, Clock.ms, EMBED_NULL, 0, c->peer_addr,
                                  c->peer_addr_len, cookie, EMBED_SIZEOF(cookie));
    embed_word clen = dtls_handshake_n;
    if (!clen)
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    Tls13MsgV.build_hello_retry_request_args.out = c->msgbuf;
    Tls13MsgV.build_hello_retry_request_args.cap = EMBED_SIZEOF(c->msgbuf);
    Tls13MsgV.build_hello_retry_request_args.session_id = ch->session_id;
    Tls13MsgV.build_hello_retry_request_args.session_id_len = ch->session_id_len;
    Tls13MsgV.build_hello_retry_request_args.selected_group = TLS_GROUP_X25519;
    Tls13MsgV.build_hello_retry_request_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_hello_retry_request_args.cookie = cookie;
    Tls13MsgV.build_hello_retry_request_args.cookie_len = clen;
    Tls13MsgV.build_hello_retry_request_args.dtls = /*dtls=*/EMBED_TRUE;
    Tls13Msg.build_hello_retry_request(work);
    n = Tls13MsgV.n;
    if (!n)
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }
    transcript_add(c, c->transcript, c->msgbuf, n);
    flight_reset(c);
    if (!flight_add(work, c, 0, c->msgbuf, n) || !flight_transmit(work, c, out, out_cap, out_len))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }
    flight_arm(c); // await ClientHello2
    c->hrr_sent = EMBED_TRUE;
    return 0;
}

// After a HelloRetryRequest, the second ClientHello must echo a valid cookie, which proves the address of the client.
// It must do that before we spend the asymmetric crypto of the handshake (RFC 9147 §5.1). No HRR -> nothing to check.
static embed_bool protocore_dtls_hrr_cookie_ok(const embed_u8 *work, DtlsConn *c, const Tls13ClientHello *ch)
{
    if (!c->hrr_sent)
    {
        return EMBED_TRUE;
    }
    if (!ch->cookie)
    {
        return EMBED_FALSE;
    }
    embed_u8 payload[1];
    embed_word plen = 0;
    embed_bool dtls_handshake_ok = DtlsHandshake.cookie_verify(
        work, c->mac_work, c->cfg.cookie_key, Clock.ms, DTLS_HRR_COOKIE_MAX_AGE_MS, c->peer_addr, c->peer_addr_len,
        ch->cookie, ch->cookie_len, payload, EMBED_SIZEOF(payload), &plen);
    return dtls_handshake_ok;
}

// Connection-id negotiation (RFC 9146 / RFC 9147 §9). If the client offered a CID that we can hold, store it, and put
// it in the records that we send. Choose our own CID from the new ServerHello random (unique per connection), for the
// records that the client sends us.
static void protocore_dtls_negotiate_conn_id(DtlsConn *c, const Tls13ClientHello *ch)
{
    if (!ch->has_conn_id || ch->conn_id_len > PROTOCORE_DTLS_CID_MAX)
    {
        return;
    }
    c->cid_negotiated = EMBED_TRUE;
    c->peer_cid_len = (embed_u8)ch->conn_id_len;
    if (ch->conn_id_len)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->peer_cid, .src = ch->conn_id, .bytes = ch->conn_id_len);
    }
    c->local_cid_len = PROTOCORE_DTLS_CONN_LOCAL_CID_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->local_cid, .src = c->cfg.server_random,
               .bytes = PROTOCORE_DTLS_CONN_LOCAL_CID_LEN);
}

// Consume a ClientHello, and send the whole server flight (ServerHello + the epoch-2 encrypted messages). Install the
// handshake and application keys. Mirrors protocore_quic_tls process_client_hello. If the client did not offer an
// X25519 key_share, this sends a HelloRetryRequest. It then returns, and waits for the second ClientHello of the client
// (RFC 9147 §5.1).
static int handle_client_hello(const embed_u8 *work, DtlsConn *c, const embed_u8 *msg, embed_word msg_len,
                               embed_u8 *out, embed_word out_cap, embed_word *out_len)
{
    Tls13ClientHello ch;
    Tls13MsgV.parse_client_hello_args.msg = msg;
    Tls13MsgV.parse_client_hello_args.len = msg_len;
    Tls13MsgV.parse_client_hello_args.out = &ch;
    Tls13MsgV.parse_client_hello_args.dtls = /*dtls=*/EMBED_TRUE;
    Tls13Msg.parse_client_hello(work);
    if (!Tls13MsgV.ok)
    {
        return fail(c, ALERT_DECODE_ERROR);
    }
    if (!ch.offers_tls13)
    {
        return fail(c, ALERT_PROTOCOL_VERSION);
    }
    // sec 4.1.3: the suite named in the ServerHello is one the client offered.
    if (!ch.offers_ed25519 || !ch.offers_x25519 || !ch.offers_aes128gcm_sha256)
    {
        return fail(c, ALERT_HANDSHAKE_FAILURE);
    }

    embed_u16 ch_seq = c->reasm.msg_seq; // the message_seq this ClientHello arrived as

    // Group negotiation (RFC 8446 §4.1.4): the client offered X25519 but sent no X25519 key_share.
    // Answer with a HelloRetryRequest and await the retry - but only once (a retry that still lacks
    // the share is fatal. Thus a malicious client cannot loop us).
    if (!ch.has_key_share)
    {
        if (c->hrr_sent)
        {
            return fail(c, ALERT_HANDSHAKE_FAILURE);
        }
        if (send_hello_retry(work, c, &ch, msg, msg_len, out, out_cap, out_len) < 0)
        {
            return -1;
        }
        c->next_recv_msg_seq = (embed_u16)(ch_seq + 1);
        DtlsHandshake.reasm_init(work, &c->reasm, c->next_recv_msg_seq, c->reasm_buf + 4,
                                 PROTOCORE_DTLS_CONN_REASM_CAP);
        return 0;
    }

    // A key_share is present. If it followed our HelloRetryRequest, the client must echo the cookie. That authenticates
    // its address before we spend the asymmetric crypto of the handshake (§5.1).
    if (!protocore_dtls_hrr_cookie_ok(work, c, &ch))
    {
        // RFC 9147 sec 5.1: a server that gets a ClientHello with an invalid cookie MUST terminate the handshake with
        // an illegal_parameter alert. That alert tells the client to start again with no cookie. It does not tell the
        // client that the parameters had no agreement.
        return fail(c, ALERT_ILLEGAL_PARAMETER);
    }

    protocore_dtls_negotiate_conn_id(c, &ch);

    // X25519 shared secret and the server's key_share.
    embed_u8 ecdhe[32];
    embed_u8 server_share[32];
    const embed_bool agreed = x25519.shared(c->sign_work, c->cfg.ephemeral_priv, ch.client_x25519, ecdhe);
    // The region lives as long as the connection. Thus the terms of the private key go out here.
    mmgr_buf_zero(c->sign_work, EMBED_SIZEOF(c->sign_work));
    if (!agreed)
    {
        // RFC 8446 sec 7.4.2: the shared secret came out all-zero. Thus the peer's key share was a
        // point of small order and the secret is a constant it chose. Abort (RFC 7748 sec 6.1).
        return fail(c, ALERT_ILLEGAL_PARAMETER);
    }
    x25519.public_key(c->sign_work, c->cfg.ephemeral_priv, server_share);
    mmgr_buf_zero(c->sign_work, EMBED_SIZEOF(c->sign_work));

    transcript_add(c, c->transcript, msg, msg_len); // transcript: ClientHello (CH2 when an HRR preceded it)

    flight_reset(c); // this ClientHello starts a fresh server flight (ServerHello..Finished)

    // ServerHello (epoch 0, plaintext).
    Tls13MsgV.build_server_hello_args.out = c->msgbuf;
    Tls13MsgV.build_server_hello_args.cap = EMBED_SIZEOF(c->msgbuf);
    Tls13MsgV.build_server_hello_args.random = c->cfg.server_random;
    Tls13MsgV.build_server_hello_args.session_id = ch.session_id;
    Tls13MsgV.build_server_hello_args.session_id_len = ch.session_id_len;
    Tls13MsgV.build_server_hello_args.share = server_share;
    Tls13MsgV.build_server_hello_args.share_len = 32;
    Tls13MsgV.build_server_hello_args.group = TLS_GROUP_X25519;
    Tls13MsgV.build_server_hello_args.suite = PROTOCORE_TLS_SUITE_AES_128_GCM_SHA256;
    Tls13MsgV.build_server_hello_args.dtls = /*dtls=*/EMBED_TRUE;
    Tls13MsgV.build_server_hello_args.conn_id = c->cid_negotiated ? c->local_cid : EMBED_NULL;
    Tls13MsgV.build_server_hello_args.conn_id_len = c->cid_negotiated ? c->local_cid_len : 0;
    Tls13Msg.build_server_hello(work);
    embed_word n = Tls13MsgV.n;
    if (!n)
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(work, c, 0, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Handshake-traffic keys from Transcript-Hash(..ServerHello).
    embed_u8 hash[TLS13_SECRET_MAX];
    snapshot(c, c->transcript, hash);
    Tls13KsV.bind.kdf = &DTLS13_KDF;
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.bind.s = c->ks_store;
    // This handshake offers only TLS_AES_128_GCM_SHA256. Thus the hash of the schedule is SHA-256. The code states it,
    // and does not assume it, because the schedule binds either.
    Tls13KsV.bind.is384 = EMBED_FALSE;
    Tls13Ks.early(work);
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.step.ecdhe = ecdhe;
    Tls13KsV.step.ch_sh_hash = hash;
    Tls13KsV.step.ecdhe_len = 32;
    Tls13Ks.handshake(work);
    mmgr_buf_zero(ecdhe, EMBED_SIZEOF(ecdhe)); // every epoch-2 and epoch-3 key derives from these 32 bytes
    DtlsRecord.keys_derive(work, &c->ep2_srv, DTLS_CIPHER_AES_128_GCM_SHA256, 2, c->ks.s + TLS13_KS_SERVER_HS);
    DtlsRecord.keys_derive(work, &c->ep2_cli, DTLS_CIPHER_AES_128_GCM_SHA256, 2, c->ks.s + TLS13_KS_CLIENT_HS);
    c->ep2_ready = EMBED_TRUE;

    // Raw Public Key negotiation (RFC 7250). If the client offered server_certificate_type = RawPublicKey, answer with
    // that type in EncryptedExtensions. Then send our Ed25519 SubjectPublicKeyInfo as the Certificate, in place of the
    // X.509 chain. Additive: a client that does not ask still gets X.509.
    embed_bool rpk = EMBED_FALSE;
#if PROTOCORE_ENABLE_TLS_RPK
    rpk = ch.offers_rpk_server_cert;
#endif
    // RFC 7250 sec 4.2 outcome 2: a client that sent the extension named the only types that it accepts. We answer with
    // X.509 when it is in that list, and with RawPublicKey only when this build has it. With neither in common, the
    // handshake terminates, and we do not send a type that the client refuses.
    if (ch.has_server_cert_type && !ch.offers_x509_server_cert && !rpk)
    {
        return fail(c, ALERT_UNSUPPORTED_CERTIFICATE);
    }

    // EncryptedExtensions.
    Tls13MsgV.build_encrypted_extensions_empty_args.out = c->msgbuf;
    Tls13MsgV.build_encrypted_extensions_empty_args.cap = EMBED_SIZEOF(c->msgbuf);
    Tls13MsgV.build_encrypted_extensions_empty_args.rpk_server_cert = rpk;
    Tls13MsgV.build_encrypted_extensions_empty_args.alpn = EMBED_NULL;
    Tls13Msg.build_encrypted_extensions_empty(work);
    n = Tls13MsgV.n;
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(work, c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Certificate (X.509 chain, or the RFC 7250 RawPublicKey when negotiated).
#if PROTOCORE_ENABLE_TLS_RPK
    if (rpk)
    {
        embed_u8 ed_pub[IDEMIP_ED25519_KEY_LEN];
        ed25519.public_key(c->sign_work, c->cfg.ed25519_seed, ed_pub);
        mmgr_buf_zero(c->sign_work, EMBED_SIZEOF(c->sign_work));
        embed_word tls13_rpk_n = Tls13Rpk.build_certificate(work, c->msgbuf, EMBED_SIZEOF(c->msgbuf), ed_pub);
        n = tls13_rpk_n;
    }
    else
#endif
    {
        Tls13MsgV.build_certificate_args.out = c->msgbuf;
        Tls13MsgV.build_certificate_args.cap = EMBED_SIZEOF(c->msgbuf);
        Tls13MsgV.build_certificate_args.cert_der = c->cfg.cert_der;
        Tls13MsgV.build_certificate_args.cert_len = c->cfg.cert_len;
        Tls13Msg.build_certificate(work);
        n = Tls13MsgV.n;
    }
    if (!n)
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(work, c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // CertificateVerify signs Transcript-Hash(..Certificate).
    snapshot(c, c->transcript, hash);
    Tls13MsgV.build_cert_verify_args.sign_work = c->sign_work;
    Tls13MsgV.build_cert_verify_args.out = c->msgbuf;
    Tls13MsgV.build_cert_verify_args.cap = EMBED_SIZEOF(c->msgbuf);
    Tls13MsgV.build_cert_verify_args.transcript_hash = hash;
    Tls13MsgV.build_cert_verify_args.hash_len = c->ks.len;
    Tls13MsgV.build_cert_verify_args.seed = c->cfg.ed25519_seed;
    Tls13Msg.build_cert_verify(work);
    n = Tls13MsgV.n;
    if (!n)
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(work, c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Server Finished over Transcript-Hash(..CertificateVerify).
    snapshot(c, c->transcript, hash);
    embed_u8 verify[TLS13_SECRET_MAX];
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.finished_args.base_secret = c->ks.s + TLS13_KS_SERVER_HS;
    Tls13KsV.finished_args.transcript_hash = hash;
    Tls13KsV.finished_args.out = verify;
    Tls13Ks.finished_mac(work);
    Tls13MsgV.build_finished_args.out = c->msgbuf;
    Tls13MsgV.build_finished_args.cap = EMBED_SIZEOF(c->msgbuf);
    Tls13MsgV.build_finished_args.verify_data = verify;
    Tls13MsgV.build_finished_args.verify_len = c->ks.len;
    Tls13Msg.build_finished(work);
    n = Tls13MsgV.n;
    transcript_add(c, c->transcript, c->msgbuf, n);
    if (!flight_add(work, c, 2, c->msgbuf, n))
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }

    // Application-traffic keys from Transcript-Hash(..server Finished); this hash also verifies the
    // client's Finished.
    snapshot(c, c->transcript, c->hs_finished_hash);
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.step.ch_sfin_hash = c->hs_finished_hash;
    Tls13Ks.master(work);
    DtlsRecord.keys_derive(work, &c->ep3_srv, DTLS_CIPHER_AES_128_GCM_SHA256, 3, c->ks.s + TLS13_KS_SERVER_AP);
    DtlsRecord.keys_derive(work, &c->ep3_cli, DTLS_CIPHER_AES_128_GCM_SHA256, 3, c->ks.s + TLS13_KS_CLIENT_AP);
    c->ep3_ready = EMBED_TRUE;

    if (!flight_transmit(work, c, out, out_cap, out_len)) // protect the whole flight now that ep2 keys exist
    {
        return fail(c, ALERT_INTERNAL_ERROR);
    }
    flight_arm(c); // await the client Finished
    c->state = DTLS_CONN_STATE_WAIT_FINISHED;
    c->next_recv_msg_seq = (embed_u16)(ch_seq + 1);
    DtlsHandshake.reasm_init(work, &c->reasm, c->next_recv_msg_seq, c->reasm_buf + 4, PROTOCORE_DTLS_CONN_REASM_CAP);
    return 0;
}

// Verify the client's Finished and complete the handshake.
static int handle_client_finished(const embed_u8 *work, DtlsConn *c, const embed_u8 *msg, embed_word msg_len)
{
    if (msg[0] != TLS_HS_FINISHED || msg_len != 4 + c->ks.len)
    {
        return fail(c, ALERT_DECODE_ERROR); // only routes a Finished here. Thus the type arm cannot run
    }
    Tls13KsV.bind.ks = &c->ks;
    Tls13KsV.finished_args.base_secret = c->ks.s + TLS13_KS_CLIENT_HS;
    Tls13KsV.finished_args.transcript_hash = c->hs_finished_hash;
    Tls13KsV.finished_args.out = c->ks.s + TLS13_KS_VERIFY;
    Tls13Ks.finished_mac(work);
    if (!span.eq(c->ks.s + TLS13_KS_VERIFY, msg + 4, c->ks.len))
    {
        return fail(c, ALERT_DECRYPT_ERROR);
    }
    transcript_add(c, c->transcript, msg, msg_len);
    c->state = DTLS_CONN_STATE_DONE;
    flight_disarm(c); // The reply arrived. Stop the retransmissions of the server flight.
    // Arm the reassembler again for the same message_seq. Thus a retransmitted Finished (its ACK did not arrive)
    // completes again, and we acknowledge it again. The code does not reject it as unexpected (RFC 9147 §5.8.3).
    DtlsHandshake.reasm_init(work, &c->reasm, c->next_recv_msg_seq, c->reasm_buf + 4, PROTOCORE_DTLS_CONN_REASM_CAP);
    return 0;
}

static int dispatch_message(const embed_u8 *work, DtlsConn *c, const embed_u8 *tls_msg, embed_word tls_len,
                            embed_u8 *out, embed_word out_cap, embed_word *out_len)
{
    if (c->state == DTLS_CONN_STATE_START && tls_msg[0] == TLS_HS_CLIENT_HELLO)
    {
        return handle_client_hello(work, c, tls_msg, tls_len, out, out_cap, out_len);
    }
    if (c->state == DTLS_CONN_STATE_WAIT_FINISHED && tls_msg[0] == TLS_HS_FINISHED)
    {
        return handle_client_finished(work, c, tls_msg, tls_len);
    }
    if (c->state == DTLS_CONN_STATE_DONE && tls_msg[0] == TLS_HS_FINISHED)
    {
        c->hs_ack_sent = EMBED_FALSE; // a retransmitted client Finished (our ACK did not arrive): acknowledge it again
        DtlsHandshake.reasm_init(work, &c->reasm, c->next_recv_msg_seq, c->reasm_buf + 4,
                                 PROTOCORE_DTLS_CONN_REASM_CAP); // accept the next one too
        return 0;
    }
    return fail(c, ALERT_UNEXPECTED_MESSAGE);
}

// Parse and reassemble the DTLS handshake fragments in the payload of one record, and dispatch each complete TLS
// message.
static int drive_handshake(const embed_u8 *work, DtlsConn *c, const embed_u8 *payload, embed_word plen, embed_u8 *out,
                           embed_word out_cap, embed_word *out_len)
{
    embed_word p = 0;
    while (p < plen)
    {
        DtlsHsHeader hh;
        embed_word dtls_handshake_n = DtlsHandshake.header_parse(work, payload + p, plen - p, &hh);
        embed_word used = dtls_handshake_n;
        if (!used)
        {
            break;
        }
        p += used;
        const int r = DtlsHandshake.reasm_add(work, &c->reasm, &hh); // ignores fragments for other message_seqs
        if (r < 0)
        {
            return fail(c, ALERT_DECODE_ERROR);
        }
        if (r == 1)
        {
            // Rebuild the TLS handshake structure (4-byte header + reassembled body) for the transcript.
            c->reasm_buf[0] = c->reasm.msg_type;
            c->reasm_buf[1] = (embed_u8)(c->reasm.length >> 16);
            c->reasm_buf[2] = (embed_u8)(c->reasm.length >> 8);
            c->reasm_buf[3] = (embed_u8)c->reasm.length;
            if (dispatch_message(work, c, c->reasm_buf, 4 + c->reasm.length, out, out_cap, out_len) < 0)
            {
                return -1;
            }
        }
    }
    return 0;
}

// A client ACK (RFC 9147 §7) for the flight in progress. If it acknowledges every message of the last transmission, the
// peer has the whole flight. Thus stop the retransmissions (§5.8.3). The code ignores a partial ACK here. The timer
// retransmits the whole flight, and that is always correct.
static void process_ack(const embed_u8 *work, DtlsConn *c, const embed_u8 *body, embed_word len)
{
    if (!c->awaiting_reply)
    {
        return;
    }
    DtlsRecordNumber acked[16];
    embed_word count = 0;
    embed_bool dtls_handshake_ok = DtlsHandshake.ack_parse(work, body, len, acked, 16, &count);
    if (!dtls_handshake_ok)
    {
        return;
    }
    for (embed_u8 i = 0; i < c->flight_count; i++)
    {
        embed_bool found = EMBED_FALSE;
        for (embed_word j = 0; j < count; j++)
        {
            if (acked[j].epoch == c->flight_rec[i].epoch && acked[j].seq == c->flight_rec[i].seq)
            {
                found = EMBED_TRUE;
                break;
            }
        }
        if (!found)
        {
            return; // a flight record is still unacknowledged; keep the timer running
        }
    }
    flight_disarm(c);
}

// One-record outcome for the protocore_dtls_conn_process datagram walk.
EMBED_ENUM_BYTE(DtlsRecStep,
                DTLS_REC_STEP_NEXT,  // Record consumed. Continue the walk of the datagram.
                DTLS_REC_STEP_STOP,  // Malformed or short record. Stop the walk, and leave the rest.
                DTLS_REC_STEP_FATAL, // A fatal error, already recorded through fail(). The caller returns -1.
);

// Process one ciphertext (epoch-2) record at dgram[*off], and move *off past a correct record.
static DtlsRecStep process_ciphertext_record(const embed_u8 *work, DtlsConn *c, const embed_u8 *dgram, embed_word len,
                                             embed_word *off, embed_u8 *out, embed_word out_cap, embed_word *out_len)
{
    embed_word rlen = ciphertext_record_len(dgram + *off, len - *off, c->cid_negotiated ? c->local_cid_len : 0);
    if (!rlen)
    {
        return DTLS_REC_STEP_STOP; // malformed header; stop the walk of the datagram
    }
    // sec 4.5.2: a receiver SHOULD discard invalid records with no error, and keep the association. An implementation
    // that answers with a fatal alert is open to DoS attacks, because UDP forgery is easy. A record for an epoch whose
    // keys do not exist yet is one such record. The code skips it, and does not answer it.
    if (!c->ep2_ready)
    {
        *off += rlen;
        return DTLS_REC_STEP_NEXT;
    }
    embed_u8 inner[PROTOCORE_DTLS_CONN_REASM_CAP + PROTOCORE_DTLS_TAG_LEN];
    DtlsCiphertext info;
    embed_u64 next = c->replay_ep2.seeded ? c->replay_ep2.highest + 1 : 0;
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(work, &c->ep2_cli, next, dgram + *off, rlen, inner, EMBED_SIZEOF(inner), &info,
                             c->cid_negotiated ? c->local_cid : EMBED_NULL, c->cid_negotiated ? c->local_cid_len : 0);
    if (!dtls_record_ok)
    {
        // The same sec 4.5.2 rule: the code discards a record that fails its AEAD, and the association continues. One
        // forged datagram must not end a live connection.
        *off += rlen;
        return DTLS_REC_STEP_NEXT;
    }
    *off += rlen;
    dtls_record_ok = DtlsRecord.replay_check(work, &c->replay_ep2, info.seq);
    if (!dtls_record_ok)
    {
        return DTLS_REC_STEP_NEXT; // replay: drop, but continue with the datagram
    }
    DtlsRecord.replay_mark(work, &c->replay_ep2, info.seq);
    embed_bool is_hs = (info.content_type == PROTOCORE_DTLS_CT_HANDSHAKE);
    if (is_hs)
    {
        c->rx_ep2_seq = info.seq; // the client Finished's record number, for the completion ACK
    }
    if (info.content_type == PROTOCORE_DTLS_CT_ACK)
    {
        process_ack(work, c, inner, info.pt_len); // the client acknowledged our flight
    }
    else if (is_hs && drive_handshake(work, c, inner, info.pt_len, out, out_cap, out_len) < 0)
    {
        return DTLS_REC_STEP_FATAL;
    }
    return DTLS_REC_STEP_NEXT;
}

// Process one plaintext (epoch-0) record at dgram[*off], and move *off past a correct record.
static DtlsRecStep process_plaintext_record(const embed_u8 *work, DtlsConn *c, const embed_u8 *dgram, embed_word len,
                                            embed_word *off, embed_u8 *out, embed_word out_cap, embed_word *out_len)
{
    DtlsPlaintext pt;
    embed_word dtls_record_n = DtlsRecord.plaintext_parse(work, dgram + *off, len - *off, &pt);
    embed_word rlen = dtls_record_n;
    if (!rlen)
    {
        return DTLS_REC_STEP_STOP;
    }
    *off += rlen;
    if (pt.content_type == PROTOCORE_DTLS_CT_HANDSHAKE &&
        drive_handshake(work, c, pt.fragment, pt.frag_len, out, out_cap, out_len) < 0)
    {
        return DTLS_REC_STEP_FATAL;
    }
    return DTLS_REC_STEP_NEXT;
}

// Called above its definition; the ACK helper below reads the handshake state through it.
void protocore_dtls_server_established(const embed_u8 *work);

// When the client Finished completes the handshake, acknowledge it. Thus the client stops the retransmissions of its
// final flight (RFC 9147 §5.8.3). The ACK is a content-type-26 record in the highest available epoch (3, application).
// It covers the epoch-2 Finished record (§7). Sent at most one time.
static void maybe_send_completion_ack(const embed_u8 *work, DtlsConn *c, embed_u8 *out, embed_word out_cap,
                                      embed_word *out_len)
{
    DtlsServerV.established_args.c = c;
    protocore_dtls_server_established(work);
    if (!DtlsServerV.ok || c->hs_ack_sent)
    {
        return;
    }
    DtlsRecordNumber rn = {2, c->rx_ep2_seq};
    embed_u8 ack_body[2 + 16];
    embed_word dtls_handshake_n = DtlsHandshake.ack_build(work, &rn, 1, ack_body, EMBED_SIZEOF(ack_body));
    embed_word bl = dtls_handshake_n;
    embed_word dtls_record_n = DtlsRecord.protect(
        work, &c->ep3_srv, c->tx_seq_ep3++, PROTOCORE_DTLS_CT_ACK, ack_body, bl, out + *out_len, out_cap - *out_len,
        c->cid_negotiated ? c->peer_cid : EMBED_NULL, c->cid_negotiated ? c->peer_cid_len : 0);
    embed_word rec = dtls_record_n;
    if (rec)
    {
        *out_len += rec;
        c->hs_ack_sent = EMBED_TRUE;
    }
}

// --- the entries -----------------------------------------------------------

// No context and no borrow: every operand is the caller's. The borrow an entry takes is
// never read.

void protocore_dtls_server_init(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = DtlsServerV.init_args.c;
    const DtlsServerConfig *cfg = DtlsServerV.init_args.cfg;
    const embed_u8 *peer_addr = DtlsServerV.init_args.peer_addr;
    embed_word peer_addr_len = DtlsServerV.init_args.peer_addr_len;

    EMBED_CALL(memor.set, MemoriaCfg, .dst = c, .bytes = EMBED_SIZEOF(*c), .val = 0);
    c->cfg = *cfg;
    c->state = DTLS_CONN_STATE_START;
    // sec 4.3: the path's datagram size bounds every fragment this connection emits. A caller that
    // knows its own path states it; one that does not gets the size no path may fall below.
    c->pmtu = cfg->pmtu;
    if (c->pmtu == 0)
    {
        c->pmtu = PROTOCORE_DTLS_PMTU_DEFAULT;
    }
    if (peer_addr && peer_addr_len)
    {
        if (peer_addr_len > PROTOCORE_DTLS_PEER_ADDR_MAX)
        {
            peer_addr_len = PROTOCORE_DTLS_PEER_ADDR_MAX;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->peer_addr, .src = peer_addr, .bytes = peer_addr_len);
        c->peer_addr_len = (embed_u8)peer_addr_len;
    }
    c->transcript = c->hash_work;
    transcript_start(c, c->transcript);
    DtlsRecord.replay_init(work, &c->replay_ep2);
    DtlsRecord.replay_init(work, &c->replay_ep3);
    c->next_recv_msg_seq = 0;
    DtlsHandshake.reasm_init(work, &c->reasm, 0, c->reasm_buf + 4, PROTOCORE_DTLS_CONN_REASM_CAP);
}

void protocore_dtls_server_process(const embed_u8 *work)
{
    DtlsConn *c = DtlsServerV.process_args.c;
    const embed_u8 *dgram = DtlsServerV.process_args.dgram;
    embed_word len = DtlsServerV.process_args.len;
    embed_u8 *out = DtlsServerV.process_args.out;
    embed_word out_cap = DtlsServerV.process_args.out_cap;

    if (c->state == DTLS_CONN_STATE_FAILED)
    {
        DtlsServerV.n = -1;
        return;
    }
    embed_word out_len = 0;
    embed_word off = 0;
    while (off < len)
    {
        DtlsRecStep step = is_ciphertext(dgram[off])
                               ? process_ciphertext_record(work, c, dgram, len, &off, out, out_cap, &out_len)
                               : process_plaintext_record(work, c, dgram, len, &off, out, out_cap, &out_len);
        if (step == DTLS_REC_STEP_FATAL)
        {
            DtlsServerV.n = -1;
            return;
        }
        if (step == DTLS_REC_STEP_STOP)
        {
            break;
        }
    }

    maybe_send_completion_ack(work, c, out, out_cap, &out_len);
    DtlsServerV.n = (int)out_len;
}

void protocore_dtls_server_timeout_ms(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.timeout_ms_args.c;

    if (!c->awaiting_reply || c->state == DTLS_CONN_STATE_FAILED || c->state == DTLS_CONN_STATE_DONE)
    {
        DtlsServerV.n = -1;
        return;
    }
    // Wrap-safe time left: (deadline - now) as a signed delta, clamped at 0 (already due).
    embed_i32 remaining = (embed_i32)(c->flight_sent_ms + c->pto_ms - Clock.ms);
    DtlsServerV.n = remaining > 0 ? remaining : 0;
}

void protocore_dtls_server_on_timeout(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = DtlsServerV.on_timeout_args.c;
    embed_u8 *out = DtlsServerV.on_timeout_args.out;
    embed_word out_cap = DtlsServerV.on_timeout_args.out_cap;

    if (!c->awaiting_reply || c->state == DTLS_CONN_STATE_FAILED || c->state == DTLS_CONN_STATE_DONE)
    {
        DtlsServerV.n = 0;
        return;
    }
    if ((embed_i32)(Clock.ms - (c->flight_sent_ms + c->pto_ms)) < 0)
    {
        DtlsServerV.n = 0; // not yet due (spurious / early wake-up)
        return;
    }
    if (c->retransmits >= PROTOCORE_DTLS_MAX_RETRANSMITS)
    {
        // The peer left; abandon the handshake. No alert, because there is nobody to receive it.
        c->state = DTLS_CONN_STATE_FAILED;
        c->awaiting_reply = EMBED_FALSE;
        DtlsServerV.n = -1;
        return;
    }
    embed_word out_len = 0;
    if (!flight_transmit(work, c, out, out_cap, &out_len))
    {
        DtlsServerV.n = -1;
        return;
    }
    c->retransmits++;
    c->pto_ms = c->pto_ms >= PROTOCORE_DTLS_PTO_MAX_MS / 2 ? PROTOCORE_DTLS_PTO_MAX_MS
                                                           : c->pto_ms * 2; // §5.8.1 backoff, capped
    c->flight_sent_ms = Clock.ms;
    DtlsServerV.n = (int)out_len;
}

void protocore_dtls_server_established(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.established_args.c;

    DtlsServerV.ok = c->state == DTLS_CONN_STATE_DONE && c->ep3_ready;
}

void protocore_dtls_server_alert(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.alert_args.c;

    DtlsServerV.value = c->alert;
}

void protocore_dtls_server_app_write_keys(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = DtlsServerV.app_write_keys_args.c;

    DtlsServerV.ptr = c->ep3_ready ? &c->ep3_srv : EMBED_NULL;
}

void protocore_dtls_server_app_read_keys(const embed_u8 *work)
{
    (void)work;
    DtlsConn *c = DtlsServerV.app_read_keys_args.c;

    DtlsServerV.ptr = c->ep3_ready ? &c->ep3_cli : EMBED_NULL;
}

void protocore_dtls_server_local_cid(const embed_u8 *work)
{
    (void)work;
    const DtlsConn *c = DtlsServerV.local_cid_args.c;
    embed_u8 *out = DtlsServerV.local_cid_args.out;

    if (!c->cid_negotiated || c->local_cid_len == 0)
    {
        DtlsServerV.n = 0;
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = c->local_cid, .bytes = c->local_cid_len);
    DtlsServerV.n = c->local_cid_len;
}

void protocore_dtls_server_open_app(const embed_u8 *work)
{
    DtlsConn *c = DtlsServerV.open_app_args.c;
    const embed_u8 *rec = DtlsServerV.open_app_args.rec;
    embed_word rec_len = DtlsServerV.open_app_args.rec_len;
    embed_u8 *out = DtlsServerV.open_app_args.out;
    embed_word out_cap = DtlsServerV.open_app_args.out_cap;
    embed_word *out_len = DtlsServerV.open_app_args.out_len;

    DtlsServerV.established_args.c = c;
    protocore_dtls_server_established(work);
    if (!DtlsServerV.ok)
    {
        DtlsServerV.ok = EMBED_FALSE;
        return;
    }
    DtlsCiphertext info;
    embed_u64 next = c->replay_ep3.seeded ? c->replay_ep3.highest + 1 : 0;
    embed_bool dtls_record_ok =
        DtlsRecord.unprotect(work, &c->ep3_cli, next, rec, rec_len, out, out_cap, &info,
                             c->cid_negotiated ? c->local_cid : EMBED_NULL, c->cid_negotiated ? c->local_cid_len : 0);
    if (!dtls_record_ok)
    {
        DtlsServerV.ok = EMBED_FALSE;
        return;
    }
    dtls_record_ok = DtlsRecord.replay_check(work, &c->replay_ep3, info.seq);
    if (!dtls_record_ok)
    {
        DtlsServerV.ok = EMBED_FALSE; // replay or too old
        return;
    }
    DtlsRecord.replay_mark(work, &c->replay_ep3, info.seq);
    if (info.content_type != PROTOCORE_DTLS_CT_APPLICATION_DATA)
    {
        DtlsServerV.ok = EMBED_FALSE;
        return;
    }
    *out_len = info.pt_len;
    DtlsServerV.ok = EMBED_TRUE;
}

void protocore_dtls_server_seal_app(const embed_u8 *work)
{
    DtlsConn *c = DtlsServerV.seal_app_args.c;
    const embed_u8 *data = DtlsServerV.seal_app_args.data;
    embed_word len = DtlsServerV.seal_app_args.len;
    embed_u8 *out = DtlsServerV.seal_app_args.out;
    embed_word out_cap = DtlsServerV.seal_app_args.out_cap;

    DtlsServerV.established_args.c = c;
    protocore_dtls_server_established(work);
    if (!DtlsServerV.ok)
    {
        DtlsServerV.n = 0;
        return;
    }
    // The completion ACK also uses tx_seq_ep3. Thus app records never use its sequence number again.
    embed_word dtls_record_n = DtlsRecord.protect(
        work, &c->ep3_srv, c->tx_seq_ep3++, PROTOCORE_DTLS_CT_APPLICATION_DATA, data, len, out, out_cap,
        c->cid_negotiated ? c->peer_cid : EMBED_NULL, c->cid_negotiated ? c->peer_cid_len : 0);
    // Explicit cast narrows the record length, which protect holds at out_cap, as the handshake path does
    DtlsServerV.n = (int)dtls_record_n;
}

/** @brief The operands and the outcome. */
DtlsServerVars DtlsServerV;

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_DTLS
