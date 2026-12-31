// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file provisioning_service.c
 * @brief First-boot WiFi provisioning / captive portal (PROTOCORE_ENABLE_PROVISIONING).
 *
 * The catch-all DNS responder uses the transport-layer UDP service (no add-on library);
 * credentials persist through hal/nvs.h.
 */

#include "protocore_config.h" // the entry point: the widths

#if PROTOCORE_ENABLE_PROVISIONING

#include "cellularum_laboro/cellularum_laboro.h" // str: the bounded-run walks
#include "config/mmgr_config.h"                  // MMGR_CARCER_MAX: the read bound of a body with no length of its own
#include "memoria_operor/memoria_operor.h"
#include "provisioning_service.h"
#include "server/clock/clock.h"        // pcdelay
#include "server/core/worker/worker.h" // The persistent end that holds the state of this module.
#include "shared/hex/hex.h"
#include "shared/mime/mime.h"

// ---------------------------------------------------------------------------
// Form-field parser: the only non-trivial pure logic here, and what the unit tests drive.
// ---------------------------------------------------------------------------

#include "network_drivers/application/web_assets/web_assets.h"
#include "network_drivers/physical/physical/physical.h"
#include "network_drivers/transport/udp/server/server.h" // UdpListener: the catch-all DNS binds a port
#include "ports/nvs.h"                                   // the credentials outlive the reboot that applies them
#include "protocore.h"

// The entries that this file calls before their definitions.

// --- the program's shared state, beside the namespace not on it -------------

// The one owned instance, private to this TU: the pointer to the bytes this module took for
// itself. A caller that hands in its own borrow never reaches it.
typedef struct
{
    embed_u8 *borrow; ///< PROTOCORE_PROVISIONING_BORROW persistent bytes
} ProvOwnCtx;
static ProvOwnCtx s_own;

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(provisioning_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_PROVISIONING_BORROW));
LocusCarcerum(provisioning_span_site, MMGR_MAXIMUM_SECURITY(provisioning_span_cells));

// This function is not an entry. An entry takes a borrow, and this function gives that borrow.
embed_u8 *protocore_provisioning_service_span(void)
{
    if (s_own.borrow == EMBED_NULL)
    {
        s_own.borrow = (embed_u8 *)protocore_secure_persist_from(&provisioning_span_site.provisioning_span_cells,
                                                                 PROTOCORE_PROVISIONING_BORROW);
    }
    return s_own.borrow;
}

embed_bool protocore_prov_form_field(const embed_u8 *work, const char *body, const char *key, char *out, embed_word cap)
{
    if (out && cap)
    {
        out[0] = '\0';
    }
    if (!body || !key || !out || cap == 0)
    {
        return EMBED_FALSE;
    }

    const embed_word blen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = body, .cap = MMGR_CARCER_MAX);
    const embed_word klen = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = key,
                                       .cap = blen); // a name longer than the body cannot occur in it
    const char *const end = body + blen;

    // The key matches only as a whole field name: at the start, or after a '&'. The walk jumps from one '&' to the
    // next.
    const char *val = EMBED_NULL;
    const char *p = body;
    while (val == EMBED_NULL && p != EMBED_NULL)
    {
        if (EMBED_CALL(cellul.starts, CatenaFinitaCfg, .src = p, .other = key, .cap = klen, .ci = EMBED_FALSE) &&
            p[klen] == '=')
        {
            val = p + klen + 1;
        }
        else
        {
            p = EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = p, .cap = (embed_word)(end - p), .byte = (embed_u8)'&');
            if (p != EMBED_NULL)
            {
                p++;
            }
        }
    }
    if (!val)
    {
        return EMBED_FALSE;
    }

    // The value runs to the next '&' or to the end. A plain run copies whole. A '+' is a space, and "%HH" is the octet
    // HH. A '%' with no two hex digits after it stays as it is. The value stops at cap - 1 bytes.
    embed_word o = 0;
    const char *q = val;
    while (o + 1u < cap)
    {
        embed_word run = EMBED_CALL(cellul.span_not, CatenaFinitaCfg, .src = q, .cap = (embed_word)(end - q),
                                    .other = "&+%", .other_cap = EMBED_SIZEOF("&+%"));
        if (run > cap - 1u - o)
        {
            run = cap - 1u - o;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + o, .src = q, .bytes = run);
        o += run;
        q += run;
        if (q == end || *q == '&' || o + 1u >= cap)
        {
            break;
        }
        char c = ' ';
        if (*q == '%')
        {
            c = '%';
            HexV.args.ch = q[1];
            Hex.val(work);
            const int h = HexV.i8;
            int l = -1;
            if (h >= 0)
            {
                HexV.args.ch = q[2];
                Hex.val(work);
                l = HexV.i8;
            }
            if (h >= 0 && l >= 0)
            {
                c = (char)((h << 4) | l); // two hex digits make one octet
                q += 2;
            }
        }
        out[o] = c;
        o++;
        q++;
    }
    out[o] = '\0';
    return EMBED_TRUE;
}

// ---------------------------------------------------------------------------
// The captive portal: softAP + a catch-all UDP DNS + the form / save routes
// ---------------------------------------------------------------------------

// The largest reply of the catch-all DNS: the header and the question of the query, and one answer of 16 octets.
#define PROV_DNS_REPLY_MAX 300u

// All provisioning-service state, owned by one instance (internal linkage). It is the softAP IP that the
// captive-portal DNS answers with, the reply that the DNS builds, and the credentials of the form. The span comes from
// the secure end. Thus the credentials do not sit on the stack.
typedef struct
{
    embed_u8 ap_ip[4];
    embed_u8 dns_reply[PROV_DNS_REPLY_MAX];
    char ssid[33]; ///< 32 octets of SSID (IEEE 802.11 sec 9.4.2.2) and a terminator
    char psk[64];  ///< 63 characters of WPA2 passphrase and a terminator
} ProvCtx;
// The caller's borrow, split: the context at its offset. One pointer arrives and every
// region is that pointer plus a compile-time offset. Thus the assert below proves the span
// covers them before anything runs.
#define PROVISIONING_SERVICE_OFF_CTX 0u
EMBED_STATIC_ASSERT(
    PROVISIONING_SERVICE_OFF_CTX + EMBED_SIZEOF(ProvCtx) <= PROTOCORE_PROVISIONING_BORROW,
    "PROTOCORE_PROVISIONING_BORROW is short of the module context - raise it in protocore_config.h, which"
    " sums it into its arena");

// A cast gives a region only the alignment of its OFFSET. A cellblock puts each cell on a MMGR_CARCER_ALIGN boundary.
// Thus the alignment of the offset alone meets the need of a borrow. Both sides are compile-time constants. Thus this
// is a compile-time claim and not a runtime branch. The size assert above bounds the far end of the chain and says
// nothing about where a region begins.
EMBED_STATIC_ASSERT(
    PROVISIONING_SERVICE_OFF_CTX % EMBED_ALIGNOF(ProvCtx) == 0,
    "PROVISIONING_SERVICE_OFF_CTX is not a multiple of alignof(ProvCtx) - PROVISIONING_SERVICE_CTX() would "
    "return a misaligned "
    "pointer; pad the region ahead of it");

// The region, at its offset in the caller's borrow.
#define PROVISIONING_SERVICE_CTX(w)                                                                                    \
    _Generic((w),                                                                                                      \
        const embed_u8 *: (const ProvCtx *)(const void *)((w) + PROVISIONING_SERVICE_OFF_CTX),                         \
        default: (ProvCtx *)(void *)((w) + PROVISIONING_SERVICE_OFF_CTX))

// The address a softAP comes up on. The catch-all DNS answers with it until begin() stamps the address of the
// interface. This table holds it, and the context has no initializer. Thus the context can live in a borrow that
// arrives zeroed.
static const embed_u8 SOFTAP_DEFAULT[4] = {192, 168, 4, 1};

// The answer record that follows the question (RFC 1035 sec 4.1.3): a pointer to the name at offset 0x0C, TYPE A,
// CLASS IN, TTL 60 s and RDLENGTH 4. The four octets of the address come after it.
static const embed_u8 DNS_ANSWER[12] = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04};

// The four counts of the reply header (RFC 1035 sec 4.1.1): one question, one answer, no authority and no additional.
static const embed_u8 DNS_COUNTS[8] = {0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};

// The softAP address that the catch-all DNS answers with. All-zero is "begin() has not stamped one yet".
static const embed_u8 *ap_address(const embed_u8 *work)
{
    const embed_u8 *ip = PROVISIONING_SERVICE_CTX(work)->ap_ip;
    if ((ip[0] | ip[1] | ip[2] | ip[3]) == 0u)
    {
        ip = SOFTAP_DEFAULT;
    }
    return ip;
}

// The NVS namespace and the credential keys (PROTOCORE_PROV_NVS_NAMESPACE / _KEY_SSID / _KEY_PSK) are in
// protocore_config.h under PROTOCORE_ENABLE_PROVISIONING. Thus a deployment can override them. The read, clear and
// save paths use them, and the SSID and PSK keys are also the field names of the HTML form.

// Catch-all DNS: answer every query with our softAP IP (captive-portal hijack).
static void prov_dns_recv(const embed_u8 *req, embed_word qlen, const struct protocore_udp_peer *peer, void *ctx)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *work = protocore_provisioning_service_span();

    (void)ctx;
    if (qlen < 12)
    {
        return; // smaller than a DNS header
    }
    // The reply echoes one question. Thus a query with another QDCOUNT gets no reply.
    if (req[4] != 0x00 || req[5] != 0x01)
    {
        return;
    }

    // Walk the question to find where it ends: labels until a 0 byte, then 2-byte QTYPE + 2-byte QCLASS. The walk
    // jumps from one length octet to the next.
    embed_word qend = 12;
    while (qend < qlen && req[qend] != 0)
    {
        qend += (embed_word)req[qend] + 1;
    }
    qend += 1 + 4;
    if (qend > qlen)
    {
        return;
    }

    embed_u8 *const resp = PROVISIONING_SERVICE_CTX(work)->dns_reply;
    if (qend + EMBED_SIZEOF(DNS_ANSWER) + 4u > PROV_DNS_REPLY_MAX)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = resp, .src = req, .bytes = qend);
    resp[2] = (embed_u8)(0x80u | (req[2] & 0x01u)); // QR=1, opcode 0, RD copied (RFC 1035 sec 4.1.1)
    resp[3] = 0x80;                                 // RA=1, RCODE 0
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = resp + 4, .src = DNS_COUNTS, .bytes = EMBED_SIZEOF(DNS_COUNTS));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = resp + qend, .src = DNS_ANSWER, .bytes = EMBED_SIZEOF(DNS_ANSWER));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = resp + qend + EMBED_SIZEOF(DNS_ANSWER), .src = ap_address(work),
               .bytes = 4u);

    UdpListenerV.peer_args.peer = peer;
    UdpListenerV.send_args.data = resp;
    UdpListenerV.send_args.len = qend + EMBED_SIZEOF(DNS_ANSWER) + 4u;
    UdpListener.reply(protocore_udp_listener_span());
}

embed_bool protocore_prov_load(const embed_u8 *work, char *ssid, embed_word ssid_cap, char *psk, embed_word psk_cap)
{
    (void)work;

    if (ssid && ssid_cap)
    {
        ssid[0] = '\0';
    }
    if (psk && psk_cap)
    {
        psk[0] = '\0';
    }
    if (!ssid || ssid_cap == 0 ||
        protocore_nvs_get_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_SSID, ssid, ssid_cap) == 0)
    {
        return EMBED_FALSE;
    }
    if (psk && psk_cap)
    {
        (void)protocore_nvs_get_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_PSK, psk,
                                    psk_cap); // an open AP has none
    }
    return EMBED_TRUE;
}

void protocore_prov_clear(const embed_u8 *work)
{
    (void)work;

    (void)protocore_nvs_clear(PROTOCORE_PROV_NVS_NAMESPACE);
}

static void prov_form_handler(embed_u8 slot_id, HttpReq *req)
{
    (void)req;
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_HTML, PROTOCORE_PROV_FORM);
}

static void prov_save_handler(embed_u8 slot_id, HttpReq *req)
{
    // The signature belongs to whoever dispatches this. Thus the borrow comes from the
    // accessor and not a parameter.
    embed_u8 *const work = protocore_provisioning_service_span();

    char *const ssid = PROVISIONING_SERVICE_CTX(work)->ssid;
    char *const psk = PROVISIONING_SERVICE_CTX(work)->psk;
    embed_bool prov_ok = Prov.form_field(work, (const char *)req->body, PROTOCORE_PROV_KEY_SSID, ssid,
                                         EMBED_SIZEOF(PROVISIONING_SERVICE_CTX(work)->ssid));
    embed_bool have_ssid = prov_ok && ssid[0] != '\0';
    Prov.form_field(work, (const char *)req->body, PROTOCORE_PROV_KEY_PSK, psk,
                    EMBED_SIZEOF(PROVISIONING_SERVICE_CTX(work)->psk));
    if (!have_ssid)
    {
        send_text(slot_id, 400, PROTOCORE_MIME_TEXT_PLAIN, "SSID required");
        return;
    }
    (void)protocore_nvs_put_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_SSID, ssid);
    (void)protocore_nvs_put_str(PROTOCORE_PROV_NVS_NAMESPACE, PROTOCORE_PROV_KEY_PSK, psk);
    send_text(slot_id, 200, PROTOCORE_MIME_TEXT_HTML, PROTOCORE_PROV_SAVED_HTML);
    pcdelay(500);
    protocore_platform_restart();
}

void protocore_prov_begin(embed_u8 *work, const char *ap_ssid)
{

    PhysicalV.wifi.ssid = ap_ssid;
    PhysicalV.wifi.password = EMBED_NULL;
    Physical.wifi_ap_init(protocore_physical_span()); // The call that starts the radio sets AP mode
    Physical.wifi_ap_ip(protocore_physical_span());
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = PROVISIONING_SERVICE_CTX(work)->ap_ip, .src = PhysicalV.ip, .bytes = 4u);

    // Catch-all DNS on UDP/53 via the transport-layer UDP service (callback-driven).
    UdpListenerV.port = 53;
    UdpListenerV.bind.handler = prov_dns_recv;
    UdpListenerV.bind.handler_ctx = EMBED_NULL;
    UdpListenerV.bind.group_ip = EMBED_NULL;
    UdpListener.listen(protocore_udp_listener_span());

    on_http("/save", HTTP_POST, prov_save_handler);
    on_http("/*", HTTP_GET, prov_form_handler); // any other path -> the form
}

#endif // PROTOCORE_ENABLE_PROVISIONING
