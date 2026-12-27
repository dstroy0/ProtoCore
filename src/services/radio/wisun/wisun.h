// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_WISUN_H
#define PROTOCORE_WISUN_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths
#include "shared/ip/ip.h"     // the complete type a public struct below holds by value

EMBED_BEGIN_DECLS

/**
 * @file wisun.h
 * @brief Wi-SUN FAN border-router connector (PROTOCORE_ENABLE_WISUN).
 *
 * Wi-SUN FAN is an IPv6 / UDP / CoAP mesh, not a byte-level radio the ESP32 drives - the FAN radio is
 * terminated by a **border router / devboard** and each mesh node is reached as an ordinary IPv6 CoAP
 * endpoint. So the connector rides the existing IP stack: it keeps a table of the FAN nodes (their IPv6
 * `protocore_ip` addresses + join state) behind the border router, and builds the CoAP client requests to their
 * resources (the CoAP service ships a *server*. Thus the client-request builder is here). The app sends the
 * built PDU to the node's address over `protocore_udp`; the specific devboard only sets which border router you
 * point at, not this code.
 *
 * Pure: `protocore_wisun_build_coap` frames an RFC 7252 request (header + Uri-Path options + payload), the node
 * registry tracks the mesh, and `protocore_wisun_nodes_json` exposes it to the web. No heap, no stdlib,
 * host-testable.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 */

// PROTOCORE_WISUN_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief CoAP message type + method codes (RFC 7252) used by the connector. */
#define WISUN_COAP_CON 0 ///< Confirmable.
#define WISUN_COAP_NON 1 ///< Non-confirmable.
#define WISUN_COAP_GET 1 ///< method code 0.01.
#define WISUN_COAP_PUT 3 ///< method code 0.03.

/** @brief One FAN mesh node behind the border router. */
typedef struct
{
    protocore_ip addr;   ///< the node's IPv6 address on the mesh.
    embed_bool joined;   ///< true once the node joined the FAN.
    embed_u32 last_seen; ///< tick of the last contact.
} WisunNode;

/** @brief The FAN connector state over a caller-owned node table. */
typedef struct
{
    protocore_ip border_router; ///< the border router / devboard address.
    WisunNode *nodes;
    embed_word count;
    embed_word cap;
} WisunFan;

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_word (*build_coap)(const embed_u8 *, embed_u8, embed_u8, embed_u16, const embed_u8 *, embed_u8, const char *,
                             const embed_u8 *, embed_word, embed_u8 *, embed_word);
    void (*init)(const embed_u8 *, WisunFan *, const protocore_ip *, WisunNode *, embed_word);
    int (*node_register)(const embed_u8 *, WisunFan *, const protocore_ip *, embed_u32);
    embed_bool (*node_find)(const embed_u8 *, const WisunFan *, const protocore_ip *, embed_word *);
    embed_word (*joined_count)(const embed_u8 *, const WisunFan *);
    embed_word (*nodes_json)(const embed_u8 *, const WisunFan *, char *, embed_word);
} WisunNs;
PROTOCORE_NS_LAYOUT(WisunNs, build_coap, init, node_register, node_find, joined_count, nodes_json);

/**
 * @brief Build a CoAP client request: header + Uri-Path options (one per `/` segment) + optional payload.
 * @param work PROTOCORE_WISUN_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param type WISUN_COAP_CON / WISUN_COAP_NON
 * @param code method code (WISUN_COAP_GET / WISUN_COAP_PUT)
 * @param msg_id the 16-bit message id (echoed in the ACK)
 * @param token correlation token (0..8 bytes; may be null if tkl == 0)
 * @param tkl token length
 * @param uri_path resource path, e.g. "sensors/temp" (leading / optional)
 * @param payload request body (may be null if plen == 0)
 * @param plen payload length
 * @param out Out
 * @param cap Cap
 * @return the PDU length, or 0 on overflow / bad args (tkl > 8).
 */
embed_word protocore_wisun_build_coap(const embed_u8 *work, embed_u8 type, embed_u8 code, embed_u16 msg_id,
                                      const embed_u8 *token, embed_u8 tkl, const char *uri_path,
                                      const embed_u8 *payload, embed_word plen, embed_u8 *out, embed_word cap);
/**
 * @brief Initialize the connector over caller storage.
 * @param work PROTOCORE_WISUN_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fan Fan
 * @param border_router Border router
 * @param storage Storage
 * @param cap Cap
 */
void protocore_wisun_init(const embed_u8 *work, WisunFan *fan, const protocore_ip *border_router, WisunNode *storage,
                          embed_word cap);
/**
 * @brief Register (or refresh) a node by address; sets joined + last_seen.
 * @param work PROTOCORE_WISUN_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fan Fan
 * @param addr Addr
 * @param now Now
 * @return the node index, or -1 if the table is full / bad args.
 */
int protocore_wisun_node_register(const embed_u8 *work, WisunFan *fan, const protocore_ip *addr, embed_u32 now);
/**
 * @brief Find a node by address. idx (may be null) receives the index. found.
 * @param work PROTOCORE_WISUN_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fan Fan
 * @param addr Addr
 * @param idx Idx
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_wisun_node_find(const embed_u8 *work, const WisunFan *fan, const protocore_ip *addr,
                                     embed_word *idx);
/**
 * @brief Number of joined nodes.
 * @param work PROTOCORE_WISUN_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fan Fan
 * @return The embed_word.
 */
embed_word protocore_wisun_joined_count(const embed_u8 *work, const WisunFan *fan);
/**
 * @brief Serialize the node table as `[{"addr":"..","joined":bool},...]` for the web.
 * @param work PROTOCORE_WISUN_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param fan Fan
 * @param out Out
 * @param cap Cap
 * @return length written (excl NUL), or 0 on overflow / bad args.
 */
embed_word protocore_wisun_nodes_json(const embed_u8 *work, const WisunFan *fan, char *out, embed_word cap);

/** @brief Module namespace. */
PROTOCORE_NS WisunNs Wisun PROTOCORE_UNUSED = {.build_coap = protocore_wisun_build_coap,
                                               .init = protocore_wisun_init,
                                               .node_register = protocore_wisun_node_register,
                                               .node_find = protocore_wisun_node_find,
                                               .joined_count = protocore_wisun_joined_count,
                                               .nodes_json = protocore_wisun_nodes_json};

EMBED_END_DECLS

#endif // PROTOCORE_WISUN_H
