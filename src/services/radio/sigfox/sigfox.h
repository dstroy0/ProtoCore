// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SIGFOX_H
#define PROTOCORE_SIGFOX_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file sigfox.h
 * @brief Sigfox modem AT-command codec (PROTOCORE_ENABLE_SIGFOX) - Wisol / Murata over UART.
 *
 * The tiny-uplink half of a Sigfox-to-web bridge. A Wisol (SFM10R) / Murata Sigfox modem
 * is driven by AT commands over a UART: protocore_sigfox_build_uplink() formats an `AT$SF=<hex>`
 * command for a payload (the Sigfox network caps a message at 12 bytes and ~140 messages
 * per day. Thus uplinks are rare and small), and protocore_sigfox_parse_response() classifies the
 * modem's reply as OK, ERROR, or still pending (nothing conclusive yet). Pure text codec -
 * you carry the bytes over your UART - so it is fully host-testable. This is uplink-only
 * (the common Sigfox use); a device sends readings up, it is not addressed downlink.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_SIGFOX_BORROW - the bytes this module runs out of - is stated in protocore_config.h, which sums
// it into its arena. Its size and its offset are each a static_assert. Thus a feature
// combination that does not fit fails to compile and not overrunning at run time.

/** @brief Classification of a Sigfox modem response line. */
EMBED_ENUM_BYTE(protocore_sigfox_result,
                SIGFOX_PENDING = 0, ///< nothing conclusive yet (echo / partial); keep reading
                SIGFOX_OK = 1,      ///< the modem accepted / completed the command
                SIGFOX_ERROR = 2,   ///< the modem reported an error
);

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_u16 (*build_uplink)(const embed_u8 *, const embed_u8 *, embed_u8, char *, embed_u16);
    protocore_sigfox_result (*parse_response)(const embed_u8 *, const char *, embed_u16);
} SigfoxNs;
PROTOCORE_NS_LAYOUT(SigfoxNs, build_uplink, parse_response);

/**
 * @brief Format an `AT$SF=<hex>\r\n` uplink command for payload into out (a .
 * @param work PROTOCORE_SIGFOX_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param payload Payload
 * @param len Len
 * @param out Out
 * @param cap Cap
 * @return the command length (without the NUL), or 0 if @p len exceeds
 *         PROTOCORE_SIGFOX_MAX_PAYLOAD or the command would not fit @p cap.
 */
embed_u16 protocore_sigfox_build_uplink(const embed_u8 *work, const embed_u8 *payload, embed_u8 len, char *out,
                                        embed_u16 cap);
/**
 * @brief Classify a modem reply (scans buf for "OK" / "ERROR").
 * @param work PROTOCORE_SIGFOX_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param buf Buf
 * @param len Len
 * @return SIGFOX_OK, SIGFOX_ERROR, or SIGFOX_PENDING if
 * neither is present yet.
 */
protocore_sigfox_result protocore_sigfox_parse_response(const embed_u8 *work, const char *buf, embed_u16 len);

/** @brief Module namespace. */
PROTOCORE_NS SigfoxNs Sigfox PROTOCORE_UNUSED = {.build_uplink = protocore_sigfox_build_uplink,
                                                 .parse_response = protocore_sigfox_parse_response};

EMBED_END_DECLS

#endif // PROTOCORE_SIGFOX_H
