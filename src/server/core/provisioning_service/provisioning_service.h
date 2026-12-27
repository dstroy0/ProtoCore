// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_PROVISIONING_H
#define PROTOCORE_PROVISIONING_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file provisioning_service.h
 * @brief First-boot WiFi provisioning via a captive portal (PROTOCORE_ENABLE_PROVISIONING).
 *
 * When no WiFi credentials are stored, the device starts a softAP and a
 * catch-all DNS responder (via the transport-layer UDP service - no add-on library) so any
 * connected client is funneled to a credentials form. Submitted SSID/passphrase
 * are persisted to NVS and the device reboots into station mode. Uses only
 * `Physical.wifi_ap_init`, the library UDP transport, and the platform's key/value store; compiled
 * to stubs when disabled or when the platform carries no such store.
 *
 * The form-field parser (Prov.form_field) is the pure half of this module and is the
 * only non-trivial logic. Thus it is unit-tested off-target.
 *
 * @c work is PROTOCORE_PROVISIONING_BORROW bytes the CALLER took, at an address it knows. The module does not keep it
 * after the call. Thus nothing here points into it. This module decides how to divide those bytes, and this header does
 * not name the division.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*form_field)(const embed_u8 *, const char *, const char *, char *, embed_word);
    embed_bool (*load)(const embed_u8 *, char *, embed_word, char *, embed_word);
    void (*begin)(embed_u8 *, const char *);
    void (*clear)(const embed_u8 *);
} ProvNs;
PROTOCORE_NS_LAYOUT(ProvNs, form_field, load, begin, clear);

/**
 * @brief Extract and URL-decode a field from an x-www-form-urlencoded body.
 * @param work PROTOCORE_PROV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param body Form body (e.g. "ssid=My+AP&psk=p%40ss")
 * @param key Field name (e.g. "ssid")
 * @param out Destination buffer
 * @param cap Capacity of out (>= 1)
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_prov_form_field(const embed_u8 *work, const char *body, const char *key, char *out,
                                     embed_word cap);
/**
 * @brief Load stored WiFi credentials from NVS.
 * @param work PROTOCORE_PROV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param ssid Destination for the stored SSID (always null-terminated)
 * @param ssid_cap Capacity of ssid
 * @param psk Destination for the stored passphrase (always null-terminated)
 * @param psk_cap Capacity of psk
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_prov_load(const embed_u8 *work, char *ssid, embed_word ssid_cap, char *psk, embed_word psk_cap);
/**
 * @brief Start the captive portal: softAP ap_ssid + catch-all DNS + form .
 * @param work PROTOCORE_PROV_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param ap_ssid Ap ssid
 */
void protocore_prov_begin(embed_u8 *work, const char *ap_ssid);
/**
 * @brief Erase stored credentials (forces re-provisioning on next boot).
 * @param work PROTOCORE_PROV_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_prov_clear(const embed_u8 *work);

/**
 * @brief The PROTOCORE_PROVISIONING_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_provisioning_service_span(void);

/** @brief Module namespace. */
PROTOCORE_NS ProvNs Prov PROTOCORE_UNUSED = {.form_field = protocore_prov_form_field,
                                             .load = protocore_prov_load,
                                             .begin = protocore_prov_begin,
                                             .clear = protocore_prov_clear};

EMBED_END_DECLS

#endif // PROTOCORE_PROVISIONING_H
