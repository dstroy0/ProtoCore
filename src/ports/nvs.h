// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nvs.h
 * @brief Non-volatile key-value storage, in the library's own terms.
 *
 * Small named values that outlive a reboot: a WiFi passphrase, an SSH host key, a config field.
 * Every operation names its namespace and its key and completes on its own. So there is no handle
 * to keep, no pool to size, and no open namespace whose lifetime can outlast its caller.
 *
 * Two backends, selected by the vendor: src/ports/esp/esp_nvs.c over the `nvs_*` calls of ESP-IDF
 * and src/ports/host/host_nvs.c over a fixed table sized by PROTOCORE_CONFIG_MAX_ENTRIES,
 * PROTOCORE_CONFIG_KEY_MAX and PROTOCORE_CONFIG_VAL_MAX. The host table is what makes every caller above this
 * seam testable on the host.
 *
 * NVS caps a key at 15 characters plus the terminator (PROTOCORE_CONFIG_KEY_MAX); a longer key is
 * refused and not truncated.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NVS_H
#define PROTOCORE_NVS_H

#include "protocore_config.h" // the entry point: embed_bool, embed_word, the PROTOCORE_CONFIG_* table sizes

EMBED_BEGIN_DECLS

/** @brief True if @p key exists in @p ns. */
embed_bool protocore_nvs_has(const char *ns, const char *key);

/**
 * @brief Copy the bytes stored at @p ns / @p key into @p out.
 * @return the byte count written, or 0 if the key is absent, @p out is null, or @p cap is 0.
 */
embed_word protocore_nvs_get_blob(const char *ns, const char *key, void *out, embed_word cap);

/** @brief Store @p len bytes at @p ns / @p key, replacing any current value. */
embed_bool protocore_nvs_put_blob(const char *ns, const char *key, const void *in, embed_word len);

/**
 * @brief Copy the string stored at @p ns / @p key into @p out, always null-terminated.
 *
 * No default: a caller that wants one applies it on a 0 return. Thus this seam decides nothing.
 *
 * @return the character count written excluding the terminator, or 0 if the key is absent.
 */
embed_word protocore_nvs_get_str(const char *ns, const char *key, char *out, embed_word cap);

/** @brief Store the null-terminated @p val at @p ns / @p key. */
embed_bool protocore_nvs_put_str(const char *ns, const char *key, const char *val);

/** @brief Read the 32-bit value at @p ns / @p key, or @p def when the key is absent. */
embed_u32 protocore_nvs_get_u32(const char *ns, const char *key, embed_u32 def);

/** @brief Store @p val at @p ns / @p key. */
embed_bool protocore_nvs_put_u32(const char *ns, const char *key, embed_u32 val);

/** @brief Drop @p key from @p ns. False if it was not there. */
embed_bool protocore_nvs_erase(const char *ns, const char *key);

/** @brief Drop every key in @p ns. */
embed_bool protocore_nvs_clear(const char *ns);

EMBED_END_DECLS

#endif // PROTOCORE_NVS_H
