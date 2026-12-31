// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file config_store.h
 * @brief Typed NVS configuration store (PROTOCORE_ENABLE_CONFIG_STORE).
 *
 * A small typed key/value API for core device settings - WiFi credentials, IP
 * configuration, feature toggles - that routes them into the ESP32's native
 * Non-Volatile Storage (NVS) partition as binary entries, and not a JSON
 * text file on the filesystem. NVS is wear-levelled and independent of the
 * partition of the files. Thus configuration survives a filesystem corruption
 * and credentials live in the storage area meant for them.
 *
 * Three value types: null-terminated strings, `embed_u32`, and raw blobs - each
 * with a default returned when the key is absent. On ESP32 the backend is the
 * `nvs_*` calls of ESP-IDF. On host builds it is a fixed in-memory table
 * (`PROTOCORE_CONFIG_MAX_ENTRIES` x `PROTOCORE_CONFIG_VAL_MAX`) so the typed contract is
 * unit-testable without flash.
 *
 * Writes hit NVS. Thus call the setters at provisioning / config time, not in the
 * request hot path. Keys are limited to 15 chars (NVS), plus null.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_CONFIG_STORE_H
#define PROTOCORE_CONFIG_STORE_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_CONFIG_STORE

EMBED_BEGIN_DECLS

// PROTOCORE_CONFIG_STORE_BORROW, the bytes of this module, is in protocore_config.h, which adds it to its
// arena. A caller takes them once, and passes the pointer to every call. This module alone sets their layout,
// and this file never names it.

/** @brief What begin takes. */
typedef struct
{
    const char *ns;
} ConfigStoreBeginArgs;

/** @brief What set_str takes. */
typedef struct
{
    const char *key;
    const char *val;
} ConfigStoreSetStrArgs;

/** @brief What get_str takes. */
typedef struct
{
    const char *key;
    char *out;
    embed_word out_cap;
    const char *def;
} ConfigStoreGetStrArgs;

/** @brief What set_u32 takes. */
typedef struct
{
    const char *key;
    embed_u32 val;
} ConfigStoreSetU32Args;

/** @brief What get_u32 takes. */
typedef struct
{
    const char *key;
    embed_u32 def;
} ConfigStoreGetU32Args;

/** @brief What set_blob takes. */
typedef struct
{
    const char *key;
    const void *data;
    embed_word len;
} ConfigStoreSetBlobArgs;

/** @brief What get_blob takes. */
typedef struct
{
    const char *key;
    void *out;
    embed_word out_cap;
} ConfigStoreGetBlobArgs;

/** @brief What erase takes. */
typedef struct
{
    const char *key;
} ConfigStoreEraseArgs;
typedef struct
{
    ConfigStoreBeginArgs begin_args;
    ConfigStoreSetStrArgs set_str_args;
    ConfigStoreGetStrArgs get_str_args;
    ConfigStoreSetU32Args set_u32_args;
    ConfigStoreGetU32Args get_u32_args;
    ConfigStoreSetBlobArgs set_blob_args;
    ConfigStoreGetBlobArgs get_blob_args;
    ConfigStoreEraseArgs erase_args;
    embed_bool ok;
    embed_word n;
    embed_u32 ms; // NOSONAR(c:S1117): C keeps the names of members apart from the globals
} ConfigStoreVars;

/** @brief The operands and the outcome. */
extern ConfigStoreVars ConfigStoreV;

/** @brief The entries. */
typedef struct
{
    void (*const begin)(embed_u8 *work);
    void (*const set_str)(embed_u8 *work);
    void (*const get_str)(embed_u8 *work);
    void (*const set_u32)(embed_u8 *work);
    void (*const get_u32)(embed_u8 *work);
    void (*const set_blob)(embed_u8 *work);
    void (*const get_blob)(embed_u8 *work);
    void (*const erase)(embed_u8 *work);
    void (*const clear)(embed_u8 *work);
} ConfigStoreNs;

// What the table binds, defined once in the .c, with one parameter each. Each other value that an entry needs
// is an operand in ConfigStoreV, or a region of the borrow at a fixed offset.
void protocore_config_store_begin(embed_u8 *work);
void protocore_config_store_set_str(embed_u8 *work);
void protocore_config_store_get_str(embed_u8 *work);
void protocore_config_store_set_u32(embed_u8 *work);
void protocore_config_store_get_u32(embed_u8 *work);
void protocore_config_store_set_blob(embed_u8 *work);
void protocore_config_store_get_blob(embed_u8 *work);
void protocore_config_store_erase(embed_u8 *work);
void protocore_config_store_clear(embed_u8 *work);

// The table is `static const`, and its initializer is HERE and not in the .c behind an `extern`. Each translation unit
// sees the initializer, and thus the compiler knows the table. Thus `ConfigStore.begin(work)` resolves to a named
// function and becomes a DIRECT call. An extern table leaves the call indirect and the symbol live at every level, -O2
// -flto included.
static const ConfigStoreNs ConfigStore EMBED_UNUSED = {
    .begin = protocore_config_store_begin,
    .set_str = protocore_config_store_set_str,
    .get_str = protocore_config_store_get_str,
    .set_u32 = protocore_config_store_set_u32,
    .get_u32 = protocore_config_store_get_u32,
    .set_blob = protocore_config_store_set_blob,
    .get_blob = protocore_config_store_get_blob,
    .erase = protocore_config_store_erase,
    .clear = protocore_config_store_clear,
};

/**
 * @brief The PROTOCORE_CONFIG_STORE_BORROW bytes this module's state lives in.
 *
 * This function is beside the namespace and not on it. An entry takes a borrow, and this function gives that borrow.
 * Taken once from the end of the pool, which no mark and no release walks. Thus the state lasts the life of the
 * program.
 *
 * @return the span.
 */
embed_u8 *protocore_config_store_span(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_CONFIG_STORE

#endif // PROTOCORE_CONFIG_STORE_H
