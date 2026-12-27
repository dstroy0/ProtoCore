// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_nvs.c
 * @brief ESP backend for src/ports/nvs.h, over the NVS calls of ESP-IDF.
 *
 * Each entry opens the namespace, does its one operation, and closes it. Thus the contract has no state. A read opens
 * the namespace read-only. Thus a read cannot make the namespace.
 *
 * A write commits before it closes. The handle is on the stack of the call. No object of this file has a constructor
 * or a destructor, and thus the program registers nothing to run at exit.
 */

#include "cellularum_laboro/cellularum_laboro.h"
#include "ports/nvs.h"

#if PROTOCORE_VENDOR_ESP

#include "nvs_flash.h" // nvs_open, nvs_find_key, nvs_get_*, nvs_set_*, nvs_erase_*, nvs_commit, nvs_close

/**
 * @brief Tells if a namespace or a key fits NVS.
 *
 * NVS gives a namespace and a key the same bound. A longer name gets a refusal here. Thus NVS never cuts it into a
 * different name.
 *
 * @param name the namespace or the key
 * @return     EMBED_TRUE where the name is not empty and is shorter than PROTOCORE_CONFIG_KEY_MAX
 */
static embed_bool esp_nvs_name_fits(const char *name)
{
    return name && name[0] &&
           EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = name, .cap = PROTOCORE_CONFIG_KEY_MAX) <
               PROTOCORE_CONFIG_KEY_MAX;
}

/**
 * @brief Opens a namespace whose name and key fit NVS.
 *
 * @param namespace_name the namespace
 * @param key            the key that the call reads or writes, or EMBED_NULL where the call names no key
 * @param open_mode      NVS_READONLY or NVS_READWRITE
 * @param handle         the handle that the call closes
 * @return               EMBED_TRUE where the namespace is open
 */
static embed_bool esp_nvs_open(const char *namespace_name, const char *key, nvs_open_mode_t open_mode,
                               nvs_handle_t *handle)
{
    if (!esp_nvs_name_fits(namespace_name) || (key && !esp_nvs_name_fits(key)))
    {
        return EMBED_FALSE;
    }
    return nvs_open(namespace_name, open_mode, handle) == ESP_OK;
}

/**
 * @brief Commits a write that succeeded, and closes the namespace.
 *
 * @param handle       the open namespace
 * @param write_status the result of the write
 * @return             EMBED_TRUE where the write and the commit both succeeded
 */
static embed_bool esp_nvs_commit_close(nvs_handle_t handle, esp_err_t write_status)
{
    esp_err_t status = write_status;

    if (status == ESP_OK)
    {
        status = nvs_commit(handle);
    }
    nvs_close(handle);
    return status == ESP_OK;
}

embed_bool protocore_nvs_has(const char *ns, const char *key)
{
    nvs_handle_t handle;

    if (!key || !esp_nvs_open(ns, key, NVS_READONLY, &handle))
    {
        return EMBED_FALSE;
    }
    const esp_err_t status = nvs_find_key(handle, key, EMBED_NULL);

    nvs_close(handle);
    return status == ESP_OK;
}

embed_word protocore_nvs_get_blob(const char *ns, const char *key, void *out, embed_word cap)
{
    nvs_handle_t handle;

    if (!out || cap == 0u || !key || !esp_nvs_open(ns, key, NVS_READONLY, &handle))
    {
        return 0u;
    }
    embed_size stored_length = 0u;
    // A first read with no buffer gives the length. NVS reads no part of a blob. Thus a blob past cap is a refusal
    esp_err_t status = nvs_get_blob(handle, key, EMBED_NULL, &stored_length);

    if (status == ESP_OK && stored_length <= cap)
    {
        status = nvs_get_blob(handle, key, out, &stored_length);
    }
    nvs_close(handle);
    return (status == ESP_OK && stored_length <= cap) ? stored_length : 0u;
}

embed_bool protocore_nvs_put_blob(const char *ns, const char *key, const void *in, embed_word len)
{
    nvs_handle_t handle;

    if (!in || !key || !esp_nvs_open(ns, key, NVS_READWRITE, &handle))
    {
        return EMBED_FALSE;
    }
    return esp_nvs_commit_close(handle, nvs_set_blob(handle, key, in, len));
}

embed_word protocore_nvs_get_str(const char *ns, const char *key, char *out, embed_word cap)
{
    if (!out || cap == 0u)
    {
        return 0u;
    }
    out[0] = '\0';
    nvs_handle_t handle;

    if (!key || !esp_nvs_open(ns, key, NVS_READONLY, &handle))
    {
        return 0u;
    }
    // NVS counts the terminator in the length of a string. A string past cap is a refusal, as a blob past cap is
    embed_size stored_length = 0u;
    esp_err_t status = nvs_get_str(handle, key, EMBED_NULL, &stored_length);

    if (status == ESP_OK && stored_length <= cap)
    {
        status = nvs_get_str(handle, key, out, &stored_length);
    }
    nvs_close(handle);
    if (status != ESP_OK || stored_length == 0u || stored_length > cap)
    {
        out[0] = '\0';
        return 0u;
    }
    const embed_word text_length = stored_length - 1u;

    out[text_length] = '\0';
    return text_length;
}

embed_bool protocore_nvs_put_str(const char *ns, const char *key, const char *val)
{
    nvs_handle_t handle;

    // A value with no terminator in PROTOCORE_CONFIG_VAL_MAX bytes is a refusal, and NVS keeps the value it has
    if (!val || EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = val, .cap = PROTOCORE_CONFIG_VAL_MAX) >=
                    PROTOCORE_CONFIG_VAL_MAX)
    {
        return EMBED_FALSE;
    }
    if (!key || !esp_nvs_open(ns, key, NVS_READWRITE, &handle))
    {
        return EMBED_FALSE;
    }
    return esp_nvs_commit_close(handle, nvs_set_str(handle, key, val));
}

embed_u32 protocore_nvs_get_u32(const char *ns, const char *key, embed_u32 def)
{
    nvs_handle_t handle;

    if (!key || !esp_nvs_open(ns, key, NVS_READONLY, &handle))
    {
        return def;
    }
    embed_u32 stored_value = 0u;
    const esp_err_t status = nvs_get_u32(handle, key, &stored_value);

    nvs_close(handle);
    return (status == ESP_OK) ? stored_value : def;
}

embed_bool protocore_nvs_put_u32(const char *ns, const char *key, embed_u32 val)
{
    nvs_handle_t handle;

    if (!key || !esp_nvs_open(ns, key, NVS_READWRITE, &handle))
    {
        return EMBED_FALSE;
    }
    return esp_nvs_commit_close(handle, nvs_set_u32(handle, key, val));
}

embed_bool protocore_nvs_erase(const char *ns, const char *key)
{
    nvs_handle_t handle;

    if (!key || !esp_nvs_open(ns, key, NVS_READWRITE, &handle))
    {
        return EMBED_FALSE;
    }
    return esp_nvs_commit_close(handle, nvs_erase_key(handle, key));
}

embed_bool protocore_nvs_clear(const char *ns)
{
    nvs_handle_t handle;

    if (!esp_nvs_open(ns, EMBED_NULL, NVS_READWRITE, &handle))
    {
        return EMBED_FALSE;
    }
    return esp_nvs_commit_close(handle, nvs_erase_all(handle));
}

#endif // PROTOCORE_VENDOR_ESP
