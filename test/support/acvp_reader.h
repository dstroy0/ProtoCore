// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// Read the ACVP records that tools/crypto/acvp_vectors.py writes to build/acvp. The tool states the format.
//
// The suite runs from the root of the repository. Thus a path such as build/acvp/mldsa.bin finds the file. The reader
// keeps one record at a time in a static buffer of a fixed bound. A record past the bound is a refusal with a reason.

#ifndef PROTOCORE_TEST_ACVP_READER_H
#define PROTOCORE_TEST_ACVP_READER_H

#include "endian/endian.h"
#include "memoria_operor/memoria_operor.h"
#include "ports/host/host_os.h" // the files of the host

#define ACVP_KIND_KEYGEN 1u
#define ACVP_KIND_SIGGEN 2u
#define ACVP_KIND_SIGVER 3u
#define ACVP_KIND_KEYCHECK 4u
#define ACVP_KIND_DRBG 5u

// The fields of an ML-DSA record, in the order of the file.
#define ACVP_SEED 0u
#define ACVP_PK 1u
#define ACVP_SK 2u
#define ACVP_MSG 3u
#define ACVP_CTX 4u
#define ACVP_MU 5u
#define ACVP_RND 6u
#define ACVP_SIG 7u

// The most fields of one record. An HMAC_DRBG record has ten. A field past the end of its record has length 0.
#define ACVP_FIELDS 10u

// The longest record. An SLH-DSA signature of 49,856 octets and a message of 65,536 octets fit in it.
#define ACVP_RECORD_MAX 131072u
#define ACVP_HEAD_LEN 16u

typedef struct
{
    uint8_t kind;
    uint8_t set;
    uint8_t form;
    uint8_t hash;
    uint8_t expect;
    uint8_t deterministic;
    uint32_t tg_id;
    uint32_t tc_id;
    const uint8_t *field[ACVP_FIELDS];
    size_t len[ACVP_FIELDS];
} AcvpRecord;

typedef struct
{
    embed_bool open;
    intptr_t file;
    uint32_t count;
    uint32_t done;
    uint8_t body[ACVP_RECORD_MAX];
} AcvpFile;

static AcvpFile g_acvp_file;

static inline uint32_t acvp_u32(const uint8_t *at)
{
    return (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
}

static inline void acvp_close(void)
{
    if (g_acvp_file.open)
    {
        protocore_platform_file_close(g_acvp_file.file);
        g_acvp_file.open = EMBED_FALSE;
    }
}

// Read @p len octets of the file into @p out. The result is false where the file ends before them.
static inline embed_bool acvp_read(uint8_t *out, size_t len)
{
    size_t done = 0u;
    int32_t got = 1;
    while (got > 0 && done < len)
    {
        // Explicit cast narrows the rest of a record, which ACVP_RECORD_MAX bounds
        got = protocore_platform_file_read(g_acvp_file.file, out + done, (uint32_t)(len - done));
        done += got > 0 ? (size_t)got : 0u;
    }
    return (embed_bool)(done == len);
}

// Open @p path and read its head. The result is NULL, or the reason for a refusal.
static inline const char *acvp_open(const char *path)
{
    acvp_close();
    g_acvp_file.file = protocore_platform_file_open(path, PROTOCORE_FILE_READ);
    g_acvp_file.open = (embed_bool)(g_acvp_file.file != -1);
    g_acvp_file.count = 0u;
    g_acvp_file.done = 0u;
    if (!g_acvp_file.open)
    {
        return "the vector file is missing - run: python test/harness.py vectors";
    }
    uint8_t head[12] = {0};
    if (!acvp_read(head, sizeof(head)) ||
        EMBED_CALL(memor.cmp, MemoriaCfg, .src = head, .other = (const uint8_t *)"PCACVP01", .bytes = 8u) != 0)
    {
        return "the vector file has no PCACVP01 head";
    }
    g_acvp_file.count = acvp_u32(head + 8u);
    return NULL;
}

// The next record into @p record. Its fields point into the static buffer until the next call. The result is NULL,
// or the reason for a refusal.
static inline const char *acvp_next(AcvpRecord *record)
{
    uint8_t length[4] = {0};
    if (g_acvp_file.done >= g_acvp_file.count)
    {
        return "the vector file has no more records";
    }
    if (!acvp_read(length, sizeof(length)))
    {
        return "the vector file ends inside a record length";
    }
    const uint32_t body_len = acvp_u32(length);
    if (body_len > ACVP_RECORD_MAX || body_len < ACVP_HEAD_LEN)
    {
        return "a record is past ACVP_RECORD_MAX or short of its head";
    }
    if (!acvp_read(g_acvp_file.body, body_len))
    {
        return "the vector file ends inside a record";
    }
    const uint8_t *const body = g_acvp_file.body;
    record->kind = body[0];
    record->set = body[1];
    record->form = body[2];
    record->hash = body[3];
    record->expect = body[4];
    record->deterministic = body[5];
    record->tg_id = acvp_u32(body + 8u);
    record->tc_id = acvp_u32(body + 12u);
    size_t at = ACVP_HEAD_LEN;
    for (uint32_t index = 0u; index < ACVP_FIELDS; index++)
    {
        record->field[index] = body + body_len;
        record->len[index] = 0u;
        if (at == body_len)
        {
            continue;
        }
        if (at + 4u > body_len)
        {
            return "a record ends inside a field length";
        }
        const uint32_t field_len = acvp_u32(body + at);
        at += 4u;
        if (field_len > body_len - at)
        {
            return "a field passes the end of its record";
        }
        record->field[index] = body + at;
        record->len[index] = field_len;
        at += field_len;
    }
    if (at != body_len)
    {
        return "a record has more than ACVP_FIELDS fields";
    }
    g_acvp_file.done++;
    return NULL;
}

#endif // PROTOCORE_TEST_ACVP_READER_H
