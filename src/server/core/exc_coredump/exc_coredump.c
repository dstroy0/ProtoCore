// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file exc_coredump.c
 * @brief Read the stored crash image and offload it (see exc_decoder.h).
 *
 * The panic text that a device prints dies with the reboot. The crash image that the part writes to flash does
 * not. This module reads that image back on the next boot. It gives a summary for the live panel, and raw bytes for
 * a durable copy. Then it erases the image. Thus the next crash gets the space.
 *
 * Where the image lives, and how a summary is laid out, are the platform's answer: this reaches both
 * through the protocore_platform_crashdump_* seam. Thus the module runs the same on a host with the
 * seam mocked. The decoding/serialization of a panic stays pure in exc_decoder.c.
 */

#include "cellularum_laboro/cellularum_laboro.h"
#include "config/platform/platform.h"
#include "memoria_operor/memoria_operor.h"
#include "server/core/exc_decoder/exc_decoder.h"

#if PROTOCORE_ENABLE_EXC_DECODER && PROTOCORE_HAS_VENDOR_COREDUMP

EMBED_BEGIN_DECLS

// The state of the module, owned by one instance with internal linkage. It is the chunk that a save streams the image
// through. A dump can be tens of KB, and RAM never holds all of it. One save runs at a time, and so one chunk serves
// each save.
typedef struct
{
    embed_u8 chunk[PROTOCORE_EXC_COREDUMP_CHUNK];
} ExcCoredumpCtx;
static ExcCoredumpCtx s_exc_coredump;

// The entries do not read the borrow. The namespace is the only symbol of the module, and the borrow names nothing
// else.
void protocore_exc_present(const embed_u8 *work)
{
    (void)work;
    ExcCoreDump *out = ExcV.dump.img;

    // The seam reports what is stored only once it verifies. Thus a torn write from a crash mid-dump
    // is reported as absent and not handed on as a valid image.
    embed_u32 size = protocore_platform_crashdump_size();
    ExcV.ok = EMBED_FALSE;
    if (size == 0)
    {
        return;
    }
    if (out)
    {
        out->addr = 0; // the image's location is the platform's, and does not cross the seam
        out->size = size;
    }
    ExcV.ok = EMBED_TRUE;
}

void protocore_exc_summary(const embed_u8 *work)
{
    (void)work;
    ExcInfo *out = ExcV.parse_args.info;

    ExcV.ok = EMBED_FALSE;
    if (!out)
    {
        return;
    }
    protocore_crash_summary s;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &s, .val = 0, .bytes = EMBED_SIZEOF(s));
    if (!protocore_platform_crashdump_summary(&s))
    {
        return;
    }

    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = EMBED_SIZEOF(*out));
    out->core = -1; // the summary does not name the core; the raw image does
    out->pc = s.pc;
    // The crashing task name is the most useful short label the summary carries. Thus it fills the
    // slot the console decoder puts the panic cause in.
    EMBED_CALL(cellul.copy, CatenaFinitaCfg, .dst = out->cause, .src = s.task, .cap = EMBED_SIZEOF(out->cause));

    out->excvaddr = s.fault_addr;
    out->has_excvaddr = s.has_fault_addr != 0;

    // A part that stores a stack dump and not a walkable backtrace reports no frames, and none
    // are invented here: unwinding one needs debug information that lives off the device.
    embed_word depth = s.frame_count;
    if (depth > PROTOCORE_EXC_MAX_FRAMES)
    {
        depth = PROTOCORE_EXC_MAX_FRAMES;
    }
    for (embed_word i = 0; i < depth; i++)
    {
        out->frames[i].pc = s.frame_pc[i];
        out->frames[i].sp = 0; // not part of the summary
    }
    out->frame_count = depth;
    ExcV.ok = EMBED_TRUE;
}

void protocore_exc_read(const embed_u8 *work)
{
    (void)work;
    void *buf = ExcV.dump.buf;
    const embed_word len = ExcV.dump.len;

    ExcV.ok = EMBED_FALSE;
    if (!buf)
    {
        return;
    }
    if (len == 0)
    {
        ExcV.ok = EMBED_TRUE;
        return;
    }
    // The seam refuses a range that runs past the image and not returning whatever follows it.
    ExcV.ok = protocore_platform_crashdump_read((embed_u32)ExcV.dump.offset, (embed_u8 *)buf, (embed_u32)len) != 0;
}

void protocore_exc_save(const embed_u8 *work)
{
    (void)work;
    const protocore_mnt_backend *file_sys = ExcV.dump.file_sys;
    const char *path = ExcV.dump.path;

    ExcV.ok = EMBED_FALSE;
    if (!file_sys || !path || path[0] == '\0')
    {
        return;
    }

    embed_u32 size = protocore_platform_crashdump_size();
    if (size == 0)
    {
        return;
    }

    int fh = file_sys->open(path, PROTOCORE_MNT_WRITE);
    if (fh < 0)
    {
        return;
    }

    embed_u32 off = 0;
    embed_bool ok = EMBED_TRUE;
    while (off < size)
    {
        // Explicit cast narrows the chunk size, which PROTOCORE_EXC_COREDUMP_CHUNK holds within 32 bits
        embed_u32 n = (embed_u32)EMBED_SIZEOF(s_exc_coredump.chunk);
        if (size - off < n)
        {
            n = size - off;
        }
        if (!protocore_platform_crashdump_read(off, s_exc_coredump.chunk, n) ||
            file_sys->write(fh, s_exc_coredump.chunk, n) != (int)n)
        {
            ok = EMBED_FALSE;
            break;
        }
        off += n;
    }
    ok = (embed_bool)(file_sys->close(fh) && ok);
    if (!ok)
    {
        (void)file_sys->remove(path); // never leave a half-written dump that looks complete
    }
    ExcV.ok = ok;
}

void protocore_exc_erase(const embed_u8 *work)
{
    (void)work;
    ExcV.ok = protocore_platform_crashdump_erase() != 0;
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_EXC_DECODER && PROTOCORE_HAS_VENDOR_COREDUMP
