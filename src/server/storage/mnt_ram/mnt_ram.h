// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_MNT_RAM_H
#define PROTOCORE_MNT_RAM_H

#include "protocore_config.h"       // the entry point: protocore_types.h for the widths
#include "server/storage/mnt/mnt.h" // the complete type a public struct below holds by value

EMBED_BEGIN_DECLS

/**
 * @file mnt_ram.h
 * @brief The built-in RAM filesystem backend (PROTOCORE_ENABLE_MNT).
 *
 * A fixed pool of named in-BSS files and a fixed handle table. It has a fixed size, takes no heap, and is the same on
 * the host. Thus the file-transfer servers run under a native test. It implements the @ref protocore_mnt_backend
 * contract that server/storage/mnt registers. A board layer wraps a real fs::FS with the same contract.
 *
 * Directories are a flag on a name-table entry and not a tree: the table already holds whole
 * paths. Thus "what is in this directory" is a prefix scan of names that are already there. A tree
 * adds nodes, links, and a second lifetime, to answer a question that the flat table already answers.
 *
 * The table keeps the rules of a filesystem, as LittleFS and POSIX do. A file or a directory needs a directory above
 * it that exists, and the root always exists. A rename of a directory moves each entry below it. A rename replaces only
 * an entry of its own kind, and a directory only while it is empty.
 *
 * The module publishes its vtable, and does not mount itself. Thus the mount stays one decision in
 * one place:
 *
 * MntRam.backend(work);
 * MntV.args.backend = MntRamV.backend;
 * Mnt.mount(work);
 *
 * Pool dimensions are PROTOCORE_MNT_RAM_FILES, PROTOCORE_MNT_RAM_FILE_SIZE, PROTOCORE_MNT_MAX_OPEN
 * and PROTOCORE_MNT_NAME_MAX in protocore_config.h.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// protocore_config.h states PROTOCORE_MNT_RAM_BORROW, the bytes of this module, and adds it to its arena. Its size
// and its offset are each a static_assert. Thus a feature combination that does not fit fails to compile, and
// does not overrun at run time.

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    const protocore_mnt_backend *(*backend)(const uint8_t *);
    void (*format)(const uint8_t *);
} MntRamNs;
PROTOCORE_NS_LAYOUT(MntRamNs, backend, format);

/**
 * @brief Publish the vtable, for the caller to mount.
 * @param work PROTOCORE_MNT_RAM_BORROW bytes the caller took. The call does not keep it after it returns.
 * @return The const protocore_mnt_backend *.
 */
const protocore_mnt_backend *protocore_mnt_ram_backend(const uint8_t *work);
/**
 * @brief Empty the pool and close every handle.
 * @param work PROTOCORE_MNT_RAM_BORROW bytes the caller took. The call does not keep it after it returns.
 */
void protocore_mnt_ram_format(const uint8_t *work);

/** @brief Module namespace. */
PROTOCORE_NS MntRamNs MntRam PROTOCORE_UNUSED = {.backend = protocore_mnt_ram_backend,
                                                 .format = protocore_mnt_ram_format};

EMBED_END_DECLS

#endif // PROTOCORE_MNT_RAM_H
