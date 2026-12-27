// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_SCP_H
#define PROTOCORE_SCP_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file scp.h
 * @brief SCP (RCP) protocol wire codec - the pure, host-testable half of the SCP-over-SSH server
(PROTOCORE_ENABLE_SSH_SCP).
 *
 * SCP transfers a file over an SSH `exec "scp …"` channel with the rcp line protocol. The source sends a
 * control line `C<mode> <size> <name>\n`, and the peer acks with a 0 byte. Then the file bytes go, and a 0
 * byte and another ack end them. This file parses and builds the command line and the control line, and
 * knows the ack bytes. It has no filesystem, no SSH, no Arduino and zero heap. The fs::FS sink/source state machine +
the
 * channel glue live in network_drivers/application/scp/ssh_scp.
 *
 * @c work is bytes the CALLER holds. This module reads none of them: it carries nothing between calls. Thus there is no
 * state to keep and nothing to wipe. The parameter lets a caller drive each namespace in the same way.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

// PROTOCORE_SCP_BORROW - the bytes this module runs out of - has its value in protocore_config.h, which
// adds it to its arena. Its size and its offset are each a static_assert. Thus a feature combination
// that does not fit fails to compile, and does not overrun at run time.

// rcp acknowledgement bytes (sent between records).
#define PROTOCORE_SCP_ACK_OK 0    ///< proceed
#define PROTOCORE_SCP_ACK_WARN 1  ///< warning: followed by a message + '\n'
#define PROTOCORE_SCP_ACK_ERROR 2 ///< fatal error: followed by a message + '\n'

/** @brief The role of an `scp` invocation, parsed from the exec command. */
EMBED_ENUM_BYTE(ScpMode, SCP_MODE_INVALID = 0,
                SCP_MODE_SINK,  ///< `scp -t <path>`: the client sends a file TO the device (device receives)
                SCP_MODE_SOURCE ///< `scp -f <path>`: the client fetches a file FROM the device (device sends)
);

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    ScpMode (*parse_cmd)(const embed_u8 *, const char *, embed_word, char *, embed_word);
    embed_bool (*parse_cline)(const embed_u8 *, const char *, embed_word, embed_u32 *, embed_u64 *, char *, embed_word);
    embed_word (*build_cline)(const embed_u8 *, embed_u32, embed_u64, const char *, char *, embed_word);
} ScpNs;
PROTOCORE_NS_LAYOUT(ScpNs, parse_cmd, parse_cline, build_cline);

/**
 * @brief Parse an exec command `scp [-v] [-r] [-p] [-d] -t|-f <path>` into .
 * @param work PROTOCORE_SCP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param cmd not NUL-terminated (cmd_len bytes). the mode; path_out gets the (NUL-terminated) target,
 * @param cmd_len Cmd len
 * @param path_out Path out
 * @param path_cap Path cap
 * @return The ScpMode.
 */
ScpMode protocore_scp_parse_cmd(const embed_u8 *work, const char *cmd, embed_word cmd_len, char *path_out,
                                embed_word path_cap);
/**
 * @brief Parse a control line `C<mode> <size> <name>`. The name ends at a '\n', a NUL or the end of the line.
 * @param work PROTOCORE_SCP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param line Line
 * @param len Len
 * @param mode_out Mode out
 * @param size_out Size out
 * @param name_out Name out
 * @param name_cap Name cap
 * @return EMBED_TRUE on success.
 */
embed_bool protocore_scp_parse_cline(const embed_u8 *work, const char *line, embed_word len, embed_u32 *mode_out,
                                     embed_u64 *size_out, char *name_out, embed_word name_cap);
/**
 * @brief Build a control line `C<mode> <size> <name>\n` for a source .
 * @param work PROTOCORE_SCP_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param mode Mode
 * @param size Size
 * @param name Name
 * @param out Out
 * @param cap Cap
 * @return The embed_word.
 */
embed_word protocore_scp_build_cline(const embed_u8 *work, embed_u32 mode, embed_u64 size, const char *name, char *out,
                                     embed_word cap);

/** @brief Module namespace. */
PROTOCORE_NS ScpNs Scp PROTOCORE_UNUSED = {.parse_cmd = protocore_scp_parse_cmd,
                                           .parse_cline = protocore_scp_parse_cline,
                                           .build_cline = protocore_scp_build_cline};

EMBED_END_DECLS

#endif // PROTOCORE_SCP_H
