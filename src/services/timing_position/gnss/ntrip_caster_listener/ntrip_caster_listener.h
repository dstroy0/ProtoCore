// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ntrip_caster_listener.h
 * @brief Server-side NTRIP caster listener (PROTOCORE_ENABLE_NTRIP_CASTER): the ProtoConn::PROTO_NTRIP_CASTER
 *        handler that answers rover requests and streams RTCM to subscribers.
 *
 * The pure codec (ntrip_caster.h) parses requests and builds responses / the source table; this file owns
 * the connection state: it reads each rover's request off its socket, replies (stream-accept, source
 * table, error, or 401), and then fans RTCM correction bytes out to every rover subscribed to a mountpoint.
 * Layered exactly like server/net/relay - the app opens the listener, adds one or more mountpoints, then
 * pushes RTCM as its survey/receiver produces it:
 *
 * @code
 *   embed_i32 li = server.listen(2101, ProtoConn::PROTO_NTRIP_CASTER);   // 2101 = the IANA NTRIP port
 *   NtripMount m = {};
 *   m.mountpoint = "BASE1";
 *   m.identifier = "Lab roof";
 *   m.format_details = "1005(1)";
 *   m.lat_deg = 37.77; m.lon_deg = -122.42;
 *   protocore_ntrip_caster_add_mount((embed_u8)li, &m, nullptr);              // null = open (no auth)
 *   ...
 *   embed_u8 frame[64];
 *   embed_word n = protocore_rtcm3_build_1005(frame, EMBED_SIZEOF(frame), 2003, x01mm, y01mm, z01mm);
 *   protocore_ntrip_caster_broadcast("BASE1", frame, n);                    // -> every subscribed rover
 * @endcode
 *
 * The @c NtripMount's string fields must remain valid for the caster's lifetime (they are referenced, not
 * copied - configure them from static storage), and so must the credentials. The caster copies only the
 * name of the mountpoint.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_NTRIP_LISTENER_H
#define PROTOCORE_NTRIP_LISTENER_H

#include "protocore_config.h" // the entry point: embed_types.h for the widths

#if PROTOCORE_ENABLE_NTRIP_CASTER

EMBED_BEGIN_DECLS

#include "services/timing_position/gnss/ntrip_caster/ntrip_caster.h"

/**
 * @brief Register a mountpoint the caster serves and install the handler (first call).
 *
 * @param listener_id  the id from `server.listen(port, ProtoConn::PROTO_NTRIP_CASTER)`.
 * @param mount        the source-table description; string fields are referenced (keep them alive).
 * @param auth_b64     optional base64 of "user:pass" a rover must present via HTTP Basic, or null for open
 *                     access. The caster keeps the pointer, and thus the text must stay.
 * @return true. False where @p mount or its mountpoint is null, where the name is empty or too long, and where the
 *         mount table is full. False too for a mount that has no record in the source table. Its coordinate is not on
 *         the Earth, or its record has more than 191 octets. Such a mount would leave each rover with no table at all.
 */
embed_bool protocore_ntrip_caster_add_mount(embed_u8 listener_id, const NtripMount *mount, const char *auth_b64);

/**
 * @brief Push RTCM bytes to every rover currently streaming @p mountpoint.
 *
 * A rover gets the whole of @p data or nothing. A rover whose send window has no room for it loses this message alone.
 * @param len  65535 at most. A longer message goes to no rover.
 * @return the number of rovers the bytes were queued to.
 */
int protocore_ntrip_caster_broadcast(const char *mountpoint, const embed_u8 *data, embed_word len);

/** @brief Number of rovers currently streaming @p mountpoint (observability). */
int protocore_ntrip_caster_subscriber_count(const char *mountpoint);

/** @brief Clear all mounts and drop all rover state (start from empty). */
void protocore_ntrip_caster_reset(void);

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_NTRIP_CASTER

#endif // PROTOCORE_NTRIP_LISTENER_H
