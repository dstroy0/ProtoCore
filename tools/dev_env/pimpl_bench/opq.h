// TREATMENT: pimpl + composition, slot index only (no public struct).
// The header names the types and refuses to describe them. A caller holds a embed_u8 slot and can
// reach nothing except through these calls, whose bodies live in opq.c.
#ifndef OPQ_H
#define OPQ_H

#include "embed_types.h"

#define RT_CAP 1024u
#define RT_SLOTS 8u

struct RtInternal; // opaque: state + cursors
struct RtStorage;  // opaque: the bulk ring backing

embed_word rt_available(embed_u8 slot);
int rt_read_byte(embed_u8 slot, embed_u8 *out);
void rt_produce(embed_u8 slot, const embed_u8 *src, embed_word n);

#endif
