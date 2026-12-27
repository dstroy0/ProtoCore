// Drives both hot loops so neither is dead-code eliminated, and prints a checksum so the
// results are comparable across builds.
#include "opq.h"
#include "pub.h"
#include "shared/console/console.h" // protocore_console_put: the checksum line to the console

embed_word hot_opq(embed_u8 slot, int n);
embed_word hot_pub(embed_u8 slot, int n);

int main(int argc, char **argv)
{
    embed_u8 src[256];
    for (int i = 0; i < 256; i++)
    {
        src[i] = (embed_u8)(i ^ argc);
    }
    rt_produce(0, src, EMBED_SIZEOF(src));
    pub_produce(0, src, EMBED_SIZEOF(src));

    embed_word a = hot_opq(0, 256);
    embed_word b = hot_pub(0, 256);
    protocore_console_put(PROTOCORE_CONSOLE_OUT,
                          (const mmgr_field[]){{MMGR_FK_LIT, 0u, 4u, "opq="},
                                               MMGR_U64,
                                               {MMGR_FK_LIT, 0u, 5u, " pub="},
                                               MMGR_U64,
                                               {MMGR_FK_LIT, 0u, 8u, " argv=0x"},
                                               {MMGR_FK_HEX, 0u, 0u, EMBED_NULL},
                                               {MMGR_FK_LIT, 0u, 1u, "\n"},
                                               MMGR_END},
                          (const mmgr_fval[]){MMGR_VU64((embed_u64)a), MMGR_VU64((embed_u64)b),
                                              MMGR_VHEX((embed_u64)(embed_address)argv)},
                          3u);
    return (a == b) ? 0 : 1;
}
