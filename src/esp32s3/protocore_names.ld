/* ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
 */
/* The names that an image of the ESP32-S3 takes from this library.
 *
 * The linker files of the core give some of these names the address of a function in the ROM. That function reads the
 * stream type of the C library. src/ports/esp has its own. The last assignment of a name is the one that counts, and the
 * link reads this file after the files of the core.
 */
printf = protocore_esp_printf;
fprintf = protocore_esp_fprintf;
sprintf = protocore_esp_sprintf;
snprintf = protocore_esp_snprintf;
vprintf = protocore_esp_vprintf;
vfprintf = protocore_esp_vfprintf;
vsprintf = protocore_esp_vsprintf;
vsnprintf = protocore_esp_vsnprintf;
fclose = protocore_esp_fclose;
_fclose_r = protocore_esp_fclose_state;
fflush = protocore_esp_fflush;
__swbuf_r = protocore_esp_putc_state;
__swsetup_r = protocore_esp_stream_setup;
ungetc = protocore_esp_ungetc;
_ungetc_r = protocore_esp_ungetc_state;
__submore = protocore_esp_scan_room;

/* The string, number, letter and descriptor names. The files of the core give an image the functions of the ROM for these, and
 * the ROM has the C library.
 */
memcpy = protocore_esp_memcpy;
memset = protocore_esp_memset;
memcmp = protocore_esp_memcmp;
strlen = protocore_esp_strlen;
strcmp = protocore_esp_strcmp;
memmove = protocore_esp_memmove;
strnlen = protocore_esp_strnlen;
strncmp = protocore_esp_strncmp;
strchr = protocore_esp_strchr;
strncpy = protocore_esp_strncpy;
strlcpy = protocore_esp_strlcpy;
strcat = protocore_esp_strcat;
strcpy = protocore_esp_strcpy;
strrchr = protocore_esp_strrchr;
strstr = protocore_esp_strstr;
bzero = protocore_esp_bzero;
memchr = protocore_esp_memchr;
strspn = protocore_esp_strspn;
strcspn = protocore_esp_strcspn;
strlcat = protocore_esp_strlcat;
strcasestr = protocore_esp_strcasestr;
strcasecmp = protocore_esp_strcasecmp;
strncasecmp = protocore_esp_strncasecmp;
qsort = protocore_esp_qsort;
itoa = protocore_esp_itoa;
utoa = protocore_esp_utoa;
div = protocore_esp_div;
abs = protocore_esp_abs;
labs = protocore_esp_labs;
atoi = protocore_esp_atoi;
atol = protocore_esp_atol;
isspace = protocore_esp_isspace;
tolower = protocore_esp_tolower;
toupper = protocore_esp_toupper;
strdup = protocore_esp_text_copy;
open = protocore_esp_open;
close = protocore_esp_close;
read = protocore_esp_read;
write = protocore_esp_write;

/* The release 2.0.3 put these names in the archives of the installed ESP32 package of PlatformIO. An archive that has them
 * takes the same functions here. PROVIDE gives a name only where an archive calls it.
 */
PROVIDE(protocore_blob_printf = protocore_esp_printf);
PROVIDE(protocore_blob_fprintf = protocore_esp_fprintf);
PROVIDE(protocore_blob_sprintf = protocore_esp_sprintf);
PROVIDE(protocore_blob_snprintf = protocore_esp_snprintf);
PROVIDE(protocore_blob_putchar = putchar);
PROVIDE(protocore_blob_puts = puts);
PROVIDE(protocore_blob_fputc = fputc);
PROVIDE(protocore_blob_fputs = fputs);
PROVIDE(protocore_blob_fwrite = fwrite);

/* The RAM on the far side of the addresses of the ROM.
 *
 * dram2 goes from the end of the static segment to the stack of the ROM. dram3 is the part of SRAM2 that the data cache
 * leaves free. A data cache of 64 KB takes it, and the build puts no pool there then.
 * PROTOCORE_POOL_IN_SEGMENT puts a pool in a section here. The heap does not take these bytes.
 */
MEMORY
{
    protocore_dram2_seg (RW) : org = 0x3FCDB700, len = 0x3FCE9710 - 0x3FCDB700
    protocore_dram3_seg (RW) : org = 0x3FCF0000, len = 0x3FCF8000 - 0x3FCF0000
}
SECTIONS
{
    .protocore_dram2 (NOLOAD) :
    {
        . = ALIGN(16);
        protocore_dram2_first = ABSOLUTE(.);
        *(SORT_BY_ALIGNMENT(.protocore_dram2.*))
        . = ALIGN(16);
        protocore_dram2_last = ABSOLUTE(.);
    } > protocore_dram2_seg

    .protocore_dram3 (NOLOAD) :
    {
        . = ALIGN(16);
        protocore_dram3_first = ABSOLUTE(.);
        *(SORT_BY_ALIGNMENT(.protocore_dram3.*))
        . = ALIGN(16);
        protocore_dram3_last = ABSOLUTE(.);
    } > protocore_dram3_seg
}
ASSERT(_heap_start <= ORIGIN(protocore_dram2_seg), "ProtoCore: the static data of the vendor core reaches the second segment of DRAM")
