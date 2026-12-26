/* ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
 */
/* The names that an image of the ESP32-C61 takes from this library.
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
