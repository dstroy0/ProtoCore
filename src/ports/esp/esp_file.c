// ProtoCore v2.0.7 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_file.c
 * @brief The file streams of the C library names, on the virtual file system of the vendor.
 *
 * The file classes of the Arduino core and some vendor objects call fopen, fread, fwrite and their group. This file
 * defines the group. A stream has no buffer: each read and each write goes to the file system, which has its own.
 *
 * The group shares one stream type. A function of the C library with its own stream type must not get one of these
 * streams. Each such function needs the member of the C library that defines __sglue. This file defines __sglue too.
 * Thus the link stops with a second definition, and no such function runs.
 *
 * The first members of a stream have the places that the macros of the C library read: feof, fileno, getc and putc.
 * No stream has bytes or room in its counts. Thus getc and putc always call __srget_r and __swbuf_r of this file.
 *
 * The two output streams of the console write through the ROM, as printf does.
 */

#include "protocore_config.h"

#if PROTOCORE_VENDOR_ESP

#include "ports/esp/esp_file.h"

#include "cellularum_laboro/cellularum_laboro.h" // The search and the length of a text (cellul).
#include "memoria_operor/memoria_operor.h"       // The search of a line end (memor.chr).
#include "ports/esp/esp_stdio.h"                 // The printf macro of perror.
#include "ports/esp/esp_vendor_name.h"           // The names of the C library.
#include "shared/octets/octets.h"

#include "esp_vfs.h"           // esp_vfs_open, esp_vfs_read, esp_vfs_write, esp_vfs_lseek, esp_vfs_close
#include "freertos/FreeRTOS.h" // portENTER_CRITICAL_SAFE, struct _reent, __getreent

/** @brief The flags of a stream, at the values that the macros of the C library read. */
typedef enum
{
    ESP_FILE_OPEN = 0x0010,  ///< the entry holds an open file
    ESP_FILE_END = 0x0020,   ///< a read found the end of the file
    ESP_FILE_FAULT = 0x0040, ///< a read or a write had a fault
} EspFileFlag;

/** @brief The error numbers that this file sets, at the values of the C library. */
typedef enum
{
    ESP_FILE_ERROR_MODE = 22,  ///< EINVAL
    ESP_FILE_ERROR_COUNT = 23, ///< ENFILE
} EspFileError;

/** @brief The open flags of the virtual file system, at the values of the C library. */
typedef enum
{
    ESP_FILE_READ = 0x0000,      ///< O_RDONLY
    ESP_FILE_WRITE = 0x0001,     ///< O_WRONLY
    ESP_FILE_BOTH = 0x0002,      ///< O_RDWR
    ESP_FILE_APPEND = 0x0008,    ///< O_APPEND
    ESP_FILE_CREATE = 0x0200,    ///< O_CREAT
    ESP_FILE_TRUNCATE = 0x0400,  ///< O_TRUNC
    ESP_FILE_EXCLUSIVE = 0x0800, ///< O_EXCL
} EspFileOpen;

/** @brief The end of a file, as fgetc answers it. */
#define ESP_FILE_EOF (-1)

/** @brief The bytes that the file system can use for the access rights of a new file. */
#define ESP_FILE_RIGHTS 0666

/** @brief A stream. The members up to line_size have the places of struct __sFILE. */
typedef struct
{
    embed_u8 *next_byte; ///< _p: no function reads through it
    int readable;        ///< _r: always 0 between two calls
    int writable;        ///< _w: always 0 between two calls
    short flags;         ///< _flags: 0 where the entry is free, else bits of EspFileFlag
    short number;        ///< _file: the descriptor of the file system
    embed_u8 *buffer;    ///< _bf._base: a stream has no buffer
    int pushed;          ///< _bf._size: the byte that ungetc put back plus 1, or 0
    int line_size;       ///< _lbfsize: always 0
} EspFile;

_Static_assert(EMBED_OFFSETOF(EspFile, readable) == EMBED_OFFSETOF(struct __sFILE, _r) &&
                   EMBED_OFFSETOF(EspFile, writable) == EMBED_OFFSETOF(struct __sFILE, _w) &&
                   EMBED_OFFSETOF(EspFile, flags) == EMBED_OFFSETOF(struct __sFILE, _flags) &&
                   EMBED_OFFSETOF(EspFile, number) == EMBED_OFFSETOF(struct __sFILE, _file) &&
                   EMBED_OFFSETOF(EspFile, line_size) == EMBED_OFFSETOF(struct __sFILE, _lbfsize),
               "a member of a stream is not where the macros of the C library read it");

_Static_assert(PROTOCORE_ESP_OPEN_FILES >= 3, "the start code of the vendor opens three streams");

// The streams live for the whole program, because each task can have one open.
static EspFile s_files[PROTOCORE_ESP_OPEN_FILES];
static portMUX_TYPE s_files_lock = portMUX_INITIALIZER_UNLOCKED;

/** @brief The state of the C library that the start code fills. Each task state takes its three streams from it. */
struct _reent protocore_esp_global_state PROTOCORE_ESP_VENDOR_DATA("_impure_data");
struct _reent *protocore_esp_global_state_ptr PROTOCORE_ESP_VENDOR_DATA("_impure_ptr") = &protocore_esp_global_state;

/** @brief The list of streams of the C library: no next block, no stream, no address. */
embed_word protocore_esp_stream_list[3] PROTOCORE_ESP_VENDOR_DATA("__sglue");

/** @brief The step that exit does for the streams. A stream has no buffer, and thus it has nothing to write. */
void (*protocore_esp_exit_step)(void) PROTOCORE_ESP_VENDOR_DATA("__stdio_exit_handler");

// True for the two output streams of the console. A stream that did not open is EMBED_NULL, and is the console too.
static embed_bool file_is_console(const void *stream)
{
    return stream == EMBED_NULL || stream == (const void *)protocore_esp_global_state._stdout ||
           stream == (const void *)protocore_esp_global_state._stderr;
}

static void file_flag(EspFile *file, EspFileFlag flag)
{
    // Explicit cast narrows the flags, which have their bits below 0x100
    file->flags = (short)(file->flags | (int)flag);
}

// Takes a free entry. The start code and each task can open a file, and thus the claim is in a critical section.
static EspFile *file_claim(void)
{
    EspFile *claimed = EMBED_NULL;

    portENTER_CRITICAL_SAFE(&s_files_lock);
    for (embed_word entry = 0u; entry < PROTOCORE_ESP_OPEN_FILES && claimed == EMBED_NULL; entry++)
    {
        if (s_files[entry].flags == 0)
        {
            claimed = &s_files[entry];
            claimed->flags = (short)ESP_FILE_OPEN;
        }
    }
    portEXIT_CRITICAL_SAFE(&s_files_lock);
    return claimed;
}

static embed_bool file_mode_has(const char *mode, char letter)
{
    // Explicit cast keeps the bits of the character
    return EMBED_CALL(cellul.chr, CatenaFinitaCfg, .src = mode, .cap = PROTOCORE_WORD_MAX, .byte = (embed_u8)letter) !=
           EMBED_NULL;
}

// The open flags of a mode text of C11 sec 7.21.5.3, or -1 for a mode that the section does not name.
static int file_mode_flags(const char *mode)
{
    const int access = file_mode_has(mode, '+') ? ESP_FILE_BOTH : ((mode[0] == 'r') ? ESP_FILE_READ : ESP_FILE_WRITE);
    const int exclusive = file_mode_has(mode, 'x') ? ESP_FILE_EXCLUSIVE : 0;

    switch (mode[0])
    {
    case 'r':
        return access;
    case 'w':
        return access | ESP_FILE_CREATE | ESP_FILE_TRUNCATE | exclusive;
    case 'a':
        return access | ESP_FILE_CREATE | ESP_FILE_APPEND | exclusive;
    default:
        return -1;
    }
}

/** @brief fopen: opens a file of the virtual file system. */
void *protocore_esp_fopen(const char *path, const char *mode) PROTOCORE_ESP_VENDOR_NAME("fopen");
void *protocore_esp_fopen(const char *path, const char *mode)
{
    const int open_flags = file_mode_flags(mode);

    if (open_flags < 0)
    {
        __getreent()->_errno = ESP_FILE_ERROR_MODE;
        return EMBED_NULL;
    }
    EspFile *const file = file_claim();
    if (file == EMBED_NULL)
    {
        __getreent()->_errno = ESP_FILE_ERROR_COUNT;
        return EMBED_NULL;
    }
    const int number = esp_vfs_open(__getreent(), path, open_flags, ESP_FILE_RIGHTS);
    if (number < 0)
    {
        file->flags = 0;
        return EMBED_NULL;
    }
    // Explicit cast narrows the descriptor, which the file system holds below its table size
    file->number = (short)number;
    file->pushed = 0;
    if (mode[0] == 'a')
    {
        // The position of a new append stream is the end of its file
        (void)esp_vfs_lseek(__getreent(), number, 0, SEEK_END);
    }
    return file;
}

/** @brief _fclose_r: closes a stream with the state of a task. */
int protocore_esp_fclose_state(struct _reent *state, void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_fclose_state(struct _reent *state, void *stream)
{
    EspFile *const file = (EspFile *)stream;

    if (file == EMBED_NULL)
    {
        return 0;
    }
    const int status = esp_vfs_close(state, file->number);

    file->flags = 0;
    return (status < 0) ? ESP_FILE_EOF : 0;
}
PROTOCORE_ESP_C_NAME(protocore_esp_fclose_state, "_fclose_r");

/** @brief fclose: closes a stream. */
int protocore_esp_fclose(void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_fclose(void *stream)
{
    return protocore_esp_fclose_state(__getreent(), stream);
}
PROTOCORE_ESP_C_NAME(protocore_esp_fclose, "fclose");

embed_word protocore_esp_stream_write(void *stream, const char *bytes, embed_word size)
{
    if (file_is_console(stream))
    {
        // Explicit cast keeps the count, because embed_word has 32 bits on each ESP target
        (void)protocore_platform_console_write(PROTOCORE_CONSOLE_OUT, bytes, (embed_u32)size);
        return size;
    }
    EspFile *const file = (EspFile *)stream;
    embed_word written = 0u;

    file->pushed = 0;
    while (written < size)
    {
        const int took = esp_vfs_write(__getreent(), file->number, bytes + written, size - written);
        if (took <= 0)
        {
            file_flag(file, ESP_FILE_FAULT);
            break;
        }
        // Explicit cast widens a count that the test above holds above 0
        written += (embed_word)took;
    }
    return written;
}

// Reads at max size bytes, and marks the end or the fault that stopped it.
static embed_word file_read(EspFile *file, embed_u8 *bytes, embed_word size)
{
    embed_word taken = 0u;

    if (file == EMBED_NULL)
    {
        return 0u;
    }
    if (file->pushed != 0 && size != 0u)
    {
        // Explicit cast gives back the byte that ungetc took
        bytes[0] = (embed_u8)(file->pushed - 1);
        file->pushed = 0;
        taken = 1u;
    }
    while (taken < size)
    {
        const int got = esp_vfs_read(__getreent(), file->number, bytes + taken, size - taken);
        if (got <= 0)
        {
            file_flag(file, (got == 0) ? ESP_FILE_END : ESP_FILE_FAULT);
            break;
        }
        // Explicit cast widens a count that the test above holds above 0
        taken += (embed_word)got;
    }
    return taken;
}

/** @brief fread: reads count elements of size bytes. The answer is the count of whole elements. */
embed_size protocore_esp_fread(void *elements, embed_size size, embed_size count, void *stream)
    PROTOCORE_ESP_VENDOR_NAME("fread");
embed_size protocore_esp_fread(void *elements, embed_size size, embed_size count, void *stream)
{
    // The product of the size and the count of elements that exist in memory does not wrap
    return (size == 0u) ? 0u : (file_read((EspFile *)stream, (embed_u8 *)elements, size * count) / size);
}

/** @brief fwrite: writes count elements of size bytes. The answer is the count of whole elements. */
embed_size protocore_esp_fwrite(const void *elements, embed_size size, embed_size count, void *stream)
    PROTOCORE_ESP_VENDOR_NAME("fwrite");
embed_size protocore_esp_fwrite(const void *elements, embed_size size, embed_size count, void *stream)
{
    // The product of the size and the count of elements that exist in memory does not wrap
    return (size == 0u) ? 0u : (protocore_esp_stream_write(stream, (const char *)elements, size * count) / size);
}

/** @brief fgetc: reads one byte, or answers EOF. */
int protocore_esp_fgetc(void *stream) PROTOCORE_ESP_VENDOR_NAME("fgetc");
int protocore_esp_fgetc(void *stream)
{
    embed_u8 byte = 0u;

    return (file_read((EspFile *)stream, &byte, 1u) == 1u) ? (int)byte : ESP_FILE_EOF;
}

/** @brief getc: reads one byte, or answers EOF. */
int protocore_esp_getc(void *stream) PROTOCORE_ESP_VENDOR_NAME("getc");
int protocore_esp_getc(void *stream)
{
    return protocore_esp_fgetc(stream);
}

/** @brief getchar: reads one byte from the input stream of the console, or answers EOF. */
int protocore_esp_getchar(void) PROTOCORE_ESP_VENDOR_NAME("getchar");
int protocore_esp_getchar(void)
{
    return protocore_esp_fgetc(protocore_esp_global_state._stdin);
}

/** @brief __srget_r: the read that the getc macro calls, because a stream has no bytes in its count. */
int protocore_esp_getc_state(struct _reent *state, void *stream) PROTOCORE_ESP_VENDOR_NAME("__srget_r");
int protocore_esp_getc_state(struct _reent *state, void *stream)
{
    (void)state;
    ((EspFile *)stream)->readable = 0;
    return protocore_esp_fgetc(stream);
}

/** @brief fgets: reads a line of at max capacity - 1 bytes with its line end. EMBED_NULL where no byte came. */
char *protocore_esp_fgets(char *text, int capacity, void *stream) PROTOCORE_ESP_VENDOR_NAME("fgets");
char *protocore_esp_fgets(char *text, int capacity, void *stream)
{
    EspFile *const file = (EspFile *)stream;

    if (file == EMBED_NULL || capacity < 2)
    {
        return EMBED_NULL;
    }
    // A file with a position gives the whole room at one time, and takes back what is past the line end. The console
    // has no position, and gives one byte at a time.
    const embed_bool seeks = esp_vfs_lseek(__getreent(), file->number, 0, SEEK_CUR) >= 0;
    // Explicit cast widens a capacity that the test above holds at 2 or more
    const embed_word room = (embed_word)capacity - 1u;
    embed_word taken = 0u;
    const char *line_end = EMBED_NULL;

    while (taken < room && line_end == EMBED_NULL)
    {
        const embed_word asked = seeks ? (room - taken) : 1u;
        const embed_word got = file_read(file, (embed_u8 *)text + taken, asked);

        line_end = (const char *)protocore_octet_find(text + taken, got, '\n');
        taken += got;
        if (got < asked)
        {
            break;
        }
    }
    if (line_end != EMBED_NULL)
    {
        // Explicit cast widens the distance to the line end, which is inside the text
        const embed_word kept = (embed_word)(line_end - text) + 1u;
        if (kept < taken)
        {
            // Explicit cast gives the step back, which the capacity holds below 2147483647
            (void)esp_vfs_lseek(__getreent(), file->number, -(off_t)(taken - kept), SEEK_CUR);
            // Explicit cast narrows the flags. Bytes follow the line, and thus the stream is not at its end
            file->flags = (short)(file->flags & ~(int)ESP_FILE_END);
        }
        taken = kept;
    }
    text[taken] = '\0';
    return (taken == 0u) ? EMBED_NULL : text;
}

/** @brief ungetc: puts one byte back in front of the stream. A second byte is a refusal. */
int protocore_esp_ungetc(int character, void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_ungetc(int character, void *stream)
{
    EspFile *const file = (EspFile *)stream;

    if (character == ESP_FILE_EOF || file == EMBED_NULL || file->pushed != 0)
    {
        return ESP_FILE_EOF;
    }
    // Explicit cast takes the low byte of the int, as C11 sec 7.21.7.10 asks
    const embed_u8 byte = (embed_u8)character;

    file->pushed = (int)byte + 1;
    // Explicit cast narrows the flags, which have their bits below 0x100
    file->flags = (short)(file->flags & ~(int)ESP_FILE_END);
    return (int)byte;
}
PROTOCORE_ESP_C_NAME(protocore_esp_ungetc, "ungetc");

/** @brief _ungetc_r: ungetc with the state of a task. */
int protocore_esp_ungetc_state(struct _reent *state, int character, void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_ungetc_state(struct _reent *state, int character, void *stream)
{
    (void)state;
    return protocore_esp_ungetc(character, stream);
}
PROTOCORE_ESP_C_NAME(protocore_esp_ungetc_state, "_ungetc_r");

/**
 * @brief __submore: the C library asks it for more room when sscanf puts back more than three bytes.
 *
 * @return -1, the answer for no room. The scan then ends.
 */
int protocore_esp_scan_room(struct _reent *state, void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_scan_room(struct _reent *state, void *stream)
{
    (void)state;
    (void)stream;
    return ESP_FILE_EOF;
}
PROTOCORE_ESP_C_NAME(protocore_esp_scan_room, "__submore");

/** @brief fputc: writes one byte. The answer is the byte, or EOF. */
int protocore_esp_fputc(int character, void *stream) PROTOCORE_ESP_VENDOR_NAME("fputc");
int protocore_esp_fputc(int character, void *stream)
{
    // Explicit cast takes the low byte of the int, as C11 sec 7.21.7.3 asks
    const char byte = (char)(unsigned char)character;

    return (protocore_esp_stream_write(stream, &byte, 1u) == 1u) ? (int)(unsigned char)character : ESP_FILE_EOF;
}

/** @brief putc: writes one byte. The answer is the byte, or EOF. */
int protocore_esp_putc(int character, void *stream) PROTOCORE_ESP_VENDOR_NAME("putc");
int protocore_esp_putc(int character, void *stream)
{
    return protocore_esp_fputc(character, stream);
}

/** @brief putchar: writes one byte to the console. */
int protocore_esp_putchar(int character) PROTOCORE_ESP_VENDOR_NAME("putchar");
int protocore_esp_putchar(int character)
{
    return protocore_esp_fputc(character, EMBED_NULL);
}

/** @brief __swbuf_r: the write that the putc macro calls, because a stream has no room in its count. */
int protocore_esp_putc_state(struct _reent *state, int character, void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_putc_state(struct _reent *state, int character, void *stream)
{
    (void)state;
    ((EspFile *)stream)->writable = 0;
    return protocore_esp_fputc(character, stream);
}
PROTOCORE_ESP_C_NAME(protocore_esp_putc_state, "__swbuf_r");

/** @brief fputs: writes a text. The answer is 1, or EOF. */
int protocore_esp_fputs(const char *text, void *stream) PROTOCORE_ESP_VENDOR_NAME("fputs");
int protocore_esp_fputs(const char *text, void *stream)
{
    const embed_word size = EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = PROTOCORE_WORD_MAX);

    return (protocore_esp_stream_write(stream, text, size) == size) ? 1 : ESP_FILE_EOF;
}

/** @brief puts: writes a text and a line end to the console. */
int protocore_esp_puts(const char *text) PROTOCORE_ESP_VENDOR_NAME("puts");
int protocore_esp_puts(const char *text)
{
    (void)protocore_esp_fputs(text, EMBED_NULL);
    return (protocore_esp_putchar('\n') == ESP_FILE_EOF) ? ESP_FILE_EOF : 1;
}

/** @brief fflush: a stream has no buffer, and thus it has nothing to write. */
int protocore_esp_fflush(void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_fflush(void *stream)
{
    (void)stream;
    return 0;
}
PROTOCORE_ESP_C_NAME(protocore_esp_fflush, "fflush");

/** @brief fseeko: moves the position of a stream. */
int protocore_esp_fseeko(void *stream, off_t offset, int origin) PROTOCORE_ESP_VENDOR_NAME("fseeko");
int protocore_esp_fseeko(void *stream, off_t offset, int origin)
{
    EspFile *const file = (EspFile *)stream;

    if (file == EMBED_NULL)
    {
        return ESP_FILE_EOF;
    }
    // The byte that ungetc put back moves the position of the caller one byte back
    const off_t pushed = (origin == SEEK_CUR && file->pushed != 0) ? 1 : 0;

    if (esp_vfs_lseek(__getreent(), file->number, offset - pushed, origin) < 0)
    {
        return ESP_FILE_EOF;
    }
    file->pushed = 0;
    // Explicit cast narrows the flags, which have their bits below 0x100
    file->flags = (short)(file->flags & ~(int)ESP_FILE_END);
    return 0;
}

/** @brief fseek: moves the position of a stream. */
int protocore_esp_fseek(void *stream, long offset, int origin) PROTOCORE_ESP_VENDOR_NAME("fseek");
int protocore_esp_fseek(void *stream, long offset, int origin)
{
    return protocore_esp_fseeko(stream, offset, origin);
}

/** @brief ftello: the position of a stream, or -1. */
off_t protocore_esp_ftello(void *stream) PROTOCORE_ESP_VENDOR_NAME("ftello");
off_t protocore_esp_ftello(void *stream)
{
    EspFile *const file = (EspFile *)stream;

    if (file == EMBED_NULL)
    {
        return ESP_FILE_EOF;
    }
    const off_t position = esp_vfs_lseek(__getreent(), file->number, 0, SEEK_CUR);

    return (position > 0 && file->pushed != 0) ? (position - 1) : position;
}

/** @brief ftell: the position of a stream, or -1. */
long protocore_esp_ftell(void *stream) PROTOCORE_ESP_VENDOR_NAME("ftell");
long protocore_esp_ftell(void *stream)
{
    // Explicit cast keeps the position, because a file of the vendor has fewer than 2^31 bytes
    return (long)protocore_esp_ftello(stream);
}

/** @brief clearerr: removes the end mark and the fault mark of a stream. */
void protocore_esp_clearerr(void *stream) PROTOCORE_ESP_VENDOR_NAME("clearerr");
void protocore_esp_clearerr(void *stream)
{
    EspFile *const file = (EspFile *)stream;

    // Explicit cast narrows the flags, which have their bits below 0x100
    file->flags = (short)(file->flags & ~((int)ESP_FILE_END | (int)ESP_FILE_FAULT));
}

/** @brief rewind: moves a stream to its start, and removes its marks. */
void protocore_esp_rewind(void *stream) PROTOCORE_ESP_VENDOR_NAME("rewind");
void protocore_esp_rewind(void *stream)
{
    (void)protocore_esp_fseeko(stream, 0, SEEK_SET);
    protocore_esp_clearerr(stream);
}

/** @brief feof: 1 where a read found the end of the file. */
int protocore_esp_feof(void *stream) PROTOCORE_ESP_VENDOR_NAME("feof");
int protocore_esp_feof(void *stream)
{
    return ((((EspFile *)stream)->flags & (int)ESP_FILE_END) != 0) ? 1 : 0;
}

/** @brief ferror: 1 where a read or a write had a fault. */
int protocore_esp_ferror(void *stream) PROTOCORE_ESP_VENDOR_NAME("ferror");
int protocore_esp_ferror(void *stream)
{
    return ((((EspFile *)stream)->flags & (int)ESP_FILE_FAULT) != 0) ? 1 : 0;
}

/** @brief fileno: the descriptor of a stream. */
int protocore_esp_fileno(void *stream) PROTOCORE_ESP_VENDOR_NAME("fileno");
int protocore_esp_fileno(void *stream)
{
    return ((EspFile *)stream)->number;
}

/** @brief setvbuf: a stream takes no buffer, and the file system has its own. */
int protocore_esp_setvbuf(void *stream, char *buffer, int mode, embed_size size) PROTOCORE_ESP_VENDOR_NAME("setvbuf");
int protocore_esp_setvbuf(void *stream, char *buffer, int mode, embed_size size)
{
    (void)stream;
    (void)buffer;
    (void)mode;
    (void)size;
    return 0;
}

/** @brief setbuf: a stream takes no buffer. */
void protocore_esp_setbuf(void *stream, char *buffer) PROTOCORE_ESP_VENDOR_NAME("setbuf");
void protocore_esp_setbuf(void *stream, char *buffer)
{
    (void)stream;
    (void)buffer;
}

/** @brief __swsetup_r: the start code calls it for each stream of the console. No stream needs a buffer. */
int protocore_esp_stream_setup(struct _reent *state, void *stream) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_stream_setup(struct _reent *state, void *stream)
{
    (void)state;
    (void)stream;
    return 0;
}
PROTOCORE_ESP_C_NAME(protocore_esp_stream_setup, "__swsetup_r");

/** @brief perror: writes a text and the error number of the task to the console. */
void protocore_esp_perror(const char *text) PROTOCORE_ESP_VENDOR_NAME("perror");
void protocore_esp_perror(const char *text)
{
    const int error_number = __getreent()->_errno;

    printf("%s: error %d\n", (text == EMBED_NULL) ? "" : text, error_number);
}

#endif // PROTOCORE_VENDOR_ESP
