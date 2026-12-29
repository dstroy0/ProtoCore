// ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file esp_runtime.c
 * @brief The runtime names of the C library and of the C++ library that the vendor objects and the Arduino core call.
 *
 * The descriptor calls and the clock go to the vendor function that takes the state of the task. The C++ allocations go
 * to the heap of the vendor.
 *
 * The image has no C++ exceptions. A fault that the C++ library reports with an exception stops the program with a
 * text. A sketch that throws an exception takes the exception code of the C++ library, which defines __cxa_rethrow too.
 * Thus the link of that sketch stops with a second definition.
 */

#include "protocore_config.h"

#if PROTOCORE_VENDOR_ESP

#include "ports/esp/esp_stdlib/esp_stdlib.h" // The sort, the digits and the floor.
#include "ports/esp/esp_vendor_name.h"       // The names of the C library and of the C++ library.

#include "esp_heap_caps.h"     // heap_caps_malloc, heap_caps_free
#include "esp_system.h"        // esp_system_abort
#include "esp_vfs.h"           // esp_vfs_open, esp_vfs_close, esp_vfs_read, esp_vfs_write and their group
#include "freertos/FreeRTOS.h" // struct _reent, __getreent

/** @brief The environment of the program: no variable. */
char **protocore_esp_environment PROTOCORE_ESP_VENDOR_DATA("environ");

/** @brief __errno: the error number of the task. */
int *protocore_esp_errno(void) PROTOCORE_ESP_VENDOR_NAME("__errno");
int *protocore_esp_errno(void)
{
    return &__getreent()->_errno;
}

// Gives back a chain of the big numbers that a float conversion of the C library made for a task.
static void runtime_numbers_free(struct _Bigint *first)
{
    struct _Bigint *number = first;

    while (number != EMBED_NULL)
    {
        struct _Bigint *const next = number->_next;

        heap_caps_free(number);
        number = next;
    }
}

/**
 * @brief _reclaim_reent: gives back the memory that the C library took for a task that ends.
 *
 * A sketch can call a function of the C library that takes such memory, as localtime and strtok do.
 */
void protocore_esp_state_end(struct _reent *state) PROTOCORE_ESP_VENDOR_NAME("_reclaim_reent");
void protocore_esp_state_end(struct _reent *state)
{
    if (state->_mp != EMBED_NULL)
    {
        if (state->_mp->_freelist != EMBED_NULL)
        {
            for (embed_word size_class = 0u; size_class < _Kmax; size_class++)
            {
                runtime_numbers_free(state->_mp->_freelist[size_class]);
            }
            heap_caps_free(state->_mp->_freelist);
        }
        runtime_numbers_free(state->_mp->_p5s);
        heap_caps_free(state->_mp->_result);
        heap_caps_free(state->_mp);
    }
    heap_caps_free(state->_emergency);
    heap_caps_free(state->_cvtbuf);
    heap_caps_free(state->_r48);
    heap_caps_free(state->_localtime_buf);
    heap_caps_free(state->_asctime_buf);
    heap_caps_free(state->_signal_buf);
    heap_caps_free(state->_misc);
    // Explicit cast drops the function type of the table, which the heap does not know
    heap_caps_free((void *)state->_sig_func);
}

// The descriptor calls. The vendor defines each one with the state of the task as its first argument.

extern int esp_runtime_fcntl(struct _reent *state, int file, int command, int argument) __asm__("_fcntl_r");
extern int esp_runtime_clock(struct _reent *state, struct timeval *now, void *zone) __asm__("_gettimeofday_r");

/** @brief open: opens a file of the virtual file system. */
int protocore_esp_open(const char *path, int flags, int rights) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_open(const char *path, int flags, int rights)
{
    return esp_vfs_open(__getreent(), path, flags, rights);
}
PROTOCORE_ESP_C_NAME(protocore_esp_open, "open");

/** @brief close: closes a descriptor. */
int protocore_esp_close(int file) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_close(int file)
{
    return esp_vfs_close(__getreent(), file);
}
PROTOCORE_ESP_C_NAME(protocore_esp_close, "close");

/** @brief read: reads from a descriptor. */
int protocore_esp_read(int file, void *bytes, embed_size size) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_read(int file, void *bytes, embed_size size)
{
    return esp_vfs_read(__getreent(), file, bytes, size);
}
PROTOCORE_ESP_C_NAME(protocore_esp_read, "read");

/** @brief write: writes to a descriptor. */
int protocore_esp_write(int file, const void *bytes, embed_size size) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_write(int file, const void *bytes, embed_size size)
{
    return esp_vfs_write(__getreent(), file, bytes, size);
}
PROTOCORE_ESP_C_NAME(protocore_esp_write, "write");

/** @brief lseek: moves the position of a descriptor. */
off_t protocore_esp_lseek(int file, off_t offset, int origin) PROTOCORE_ESP_VENDOR_NAME("lseek");
off_t protocore_esp_lseek(int file, off_t offset, int origin)
{
    return esp_vfs_lseek(__getreent(), file, offset, origin);
}

/** @brief fcntl: reads or sets the flags of a descriptor. */
int protocore_esp_fcntl(int file, int command, int argument) PROTOCORE_ESP_VENDOR_NAME("fcntl");
int protocore_esp_fcntl(int file, int command, int argument)
{
    return esp_runtime_fcntl(__getreent(), file, command, argument);
}

/** @brief stat: the facts of a file by its path. */
int protocore_esp_stat(const char *path, struct stat *facts) PROTOCORE_ESP_VENDOR_NAME("stat");
int protocore_esp_stat(const char *path, struct stat *facts)
{
    return esp_vfs_stat(__getreent(), path, facts);
}

/** @brief unlink: removes a file. */
int protocore_esp_unlink(const char *path) PROTOCORE_ESP_VENDOR_NAME("unlink");
int protocore_esp_unlink(const char *path)
{
    return esp_vfs_unlink(__getreent(), path);
}

/** @brief remove: removes a file. */
int protocore_esp_remove(const char *path) PROTOCORE_ESP_VENDOR_NAME("remove");
int protocore_esp_remove(const char *path)
{
    return protocore_esp_unlink(path);
}

/** @brief rename: gives a file another path. */
int protocore_esp_rename(const char *old_path, const char *new_path) PROTOCORE_ESP_VENDOR_NAME("rename");
int protocore_esp_rename(const char *old_path, const char *new_path)
{
    return esp_vfs_rename(__getreent(), old_path, new_path);
}

/** @brief gettimeofday: the time of the vendor clock. */
int protocore_esp_gettimeofday(struct timeval *now, void *zone) PROTOCORE_ESP_VENDOR_NAME("gettimeofday");
int protocore_esp_gettimeofday(struct timeval *now, void *zone)
{
    return esp_runtime_clock(__getreent(), now, zone);
}

/** @brief time: the seconds of the vendor clock. */
time_t protocore_esp_time(time_t *seconds) PROTOCORE_ESP_VENDOR_NAME("time");
time_t protocore_esp_time(time_t *seconds)
{
    struct timeval now = {0};

    (void)esp_runtime_clock(__getreent(), &now, EMBED_NULL);
    if (seconds != EMBED_NULL)
    {
        *seconds = now.tv_sec;
    }
    return now.tv_sec;
}

/** @brief The functions that run before main. The linker files of the vendor give the bounds of the two arrays. */
typedef void (*EspConstructor)(void);
extern EspConstructor const esp_runtime_first_start[] __asm__("__preinit_array_start") __attribute__((weak));
extern EspConstructor const esp_runtime_first_end[] __asm__("__preinit_array_end") __attribute__((weak));
extern EspConstructor const esp_runtime_constructors_start[] __asm__("__init_array_start") __attribute__((weak));
extern EspConstructor const esp_runtime_constructors_end[] __asm__("__init_array_end") __attribute__((weak));

/** @brief __libc_init_array: runs the constructors of the image. The start code of ESP-IDF 6 calls it. */
void protocore_esp_constructors_run(void) PROTOCORE_ESP_VENDOR_NAME("__libc_init_array");
void protocore_esp_constructors_run(void)
{
    for (const EspConstructor *entry = esp_runtime_first_start; entry < esp_runtime_first_end; entry++)
    {
        (*entry)();
    }
    for (const EspConstructor *entry = esp_runtime_constructors_start; entry < esp_runtime_constructors_end; entry++)
    {
        (*entry)();
    }
}

/**
 * @brief mbedtls_psa_crypto_init_include_impl: an empty function with the name that the link flags of ESP-IDF 6 force.
 *
 * The flag is -u mbedtls_psa_crypto_init_include_impl. The object of the vendor with this name starts mbedTLS before
 * main. This definition satisfies the flag, and that object stays out.
 */
void protocore_esp_psa_anchor(void) PROTOCORE_ESP_VENDOR_NAME("mbedtls_psa_crypto_init_include_impl");
void protocore_esp_psa_anchor(void)
{
}

/** @brief __cxa_atexit: takes the destructor of a global object. A program of a die never ends, and runs none. */
int protocore_esp_cxa_atexit(void *function, void *argument, void *library) PROTOCORE_ESP_VENDOR_NAME("__cxa_atexit");
int protocore_esp_cxa_atexit(void *function, void *argument, void *library)
{
    (void)function;
    (void)argument;
    (void)library;
    return 0;
}

// The C++ allocations. A name with nothrow answers EMBED_NULL for no memory, and each other name stops the program.

/** @brief std::nothrow. */
const char protocore_esp_nothrow PROTOCORE_ESP_VENDOR_DATA("_ZSt7nothrow") = 0;

// The handler that std::set_new_handler took last.
static void (*s_new_handler)(void);

/** @brief std::set_new_handler. */
void (*protocore_esp_new_handler_set(void (*handler)(void)))(void)
    PROTOCORE_ESP_VENDOR_NAME("_ZSt15set_new_handlerPFvvE");
void (*protocore_esp_new_handler_set(void (*handler)(void)))(void)
{
    void (*const previous)(void) = s_new_handler;

    s_new_handler = handler;
    return previous;
}

/** @brief std::get_new_handler. */
void (*protocore_esp_new_handler_get(void))(void) PROTOCORE_ESP_VENDOR_NAME("_ZSt15get_new_handlerv");
void (*protocore_esp_new_handler_get(void))(void)
{
    return s_new_handler;
}

// Takes a block, and calls the handler of the program for as long as there is none and a handler exists.
static void *runtime_block(embed_word size)
{
    // The C++ standard asks for an address for a size of 0 too
    const embed_word asked = (size == 0u) ? 1u : size;
    void *block = heap_caps_malloc(asked, MALLOC_CAP_DEFAULT);

    while (block == EMBED_NULL && s_new_handler != EMBED_NULL)
    {
        s_new_handler();
        block = heap_caps_malloc(asked, MALLOC_CAP_DEFAULT);
    }
    return block;
}

/** @brief operator new. */
void *protocore_esp_new(embed_size size) PROTOCORE_ESP_VENDOR_NAME("_Znwj");
void *protocore_esp_new(embed_size size)
{
    void *const block = runtime_block(size);

    if (block == EMBED_NULL)
    {
        esp_system_abort("operator new found no memory");
    }
    return block;
}

/** @brief operator new[]. */
void *protocore_esp_new_array(embed_size size) PROTOCORE_ESP_VENDOR_NAME("_Znaj");
void *protocore_esp_new_array(embed_size size)
{
    return protocore_esp_new(size);
}

/** @brief operator new with nothrow. */
void *protocore_esp_new_or_null(embed_size size, const void *tag) PROTOCORE_ESP_VENDOR_NAME("_ZnwjRKSt9nothrow_t");
void *protocore_esp_new_or_null(embed_size size, const void *tag)
{
    (void)tag;
    return runtime_block(size);
}

/** @brief operator new[] with nothrow. */
void *protocore_esp_new_array_or_null(embed_size size, const void *tag)
    PROTOCORE_ESP_VENDOR_NAME("_ZnajRKSt9nothrow_t");
void *protocore_esp_new_array_or_null(embed_size size, const void *tag)
{
    (void)tag;
    return runtime_block(size);
}

/** @brief operator delete. */
void protocore_esp_delete(void *block) PROTOCORE_ESP_VENDOR_NAME("_ZdlPv");
void protocore_esp_delete(void *block)
{
    heap_caps_free(block);
}

/** @brief operator delete[]. */
void protocore_esp_delete_array(void *block) PROTOCORE_ESP_VENDOR_NAME("_ZdaPv");
void protocore_esp_delete_array(void *block)
{
    heap_caps_free(block);
}

/** @brief operator delete with the size of the block. */
void protocore_esp_delete_sized(void *block, embed_size size) PROTOCORE_ESP_VENDOR_NAME("_ZdlPvj");
void protocore_esp_delete_sized(void *block, embed_size size)
{
    (void)size;
    heap_caps_free(block);
}

/** @brief operator delete[] with the size of the block. */
void protocore_esp_delete_array_sized(void *block, embed_size size) PROTOCORE_ESP_VENDOR_NAME("_ZdaPvj");
void protocore_esp_delete_array_sized(void *block, embed_size size)
{
    (void)size;
    heap_caps_free(block);
}

/** @brief operator delete with nothrow. */
void protocore_esp_delete_nothrow(void *block, const void *tag) PROTOCORE_ESP_VENDOR_NAME("_ZdlPvRKSt9nothrow_t");
void protocore_esp_delete_nothrow(void *block, const void *tag)
{
    (void)tag;
    heap_caps_free(block);
}

/** @brief operator delete[] with nothrow. */
void protocore_esp_delete_array_nothrow(void *block, const void *tag) PROTOCORE_ESP_VENDOR_NAME("_ZdaPvRKSt9nothrow_t");
void protocore_esp_delete_array_nothrow(void *block, const void *tag)
{
    (void)tag;
    heap_caps_free(block);
}

/**
 * @brief std::_Sp_make_shared_tag::_S_eq: a shared pointer asks if a type is the tag of std::make_shared.
 *
 * @return EMBED_FALSE. The image has no type information, and the pointer then finds its block without it.
 */
embed_bool protocore_esp_shared_tag(const void *type)
    PROTOCORE_ESP_VENDOR_NAME("_ZNSt19_Sp_make_shared_tag5_S_eqERKSt9type_info");
embed_bool protocore_esp_shared_tag(const void *type)
{
    (void)type;
    return EMBED_FALSE;
}

/** @brief qsort. The heap of the vendor sorts its memory regions with it at the start. */
void protocore_esp_qsort(void *base, embed_size count, embed_size size, EspOrder order) PROTOCORE_ESP_LINKER_NAME;
void protocore_esp_qsort(void *base, embed_size count, embed_size size, EspOrder order)
{
    protocore_esp_sort(base, count, size, order);
}
PROTOCORE_ESP_C_NAME(protocore_esp_qsort, "qsort");

/** @brief itoa: the text of @p value. A minus sign is in base 10 alone, as in the C library of the vendor. */
char *protocore_esp_itoa(int value, char *out, int base) PROTOCORE_ESP_LINKER_NAME;
char *protocore_esp_itoa(int value, char *out, int base)
{
    const embed_bool negative = (embed_bool)(base == 10 && value < 0);
    // Explicit cast gives the 32 bits of the number, and the subtraction gives its magnitude
    const embed_u32 bits = (embed_u32)value;

    return protocore_esp_digits(negative ? 0u - bits : bits, negative, out, base);
}
PROTOCORE_ESP_C_NAME(protocore_esp_itoa, "itoa");

/** @brief utoa: the text of @p value. */
char *protocore_esp_utoa(unsigned int value, char *out, int base) PROTOCORE_ESP_LINKER_NAME;
char *protocore_esp_utoa(unsigned int value, char *out, int base)
{
    return protocore_esp_digits(value, EMBED_FALSE, out, base);
}
PROTOCORE_ESP_C_NAME(protocore_esp_utoa, "utoa");

/** @brief div: the quotient and the remainder. */
div_t protocore_esp_div(int number, int divisor) PROTOCORE_ESP_LINKER_NAME;
div_t protocore_esp_div(int number, int divisor)
{
    const div_t result = {.quot = number / divisor, .rem = number % divisor};

    return result;
}
PROTOCORE_ESP_C_NAME(protocore_esp_div, "div");

/** @brief abs: the magnitude of @p value. */
int protocore_esp_abs(int value) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_abs(int value)
{
    return value < 0 ? -value : value;
}
PROTOCORE_ESP_C_NAME(protocore_esp_abs, "abs");

/** @brief labs: the magnitude of @p value. */
long protocore_esp_labs(long value) PROTOCORE_ESP_LINKER_NAME;
long protocore_esp_labs(long value)
{
    return value < 0 ? -value : value;
}
PROTOCORE_ESP_C_NAME(protocore_esp_labs, "labs");

/** @brief isspace: 1 for white space, else 0. */
int protocore_esp_isspace(int value) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_isspace(int value)
{
    return protocore_esp_is_space(value) ? 1 : 0;
}
PROTOCORE_ESP_C_NAME(protocore_esp_isspace, "isspace");

/** @brief tolower: the small letter of a large ASCII letter. */
int protocore_esp_tolower(int value) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_tolower(int value)
{
    return protocore_esp_to_lower(value);
}
PROTOCORE_ESP_C_NAME(protocore_esp_tolower, "tolower");

/** @brief toupper: the large letter of a small ASCII letter. */
int protocore_esp_toupper(int value) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_toupper(int value)
{
    return protocore_esp_to_upper(value);
}
PROTOCORE_ESP_C_NAME(protocore_esp_toupper, "toupper");

/** @brief atoi: the decimal number at the start of @p text. */
int protocore_esp_atoi(const char *text) PROTOCORE_ESP_LINKER_NAME;
int protocore_esp_atoi(const char *text)
{
    return protocore_esp_number(text);
}
PROTOCORE_ESP_C_NAME(protocore_esp_atoi, "atoi");

/** @brief atol: the decimal number at the start of @p text. */
long protocore_esp_atol(const char *text) PROTOCORE_ESP_LINKER_NAME;
long protocore_esp_atol(const char *text)
{
    return protocore_esp_number(text);
}
PROTOCORE_ESP_C_NAME(protocore_esp_atol, "atol");

/** @brief floor. The radio library of the ESP32-C6 calls it. */
double protocore_esp_floor_name(double value) PROTOCORE_ESP_VENDOR_NAME("floor");
double protocore_esp_floor_name(double value)
{
    return protocore_esp_floor(value);
}

/**
 * @brief Defines a name that the C++ library reports a fault through. It stops the program with a text.
 *
 * @param name_   the last part of the C name of the function
 * @param symbol_ the name that the objects call
 * @param reason_ the text
 */
#define ESP_RUNTIME_FAULT(name_, symbol_, reason_)                                                                     \
    void protocore_esp_fault_##name_(void) PROTOCORE_ESP_VENDOR_NAME(symbol_);                                         \
    void protocore_esp_fault_##name_(void)                                                                             \
    {                                                                                                                  \
        esp_system_abort(reason_);                                                                                     \
    }

ESP_RUNTIME_FAULT(personality, "__gxx_personality_v0", "a C++ exception")
ESP_RUNTIME_FAULT(catch_begin, "__cxa_begin_catch", "a C++ exception")
ESP_RUNTIME_FAULT(catch_end, "__cxa_end_catch", "a C++ exception")
ESP_RUNTIME_FAULT(rethrow, "__cxa_rethrow", "a C++ exception")
ESP_RUNTIME_FAULT(terminate, "_ZSt9terminatev", "std::terminate")
ESP_RUNTIME_FAULT(pure_virtual, "__cxa_pure_virtual", "a call of a pure virtual function")
ESP_RUNTIME_FAULT(deleted_virtual, "__cxa_deleted_virtual", "a call of a deleted virtual function")
ESP_RUNTIME_FAULT(array_length, "__cxa_throw_bad_array_new_length", "operator new got a bad array length")
ESP_RUNTIME_FAULT(bad_array_length, "_ZSt28__throw_bad_array_new_lengthv", "operator new got a bad array length")
ESP_RUNTIME_FAULT(bad_alloc, "_ZSt17__throw_bad_allocv", "std::bad_alloc")
ESP_RUNTIME_FAULT(bad_cast, "_ZSt16__throw_bad_castv", "std::bad_cast")
ESP_RUNTIME_FAULT(bad_typeid, "_ZSt18__throw_bad_typeidv", "std::bad_typeid")
ESP_RUNTIME_FAULT(bad_exception, "_ZSt21__throw_bad_exceptionv", "std::bad_exception")
ESP_RUNTIME_FAULT(bad_function, "_ZSt25__throw_bad_function_callv", "a call of an empty std::function")
ESP_RUNTIME_FAULT(logic, "_ZSt19__throw_logic_errorPKc", "std::logic_error")
ESP_RUNTIME_FAULT(domain, "_ZSt20__throw_domain_errorPKc", "std::domain_error")
ESP_RUNTIME_FAULT(argument, "_ZSt24__throw_invalid_argumentPKc", "std::invalid_argument")
ESP_RUNTIME_FAULT(length, "_ZSt20__throw_length_errorPKc", "std::length_error")
ESP_RUNTIME_FAULT(out_of_range, "_ZSt20__throw_out_of_rangePKc", "std::out_of_range")
ESP_RUNTIME_FAULT(out_of_range_format, "_ZSt24__throw_out_of_range_fmtPKcz", "std::out_of_range")
ESP_RUNTIME_FAULT(runtime, "_ZSt21__throw_runtime_errorPKc", "std::runtime_error")
ESP_RUNTIME_FAULT(range, "_ZSt19__throw_range_errorPKc", "std::range_error")
ESP_RUNTIME_FAULT(overflow, "_ZSt22__throw_overflow_errorPKc", "std::overflow_error")
ESP_RUNTIME_FAULT(underflow, "_ZSt23__throw_underflow_errorPKc", "std::underflow_error")
ESP_RUNTIME_FAULT(system, "_ZSt20__throw_system_errori", "std::system_error")

#endif // PROTOCORE_VENDOR_ESP
