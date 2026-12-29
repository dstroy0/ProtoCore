# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# The build of the test programs with the address and undefined behavior sanitizers.
#
#   cmake -S test -B build/sanitize -G Ninja -DPROTOCORE_SANITIZE=ON
#
# MMgr reads whole words, and such a read can pass the end of an object inside its last word. Thus the address sanitizer
# stays out of MMgr. In its place, each other source calls the entries of test/support/mmgr_checked.c, which check each
# region and then call MMgr. The undefined behavior sanitizer is in each source.

option(PROTOCORE_SANITIZE "Build the test programs with the address and undefined behavior sanitizers" OFF)

# The thread sanitizer, for the test programs with threads. A program cannot have it beside the address sanitizer.
#
#   cmake -S test -B build/threads -G Ninja -DPROTOCORE_SANITIZE_THREADS=ON
option(PROTOCORE_SANITIZE_THREADS "Build the test programs with the thread sanitizer" OFF)
if(PROTOCORE_SANITIZE_THREADS)
  if(PROTOCORE_SANITIZE)
    message(FATAL_ERROR "PROTOCORE_SANITIZE_THREADS and PROTOCORE_SANITIZE need two builds")
  endif()
  # LTO makes a part of the code at the link. Thus the link has the option too.
  add_compile_options(-g1 -fno-omit-frame-pointer -fsanitize=thread)
  add_link_options(-fsanitize=thread)
endif()

# The harness of libFuzzer. It needs Clang, and it takes the sanitizers too. Build the target native_fuzz_messages alone,
# because libFuzzer has the main function.
#
#   cmake -S test -B build/fuzz -G Ninja -DCMAKE_C_COMPILER=clang -DPROTOCORE_FUZZ=ON
option(PROTOCORE_FUZZ "Build the test programs of test/env/fuzz as harnesses of libFuzzer" OFF)
if(PROTOCORE_FUZZ)
  if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "PROTOCORE_FUZZ needs Clang, which has libFuzzer")
  endif()
  set(PROTOCORE_SANITIZE ON)
  add_compile_definitions(PROTOCORE_FUZZ=1)
  add_compile_options(-fsanitize=fuzzer-no-link)
  add_link_options(-fsanitize=fuzzer)
endif()

# The entries of MMgr that test/support/mmgr_checked.c has.
set(PROTOCORE_CHECKED_ENTRIES
  mmgr_memor_cpy mmgr_memor_move_up mmgr_memor_cmp mmgr_memor_chr mmgr_memor_set
  mmgr_memor_run mmgr_memor_run_last
  mmgr_proxim_read mmgr_proxim_load16 mmgr_proxim_load32 mmgr_proxim_load64 mmgr_proxim_put16 mmgr_proxim_put32
  mmgr_proxim_put64 mmgr_proxim_load mmgr_proxim_put
  mmgr_rd_le mmgr_rd_be mmgr_wr_le mmgr_wr_be
  mmgr_cellul_len mmgr_cellul_copy mmgr_cellul_diff mmgr_cellul_span mmgr_cellul_span_not mmgr_cellul_chr
  mmgr_verba_put mmgr_verba_put_n)

if(PROTOCORE_SANITIZE)
  add_compile_options(-g1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
  # LTO makes a part of the checks at the link. Thus the link has each option too.
  add_link_options(-fsanitize=address,undefined -fno-sanitize-recover=all)
  foreach(_entry IN LISTS PROTOCORE_CHECKED_ENTRIES)
    add_compile_definitions(${_entry}=protocore_checked_${_entry})
  endforeach()
endif()

# Take the address sanitizer and the names of the checked entries out of MMgr. The link step of LTO gives its own
# sanitizers to each function. Thus MMgr takes no LTO in this build alone.
function(protocore_sanitize_mmgr target)
  if(NOT PROTOCORE_SANITIZE)
    return()
  endif()
  set(_options -fno-sanitize=address -fno-lto)
  foreach(_entry IN LISTS PROTOCORE_CHECKED_ENTRIES)
    list(APPEND _options -U${_entry})
  endforeach()
  target_compile_options(${target} PRIVATE ${_options})
endfunction()
