# pimpl_bench - the cost of an opaque access function across translation units, and what makes it free

The transport holds its slot state behind an incomplete type. Thus one translation unit defines the ring
access functions, and other units call them. That costs nothing only if the compiler can still inline
them. This harness shows when it can.

Run it:

    bash tools/dev_env/pimpl_bench/sweep.sh

## What it builds

| file                            | role                                                                                        |
| ------------------------------- | ------------------------------------------------------------------------------------------- |
| `pub.h` / `use_pub.c`           | CONTROL: the fully public struct with `static inline` access functions                      |
| `opq.h` / `opq.c` / `use_opq.c` | TREATMENT: incomplete type, slot index handle, bodies of the access functions in another TU |
| `main.c`                        | drives both, thus the compiler removes neither as dead code, and checks that they agree     |
| `pad.c`                         | if a power of two for `sizeof(Internal)` changes the `&s_internal[slot]` index math         |

`hot_opq` / `hot_pub` are `__attribute__((noinline))`, and that is the design. Without it, LTO puts them
into `main`, and the disassembly is empty. An empty function then reads as "zero calls", whether the
compiler makes the access functions inline or not.

`sweep.sh` matches symbols by PREFIX, for a reason of the same class. The LTO of GCC makes local symbols
private, and gives them names such as `hot_opq.lto_priv.0`.

## Results, gcc 13.2 / gcc 16.1 / clang 22, x86-64

Calls to the access functions that stay in the hot loop of the caller:

| build                                        | opaque                                    | verdict       |
| -------------------------------------------- | ----------------------------------------- | ------------- |
| `-O0` `-O1` `-O2` `-O3` `-Os` `-Oz`, no LTO  | **2** at every level, all three compilers | never inlined |
| `-flto -O1`+ (gcc)                           | 0                                         | inlined       |
| `-flto -O2`+ (clang; still 2 at `-O1 -flto`) | 0                                         | inlined       |

The optimization level alone never does it. Without LTO, the bodies of the access functions are already machine code at
link time, and there is nothing left to inline. That is why the native base section of `test/harness.py`
requires `-flto`.

The `#pragma GCC optimize` of `crypto_opt.h` is NOT a replacement. It sets the level for the functions
that one TU defines. It cannot make the call site of another TU inline.

The instruction counts in the hot loop with LTO on show that the abstraction costs nothing, and sometimes
costs less:

| build              | opaque | public+inline |
| ------------------ | ------ | ------------- |
| gcc 13 `-Os -flto` | 22     | 22            |
| clang `-Os -flto`  | 24     | 40            |

## The index math

`&s_internal[slot]` is a multiply by `sizeof(Internal)`, unless the size is a power of two.

| `sizeof`                      | `-Os`      | `-O2`       |
| ----------------------------- | ---------- | ----------- |
| 32 (natural, no explicit pad) | `shl`      | `shl`       |
| 40                            | **`imul`** | `lea`+`shl` |
| 64 (explicitly padded)        | `shl`      | `shl`       |

Two results follow. A realistic field set (`id`, two `_Atomic size_t`, a `Storage *`) is already 32
bytes, from the alignment padding alone. Thus an explicit pad is usually not necessary, but assert the size
with `sizeof`, and do not count by hand.

The multiply occurs only at `-Os`. That is exactly the level that the Arduino framework adds after the
`build_flags` of each environment.

## Unity and LTO

The native base section of `test/harness.py` also sets `lib_archive = no`. Unity must compile from source
with the flags of the project. A `.a` built with no LTO IR cannot satisfy an LTO link, and the plugin drops
`UnityAssertEqualNumber` / `UnityFail`. Then each test suite fails to link.

When the link uses the objects directly, this failure does not occur. That also prevents a MinGW
`.weak.<name>.<anchor>` COMDAT collision in `native_transport`, `native_tcp` and `native_workers_stack`.
