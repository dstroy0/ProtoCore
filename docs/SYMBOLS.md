# Symbols and naming

The name rules of ProtoCore. A tool can check each rule. The reasons are here, and thus you can apply the
rules to a case that the table does not cover.

## The language

**ProtoCore is C. The API and the implementation are both C11.**

The names are flat. There is one global namespace, with no overload of a function, no templates and no `enum class`.
The target list is xtensa, riscv, arm and **c2000**, and on those parts, engineers write and review the
code of control laws as C. A library that needs a C++ compiler cannot work where people need it most.

Each compiler in that list ships C11. Three of its features are very important:

| C11                                | what it buys                                                                                   |
| ---------------------------------- | ---------------------------------------------------------------------------------------------- |
| `_Static_assert`                   | a sizing or layout invariant fails at compile time, naming itself when it trips                |
| `<stdatomic.h>`, `_Atomic`         | the acquire/release ordering the SPSC rings and slot-state writes are built on (`mmgr/ring.h`) |
| anonymous struct and union members | a nested field is reached by its own name                                                      |

## The contract

| Thing                      | Form                                                  | Example                                               |
| -------------------------- | ----------------------------------------------------- | ----------------------------------------------------- |
| Function (API, primitive)  | `protocore_snake_case`, flat                          | `protocore_begin_ws`, `protocore_sha256_init`         |
| Type (struct, enum, union) | `StructName`, flat                                    | `HttpReq`, `AuthNs`, `TcpConn`, `ConnState`           |
| Struct member, local       | `snake_case`                                          | `rx_head`, `auth_id`                                  |
| Macro / compile-time flag  | `PROTOCORE_UPPER_SNAKE`, flat                         | `PROTOCORE_ENABLE_SSH`, `PROTOCORE_SHA256_DIGEST_LEN` |
| Sizing / capacity bound    | `PROTOCORE_MAX_*`, flat                               | `PROTOCORE_MAX_CONNS`, `PROTOCORE_MAX_HANDLERS`       |
| Enum member                | `PROTOCORE_UPPER_SNAKE`, keeps its descriptive prefix | `PROTOCORE_IP_V4`                                     |
| Include guard              | `PROTOCORE_<FILE>_H`, max 31                          | `PROTOCORE_SHA256_H`                                  |
| File and directory         | `snake_case`                                          | `src/crypto/mac/hmac_sha256/hmac_sha256.h`            |
| Test env / suite           | `native_<topic>` / `test_<topic>`                     | `native_ip`, `test_ip`                                |

No `namespace`, and no `using namespace`. The table is the rule, and the sections below give the reasons.

**The tree is in the middle of a rename.** No `pc_` identifier stays in `src/`, `include/` or
`test/core_setup/`. `check_symbols.py --check` still reports two groups as not converted. One is the
`PROTO_` macro prefix (`PROTO_TRUE`, `PROTO_FALSE`, `PROTO_ENUM_PACKED`, `PROTO_RAW`, `PROTO_ALIGN`,
`PROTO_RAW_WORD`, `PROTO_DBL_*`). The other is the macros with no prefix, such as `SSH_AUTH_TIMEOUT_MS`,
`RFC1951` and `H3_NO_ERROR`.

The library publishes `protocore_` / `PROTOCORE_`. `check_symbols.py` still checks the internal names,
and `tools/ci_tooling/check/symbols_baseline.json` counts the distance that stays. That count only goes
down. The table above is the destination, and the rename completes before 1.0.0.

**One prefix, two cases:** `protocore_` for each thing that you can call, and `PROTOCORE_` for each thing
that the preprocessor sees. A prefix of two letters does not own a token. `PROTOCORE_` is long enough and
specific enough to actually belong to this library. A type has no prefix, because the `StructName` case
already separates it from the tokens of each C library.

**Hard rule: no bare `MAX_` name.** `MAX_CONNS`, `MAX_ROUTES`, `MAX_HEADERS` and names of their kind are
among the identifiers that collide most in embedded C. The preprocessor has no scope to protect the names
of this library from those of a vendor SDK. Thus each capacity bound has `PROTOCORE_MAX_`, with no
exception.

**One exemption: `test/core_setup/`.** That is where the code talks to the vendor SDKs, and their headers
are full of names that these rules do not control. A vendor symbol occurs exactly as the vendor writes it
inside `test/core_setup/`, and nowhere else. Each thing that `test/core_setup/` _gives to other code_ still obeys
the table above. The exemption covers what a driver must use, and never what it publishes.

## 1. Prefixes, no namespaces

C has no namespace feature. A C caller tells names apart only by the name. Thus each public function must
be unique in the whole program by itself, and the prefix gives that. A prefix with gaps in it is not a
guarantee. Thus there is no split by layer: a function is `protocore_` if it is API or a primitive.

```c
typedef struct Sha256Ctx Sha256Ctx;

void protocore_sha256_init(Sha256Ctx *ctx);
void protocore_sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len);
void protocore_sha256_final(Sha256Ctx *ctx, uint8_t digest[PROTOCORE_SHA256_DIGEST_LEN]);
```

## 2. Macros are flat because they have to be

**Macros are `PROTOCORE_UPPER_SNAKE`, at global scope, always.** The preprocessor runs before the compiler
and knows nothing about scope. Thus no construct can contain a macro.

That gives errors that really confuse, because a macro changes a token that already has a scope:

```c
#define OUTPUT 1                      // e.g. from a vendor header

typedef enum { OUTPUT } TcpOp;        // error: expands to `{ 1 }`
```

The substitution occurs before the compiler sees a declaration, and thus nothing can protect a member.
That is why each `enum` member holds a descriptive prefix (section 3), and why `PROTOCORE_` on each macro
is important.

**Keep macro names under 31 characters.** C89 guarantees only the first 31 characters of an internal
identifier, and a macro name is one. The target list includes a toolchain where that limit is real, c2000.
There, two macros with the same first 31 characters are the same macro, and you get no warning.
`PROTOCORE_` uses ten of the 31, and that leaves 21.

**When a name does not fit, abbreviate whole words. Never cut a word short.** A cut last word looks like
a mistake, and the reader stops to find the real name. An abbreviation holds the word boundaries, and thus
the match to the specification stays. In `PROTOCORE_SSH_MSG_CH_WIN_ADJ`, `CH`=CHANNEL, `WIN`=WINDOW and
`ADJ`=ADJUST still give `SSH_MSG_CHANNEL_WINDOW_ADJUST` from RFC 4254.

A reviewer checks the constant against the RFC. The names that come from a document need this most:
protocol messages, each IANA cipher suite and the registers of a data sheet.

**To make a word shorter, keep each main consonant of the word, in order.** `HDR`, `MSG`, `CFG` and `PKT` all follow this
method. It also works for words with no usual short form: `ENOUGH` to `ENGH`, `INTERACTIVE` to `IACTV`,
`KEYBOARD` to `KBD`. Use the abbreviations that the library already uses when you can. A reader then
sees a small set of words: `MAX`, `LEN`, `BUF`, `REG`, `CMD`, `MSG`, `HDR`, `AUTH`, `REQ`, `ERR`.

**An abbreviation that a reader can read two ways is no better than a cut.** `INVALID` has an obvious
short form of five letters, which can also read as `in-value`. The test is not "can a reader decode this". The
test is "does each reader decode it the same way, with no stop". When a word has no short form that reads
only one way, use a different word that has one: `..._MSG_TYPE_ERR`.

[ROADMAP.md](ROADMAP.md) lists the macros that are over the limit, and they get new names before 1.0.0.

## 3. Enums are flat; the prefix is what scopes them

**Each `enum` is a `typedef enum` with a `StructName` type. Its members have a descriptive
`PROTOCORE_UPPER_SNAKE` prefix, always.**

```c
typedef enum
{
    PROTOCORE_IP_V4,
    PROTOCORE_IP_V6,
} IpFamily;

IpFamily fam = PROTOCORE_IP_V4;
```

C has no `enum class`. Each member goes into one global namespace at the moment of its declaration. Thus
the prefix is the only thing that stops a collision between two `enum` types. Also, each `enum` wants the
common words:
`FAILED`, `IDLE`, `STOP`, `START`, `DONE`, `PENDING`, `MISS`, `HIT`.

There are two more reasons why the prefix is mandatory, with no decision for each `enum`:

1. **Names are for people to recognize.** People read a member at a use site, in a log, a packet dump or a
   debugger. They read it there much more often than in its declaration. `PROTOCORE_IP_V4` describes itself when it
   is alone. `V4` does not.
2. **Some members cannot lose their prefix at all.** They would become identifiers that start with a
   digit, and that is not legal:

    | Member              | Bare form | Legal? |
    | ------------------- | --------- | ------ |
    | `HTTP_11`           | `11`      | no     |
    | `SMB2_DIALECT_0311` | `0311`    | no     |
    | `DEVICENET_GROUP_1` | `1`       | no     |

A rule that you cannot apply in the same way each time is not a rule.

## 4. Guards, files, and test targets

**Include guards are `PROTOCORE_<FILE>_H`**, made from the name of the file itself.
`src/crypto/hash/sha256/sha256.h` uses the guard `PROTOCORE_SHA256_H`.

A guard has the full library name, because it is the only macro that must be unique across the build of
_another person_. `PC_HTTP_PARSER_H` is a possible name for the guard of another library, but
`PROTOCORE_HTTP_PARSER_H` is not.

**Each header file name under `src/` is unique, and `check_symbols.py` enforces it.** Thus a guard that
comes from the file name cannot collide. The guard comes from the name of the file, and not from its path.
In a tree this deep, a guard from the path goes past the limit of 31 characters on three quarters of the
headers. The form from the file name has a median length of 20.

**When the form from the file name does not fit, omit a whole word. Never cut a word.**

| Header                                                                        | Guard                        | Length |
| ----------------------------------------------------------------------------- | ---------------------------- | ------ |
| `services/timing_position/gnss/ntrip_caster_listener/ntrip_caster_listener.h` | `PROTOCORE_NTRIP_LISTENER_H` | 26     |
| `server/core/provisioning_service/provisioning_service.h`                     | `PROTOCORE_PROVISIONING_H`   | 25     |
| `config/features/feature_dependency_en.h`                                     | `PROTOCORE_DEPENDENCY_EN_H`  | 25     |

`ntrip` tells that it is a caster, a `_service` header is a service, and a header in `config/features/` is
a feature header. `check_symbols.py` rejects each guard that is not the form from the file name or a listed
exception. It reports the problem, and it never makes up a short form. It checks that the **final** guard
is unique, because a cut can make a collision itself.

The code does not use `#pragma once`. It is not standard, and the target list is wide on purpose.

**Source files and directories are `snake_case`**. That matches the API that they give. It also
prevents a problem with the case of letters, where a repository made on Windows breaks on Linux.

**Under `src/`, `.c` and `.h` are the only extensions.** Here the language is part of the name. When a file
can have a namespace, half of what these rules decide is no longer a rule. `examples/` holds `.ino`. A
few test programs outside `test/core_setup/` hold `.cpp`: the rig firmware, `test/interop/h3` and
`test/reverse_engineering/`. This document does not control them.

**A second exception, `src/web_assets/`.** That directory holds the source documents that the firmware
serves, which you can change, and the Python that builds them. Thus it has `.html`, `.css`, `.js`,
`.json`, `.txt`, `.svg`, `.md` and `.py` files.

None of them is a translation unit. `wizard/build_assets.py` and `wizard/gen_theme_blobs.py` turn them into
`network_drivers/application/web_assets.{h,c}` and `binary_asset_blobs.{h,c}`, and these rules control
those files. Each `src/` checker filters on `{.c, .cc, .cpp, .h, .hpp, .ino}`, and the CMake and
PlatformIO source globs name `.c` and `.cpp`. Thus the directory has no effect on the build.

The rule for it is the rule of the input itself. An `em-dash` character in an HTML document gets to rule #7 of [SRCBANNED.md](SRCBANNED.md), through
the generated `.c`.

**Two exceptions, at the same boundary that section 1 draws.** A `test/core_setup/` adapter whose whole
task is to wrap a C++ vendor API holds `.cpp`. The extension selects the compiler, and C cannot name the
vendor type at all. There are three such files:

| File                                            | The C++ it wraps                                           |
| ----------------------------------------------- | ---------------------------------------------------------- |
| `test/core_setup/hal/esp/esp_mnt_fs.cpp`        | an Arduino `fs::FS`, turned into a `protocore_mnt_backend` |
| `test/core_setup/hal/esp/esp_nvs.cpp`           | an Arduino `Preferences` namespace, behind `nvs.h`         |
| `test/core_setup/physical/esp/physical_esp.cpp` | the Arduino `WiFi` and `ETH` objects, behind `physical.h`  |

It covers what a driver must use, and never what it publishes. `physical.h` gives the declaration of each name that
`physical_esp.cpp` defines, between `PROTOCORE_BEGIN_DECLS` and `PROTOCORE_END_DECLS`. Thus each caller
above the board layer is C that talks to C.

A `.cpp` file anywhere else under `src/`, or one that gives a C++ type to other code, is a violation, and
not an instance of this exception. The list is in this document because the next mechanical pass "fixes"
a rule with an exception that nobody recorded.

Markdown is the documented exception to `snake_case`. Documents use `UPPER_SNAKE`, also the register
references of each die under `test/core_setup/hal/esp/`.

**Each test environment and suite has no house prefix.** They are `native_<topic>` and `test_<topic>`. A
prefix prevents collisions in a shared global namespace. A test environment name lives only in
`platformio.ini`, and it has no such namespace to protect.

## 5. Enforcement

```sh
python -m tools.ci_tooling.check.check_symbols --check   # this document
python -m tools.ci_tooling.check.check_src_banned --all  # docs/SRCBANNED.md hard bans
python -m tools.ci_tooling.check.check_owned_context     # single-owner state rule
```

`check_symbols.py` decides only what a tool can decide. That is the prefix and the case, the macro scope
and length, and the include guard form. It is also the file name and extension, and that there is no
`namespace` / `using namespace`. A decision that needs judgment belongs to the review, and the review uses this
document. CI runs all three, and the baselines only go down.

## See also

- [SRCBANNED.md](SRCBANNED.md), the constructs that `src/` must not use
- [SRC_LAW.md](SRC_LAW.md), the rules for deterministic behavior and memory allocation
- [ARCHITECTURE.md](ARCHITECTURE.md), the OSI layers that the names live in
- [learn/](learn/), the introduction pages that start from zero
