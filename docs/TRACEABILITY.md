# The traceability matrix

**Purpose:** State which code obeys each rule of an RFC, and which test shows it.
**Scope:** `src/`, `test/unit`, `test/env`, and each document that `src/` names.

The matrix goes in two directions. Each rule of a document goes to its code and to its test. Each test goes back to the
rule that it is for, or it is in a list of the tests that name no rule.

The tools are those of idemIP, in `deps/idemIP/tools/dev_env`. The files in `tools/ci_tooling/trace` set them for this
tree. idemIP has a matrix of its own for TCP, IP and the cryptography.

## A clause

A clause is one rule of a document. Its name does not depend on the code.

| Name                     | What it is                                                    |
| ------------------------ | ------------------------------------------------------------- |
| `RFC6455-5.1-MUST-2`     | The second MUST, SHALL or REQUIRED of section 5.1 of RFC 6455 |
| `RFC9110-8.6-SHOULD-1`   | The first SHOULD or RECOMMENDED of section 8.6 of RFC 9110    |
| `FIPS180-4-6.2.2-STEP-3` | Step 3 of the algorithm in section 6.2.2 of FIPS 180-4        |

A sentence with two of these words is two rules, and each one has its name.

## A link

A comment is the link, and there is no second list of links. The comment is on the code or on the test. It names the
document and quotes the words of the rule, with the MUST or the SHOULD in them:

```c
// RFC 8446 sec 4.1.2: legacy_version "MUST be set to 0x0303".
```

The name of a document or of a section makes no link, because it does not say which rule of the section the code obeys.

## The gates

| Command                                           | It fails for                                                                         |
| ------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `python -m tools.ci_tooling.trace.quotes`         | A quotation with words that its document does not have                               |
| `python -m tools.ci_tooling.trace.matrix --check` | A new clause with no code or no test, a new test with no clause, and a wrong section |
| `python -m tools.ci_tooling.trace.matrix --prove` | A fault that the gate does not name. It puts each fault into the tree in memory      |

`--check` also fails when a linked function changes and its test does not. Change the test, or read the function against
its rule and accept it by name:

```
python -m tools.ci_tooling.trace.matrix --review src/network_drivers/session/session.c:conn_end
```

## The register

`tools/ci_tooling/trace/register.txt` has each decision, and each clause that is open. A person writes the decisions.
`--write` writes the lists.

| Part                      | What it has                                                        |
| ------------------------- | ------------------------------------------------------------------ |
| `[document]`, `[section]` | What is out of scope, with the reason                              |
| `[caller]`                | A rule that the application must obey, with the entry that it uses |
| `[not-applicable]`        | A rule whose condition is always false here, with the reason       |
| `[deviation]`             | A rule that the library does not obey, with the reason             |
| `[review]`                | The hash of each linked function, and the hash of its tests        |
| `[open]`                  | A clause with no link to code or no link to a test                 |
| `[loose]`                 | A test that names no clause                                        |

An open clause does not say that the code is wrong. It says that no comment has the rule for its code or for its test. A
list gets shorter as the comments get their quotations. It gets longer only with a change of the register, which a
reader of the commit sees.

`python -m tools.ci_tooling.trace.matrix` shows the count of each document.
`python -m tools.ci_tooling.trace.matrix --open 6455` shows each open clause of one document, with its text.

## From the source to the machine code

The matrix shows that the source obeys a rule. The program is what a compiler made of that source. Thus
`tools/ci_tooling/trace/machine.py` compares the two. CI runs it with GCC, GCC 14 and Clang.

| Part             | What it compares                                                                                                             |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `objects`        | Clang makes the IR of each source, and an object from the IR. Each function must have the instructions of the direct compile |
| `objects`        | Each instruction of each compiler must go back to a line of the source                                                       |
| `objects`        | Each rule with code must have instructions in each build                                                                     |
| `behavior`       | Each test program must print the same text in the build of GCC and in the build of Clang                                     |
| `prove`          | It puts a defect of each kind into a copy of a source. A part must name each one                                             |
| `prove-behavior` | It makes one test fail in the build of Clang alone. `behavior` must name it                                                  |

The CI run has the artifact `clauses-in-machine-code`. It has one file for each function with a rule: the words of the rule, the IR,
and the instructions of each compiler.

## What the matrix does not show

- A link says that the code and the test name the rule. A person must judge that the test is sufficient for it.
- A standard that is no RFC and no NIST document has no clause here. The tree does not have the text of OPC UA, Modbus or
  IEEE 802.11.
- A document with no text in the tree is under `[document]`, with that reason.
- The machine code here is of a 64-bit host. The machine code of the ESP32 boards has no such comparison yet.
- The images of the boards have optimization at the link. The objects that `objects` compares do not have it.
- The job `Faults` makes each linked function empty. The list `[insensitive]` of the register has each rule whose tests do not find that.
