# Verification

**Purpose:** State what is proven about the library, by which check, and what is open.
**Scope:** The sources of `src/`, the tests of `test/`, and the tools that check them.

No one certified this library. Each row names the command or the CI job that gives the evidence.

## The code

| Question                                        | Evidence                                                                                   | State   |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------ | ------- |
| Does the code obey each rule of its documents   | [The traceability matrix](TRACEABILITY.md), from each rule to its code and its test        | in work |
| Does each test have a rule                      | The same matrix, from each test back to its rule                                           | in work |
| Is a quotation of a document right              | `python -m tools.ci_tooling.trace.quotes`                                                  | done    |
| Is the program the one that the source says     | The job `IR and machine code`: the source, its IR, and the instructions of three compilers | done    |
| Do two compilers make programs that do the same | The job `behavior`, each night, over each test program                                     | done    |
| Does the program need a C library               | `python -m tools.ci_tooling.check.check_libc`, on each image and each host object          | done    |

## The time

| Question                                 | Evidence                                                                                                     | State   |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ------- |
| What bounds each loop                    | [Worst-case execution time](wcet.md): a macro of the source, a length of the caller, or a line with a reason | in work |
| What is the worst case of each entry     | [wcet.tsv](wcet.tsv): a formula for each entry, from its machine code                                        | in work |
| Does each loop stay below its ceiling    | `turns.py` counts the turns of each loop while the tests run, each night                                     | in work |
| Does each wait end                       | Each wait has a limit on the one monotonic clock. [wcet.md](wcet.md) lists the waits                         | in work |
| How long does an entry take on a machine | [The measured time](wcet.md) of each entry that a test calls, by the monotonic clock                         | in work |

## The tools

A check that cannot fail proves nothing. Thus each tool shows that it finds a defect that somebody put in.

| Tool                    | Its proof                                                                                                           |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------- |
| The matrix              | `matrix --prove` takes the code, the test and the rule away one after the other, and the gate must name each        |
| The IR and machine code | `machine prove` puts an object that its IR does not give, and an instruction with no source, into a copy            |
| The behavior            | `machine prove-behavior` makes one test fail in the build of one compiler                                           |
| The worst case          | `wcet --prove` compiles functions whose formula a person can count, a loop with no limit, and one that calls itself |
| The ceilings            | `turns --prove` makes one ceiling too small, and a test must stop at it                                             |
| The measured time       | `test_measure.py` measures a program that sleeps for a known time                                                   |
| The time on a board     | `test_board.py` reads the lines of a board that stops in one bench, and it must name that bench                     |
| The C library           | `tools/ci_tooling/check/test_check_libc.py` gives it an image with one member of the library                        |

## What is open

- The rules on the list `[open]` of the matrix, and the entries on the list `[open]` of the worst case.
- The machine code of the boards. The checks of the IR and of the worst case read the code of a 64-bit host.
- A test that enters a linked function can test nothing of it. No check makes each linked function empty yet.
