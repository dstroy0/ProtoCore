# Verification

**Purpose:** State what is proven about the library, by which check, and what is open.
**Scope:** The sources of `src/`, the tests of `test/`, and the tools that check them.

No one certified this library. The page has the questions that a certification laboratory asks, and the evidence that CI
makes for each one. The documents DO-178C, DO-330, ISO 26262 and IEC 61508 are not free. Thus the objectives are here in
other words, from the published guides at the end.

A row with `done` has a check that fails CI on each push. A row with `in work` has a check too, and a list of what is open.

## The code

The numbers in brackets are the objectives of DO-178C Tables A-5 to A-7.

| Question                                                     | Evidence                                                                                                                                                   | State   |
| ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| Does each rule of a document have code and a test (A-7 3, 4) | [The traceability matrix](TRACEABILITY.md), from each rule to its code and its test, and back                                                              | in work |
| Does each test show something (A-7 1, 2)                     | The job `Faults` makes each linked function empty in turn, and a linked test must fail                                                                     | done    |
| Do the tests take each line and each branch (A-7 6, 7)       | `cov_gate.py` fails for a file that loses a line or a branch, and for a new file with one that no test takes. No mark takes code out of the count          | in work |
| Does each condition show its own effect (A-7 5)              | GCC measures the conditions of each decision, and `cov_gate.py` fails for a file that loses one                                                            | in work |
| Does each instruction have a source (A-7 9)                  | The job `IR and machine code`: the source, its IR, and the instructions of three compilers                                                                 | done    |
| Do two compilers make programs that do the same              | The job `behavior` compares the text of each test program of GCC and of Clang                                                                              | done    |
| Do the tests pass on a processor of 32 bits                  | The workflow `32-bit tests` builds and runs each test program with 32 bits                                                                                 | done    |
| Does the program read or write past its memory (A-6 2, 4)    | The workflow `Sanitizers` runs each test program with the address and the undefined behavior sanitizer of GCC                                              | done    |
| Do two tasks use the same data at one time                   | The job `threads` runs the test programs that have threads with the thread sanitizer of GCC                                                                | done    |
| Does a parser survive the octets of an attacker              | The workflow `Fuzz` gives octets that a fuzzer changes to the parsers of a message                                                                         | in work |
| How deep is the stack (A-5 6)                                | `trace/stack.py`: the deepest call of each entry, from the frames of GCC 13. CI fails over 7168 octets, and for a function that calls itself with no limit | done    |
| Is a quotation of a document right                           | `python -m tools.ci_tooling.trace.quotes`                                                                                                                  | done    |
| Does the program need a C library                            | `python -m tools.ci_tooling.check.check_libc`, on each image and each host object                                                                          | done    |

## The time

| Question                                 | Evidence                                                                                                     | State   |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ------- |
| What bounds each loop                    | [Worst-case execution time](wcet.md): a macro of the source, a length of the caller, or a line with a reason | in work |
| What is the worst case of each entry     | [wcet.tsv](wcet.tsv): a formula for each entry, from its machine code                                        | in work |
| Does each loop stay below its ceiling    | The job `turns` counts the turns of each loop while the tests run, and stops at one too many                 | done    |
| Does each wait end                       | Each wait has a limit on the one monotonic clock. [wcet.md](wcet.md) lists the waits                         | in work |
| How long does an entry take on a machine | [The measured time](wcet.md) of each entry that a test calls, by the monotonic clock                         | in work |

A person wrote the ceiling of a loop whose head does not have it. Each of those lines is a claim with a reason. The job
`turns` tests the claim with the inputs of the tests, and that is no proof for each other input.

## The tools

A check that finds nothing looks the same as code with no defect. Thus each gate has a test that puts a defect in front of
it, and the gate must refuse it (DO-330 Table T-0, ISO 26262-8 sec 11.4.9). `check_gate_proofs.py` has the list, and it
fails for a gate of CI with no such test.

| Tool                    | Its proof                                                                                                           |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------- |
| The matrix              | `matrix --prove` takes the code, the test and the rule away one after the other, and the gate must name each        |
| The IR and machine code | `machine prove` puts an object that its IR does not give, and an instruction with no source, into a copy            |
| The behavior            | `machine prove-behavior` makes one test fail in the build of one compiler                                           |
| The faults              | `test_mutate.py` has a weak test, and the tool must say that this test finds nothing                                |
| The sanitizers          | `prove_sanitizers.py` puts a defect of each kind into the parser of HTTP, and a test program must stop at it        |
| The thread sanitizer    | `prove_threads.py` reads each program for the sanitizer, and puts a race into the calls of the stack task           |
| The fuzzer              | `prove_fuzz.py` puts a read past the message into the parser of DNS, and the replay of the corpus must stop at it   |
| The coverage            | `test_cov_gate.py` takes the test of a line, of a branch and of a condition away                                    |
| The worst case          | `wcet --prove` compiles functions whose formula a person can count, a loop with no limit, and one that calls itself |
| The ceilings            | `turns --prove` makes one ceiling too small, and a test must stop at it                                             |
| The stack               | `test_stack.py` has an entry over the limit, a function that calls itself, and a frame with no fixed size           |
| The warnings            | `test_check_warnings.py` compiles a source with one defect for each warning                                         |
| The measured time       | `test_measure.py` measures a program that sleeps for a known time                                                   |
| The time on a board     | `test_board.py` reads the lines of a board that stops in one bench, and it must name that bench                     |
| The C library           | `test_check_libc.py` gives it an image with one member of the library                                               |
| The tests themselves    | `test_check_tests_run.py` has a suite whose `main()` leaves a test out                                              |
| The skipped tests       | `test_check_tests_skipped.py` has a case that skips itself in each build that has it                                |

## The minimum of NIST IR 8397

| Technique                               | Evidence                                                                                                        |
| --------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Threat modeling                         | [The threat model](SECURITY.md#threat-model)                                                                    |
| Automated testing                       | CI for each push                                                                                                |
| Static analysis                         | CodeQL, SonarCloud, and the warnings of GCC and Clang as errors                                                 |
| Review for secrets in the source        | `check_secrets.py` reads each file, and `test_check_secrets.py` plants a secret of each form                    |
| Checks of the language and the compiler | The address and the undefined behavior sanitizer, and the warnings                                              |
| Black box cases                         | The tests of each rule in the matrix                                                                            |
| Structural cases, 80 % or more          | The README has the measured number                                                                              |
| Cases for earlier defects               | A repair comes with a test. No check proves it for each repair                                                  |
| Fuzzing                                 | The parsers of a message. A fuzzer of a whole connection is open                                                |
| Web scanner                             | The workflow `Pentest` attacks a server of this library each night                                              |
| Included code                           | MMgr, embedded_types and idemIP have the checks of their own repositories. Each test here runs through them too |

## What is open

- The rules on the list `[open]` of the matrix, and the entries on the list `[open]` of the worst case.
- The lines, the branches and the conditions that no test takes. `tools/ci_tooling/coverage/coverage_record.tsv` has the count of each file.
- The machine code of the boards. The checks of the IR, of the stack and of the worst case read the code of a 64-bit host.
- A fuzzer that has a connection: WebSocket, SSH, the records of TLS, HTTP/2 and QUIC.
- Tools of other parties: GCC, Clang, CMake, CodeQL and SonarCloud. No set of known defects tests them here.

## The guides

- [The objectives of DO-178C, in a guide of AdaCore](https://learn.adacore.com/booklets/adacore-technologies-for-airborne-software/chapters/summary.html)
- [DO-330: benefits of the new tool qualification document](https://www.adacore.com/uploads/books/do-330-ed-215-tool-qualification-document.pdf)
- [NIST IR 8397, Guidelines on Minimum Standards for Developer Verification of Software](https://nvlpubs.nist.gov/nistpubs/ir/2021/NIST.IR.8397.pdf)
