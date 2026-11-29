# A primer on every language in this project

**Part of the [learn series](README.md).** You need no programming background.

A real software project almost never uses only one language. Different tasks need different tools. One
language runs on the very small microcontroller, another builds the documentation, and another describes a
web page. This page is a short tour of **each language and file format that this repository actually
uses**. It gives a little history of each, and tells _why it is here_.

First, two words that you will see frequently:

- A **compiled** language: you write text, and then a program, the **compiler**, turns it into raw machine
  instructions before the program runs. It is fast when it runs, and strict about mistakes. (C, C++.)
- An **interpreted** or script language: another program reads your text and runs it at that time, line
  by line. It is slower, but you can write it and change it quickly. (Python, shell.)

And here is an honest map of this repository, by file count:

| Language / format       | Files                | What it does here                                    |
| ----------------------- | -------------------- | ---------------------------------------------------- |
| C (`.c`, `.h`)          | most of the repo     | the library itself, and the tests                    |
| C++ (`.ino`, `.cpp`)    | examples, test setup | the Arduino sketches, and a few test and board files |
| Markdown (`.md`)        | the docs             | every document, including this one                   |
| YAML (`.yml`)           | CI config            | the automated test and build pipelines               |
| CSS (`.css`)            | web assets           | the style of the served pages and of the docs theme  |
| HTML (`.html`)          | web assets           | the structure of the served pages                    |
| SVG (`.svg`)            | graphics             | vector images                                        |
| JavaScript (`.js`)      | web assets           | the small scripts of a few served pages              |
| Python (`.py`)          | tooling              | scripts that make and check project files            |
| JSON / TOML / INI / CFG | config               | settings that a machine can read                     |
| Shell (`.sh`)           | scripts              | small automation helpers                             |

**Not** here: Java. The end of this page tells why. That decision teaches something.

---

## The core: C and C++

### C (1972) - what this library is written in

Dennis Ritchie made **C** at Bell Labs, to write the Unix operating system. It is small and fast, and it
gives you direct control of the memory of the computer. That is exactly what you need to write an operating
system or to talk to hardware. Almost each language after it uses the syntax of C (the curly braces `{ }`,
and the `;` at the end of a statement). More than 50 years later, C still runs much low level
software, for example an operating system kernel or a device driver.

The cost is that C gives you its full trust. It lets you read past the end of an array, or forget to release
memory. It gives you power and danger in the same hand.

**Why this library uses C:** it runs on an **ESP32**. That is a microcontroller with only a few hundred
kilobytes of memory, and no operating system to help it. The library uses the **C11** standard. C lets the
code be both _organized_ (the clean OSI layers that you read about) and _small and fast enough_ to fit.

This project also follows strict embedded rules: no heap allocation after the start, a fixed size for each
buffer, and no large standard library. [SRC_LAW.md](../SRC_LAW.md) gives those rules.

- The `.c` files are the implementation. The `.h` (**header**) files tell what is available, and thus
  other files can use it.

### C++ (1985) - the examples

Bjarne Stroustrup made **C++** as "C with classes". It holds the speed and the hardware control of C. It
adds tools to organize larger programs: **classes** (data together with the code that acts on it),
templates and stronger type checks. It is still one of the fastest languages, and many games, browsers,
trade systems and embedded devices use it.

In this repository, C++ is mainly the **Arduino sketches**, the example programs. An `.ino` file is C++
with a simpler wrapper that the Arduino toolchain knows. That wrapper gives you `setup()` and `loop()`.
Each example in [`examples/`](../EXAMPLES.md) is an `.ino`. A small number of `.cpp` files are in the test
setup, the test rig firmware, and two ESP-IDF examples.

**A note on style.** The code uses a **short** style on purpose: short names and dense lines. That is
usual for professional embedded C. These learning documents are the opposite, also on purpose. To read
both is a good skill.

---

## The web trio: HTML, CSS, and SVG

A web server serves web pages. Thus the repository has the three languages that a browser knows. This is
important: the browser is the only computer in this story that we do **not** control. Thus we use its
native languages.

### HTML (1991) - structure

Tim Berners-Lee made **HTML** (HyperText Markup Language) at CERN, together with the web itself. It
describes the **structure and content** of a page with **tags**: `<h1>A heading</h1>`,
`<p>a paragraph</p>`. It tells _what things are_, and not how they look. It is a **markup** language, and
not a programming language. It has no logic, only content with labels.

### CSS (1996) - appearance

**CSS** (`Cascading Style Sheets`) describes **how the HTML looks**: the colors, the type face, the spaces
and the layout.
HTML tells "what it is", and CSS tells "how it looks". Because they are separate, you can change the style
of a whole site, and not touch its content. This repository uses CSS for the pages that the device serves,
and for the theme of the generated API documentation.

### SVG (2001) - vector graphics

**SVG** (`Scalable Vector Graphics`) describes images as **math, and not as a grid of dots**: "draw a circle here, a
line there". Because it is math, it stays sharp at each size. Because it is only text, the device can make
it at run time.

### JavaScript (1995) - a little, in the browser

Brendan Eich made **JavaScript**. It is the language that adds interaction _inside the browser_. This
library uses only a little of it. The dashboard page and the web terminal page each have a short script,
and the service worker of the HTTP Delivery feature is a `.js` file. There is no JavaScript framework, and
no JavaScript runs on the device. One Node.js tool in `tools/ci_tooling/assets/` makes the images of the
theme gallery.

---

## The tooling languages: Python and shell

These never run on the ESP32. They run on the computer of a _developer_, to build, test and maintain the
project.

### Python (1991)

Guido van Rossum made **Python**. It is famous because it is easy to read. It looks almost like English,
and it uses the space at the start of a line in place of braces. It has no compile step, and thus it is good for quick
automation.

Here it makes and checks project files. For example, `env gen` of [`test/harness.py`](../../test/harness.py)
builds the long list of test configurations from one small table
([`test/test_matrix.json`](../../test/test_matrix.json)). Thus nobody must maintain that list by hand.

### Shell (`.sh`)

A **shell script** is the language that you type into a terminal, saved in a file. Thus the computer can
do the steps again. The classic Unix shell is from the 1970s.

This repository has some `.sh` helper scripts for tasks that are already for Linux only. They are the interop
servers under `test/servers/`, the rig firmware builds under `test/penetration_testing/rig_firmware/`, and
the CI helper scripts under `tools/ci_tooling/`. The program that runs the tests is Python
([`test/harness.py`](../../test/harness.py)). Thus the same commands work on Linux, macOS and Windows.

---

## The "languages" that are really data formats

These do not _do_ anything by themselves. They **describe** things in a way that both people and programs
can read. People often call them languages, but that is not exact.

- **Markdown** (`.md`, 2004): the language of _these documents_. It turns plain text with a few simple
  marks (`# heading`, `**bold**`, `- list`) into formatted documents. John Gruber designed it to be easy to
  read also before a program shows it formatted. Each file in `docs/` is Markdown.
- **JSON** (`.json`, from the early 2000s): JavaScript Object Notation, a simple way to write structured
  data as `{"key": "value"}`. This repository uses it for configuration that a machine reads, for example
  [`library.json`](../../library.json).
- **YAML** (`.yml`): a data format that is easier for people to read, with spaces at the start of each
  line. Each **CI** pipeline in [`.github/`](../../.github/) uses it. Those are the scripts that a server runs by itself to
  build and test each change.
- **TOML / INI / CFG / properties**: small, simple configuration formats of the form "setting = value".
  Different tools use them: the build system, the version tool and the editor.

---

## "But you said Java?"

Java was on your list, and here is the honest answer: **this library has no Java**. Java is a very good
language, but it is not the correct fit here.

**Java** (1995, James Gosling at Sun Microsystems) runs on a **virtual machine**, the JVM. The compiler
turns your code into portable "bytecode", and the JVM runs it on each platform: "write once, run anywhere". That
portability needs a large run time, and a garbage collector that manages the memory for you.

That is very good for servers and Android applications. But it is not practical on a microcontroller with
kilobytes of RAM and hard real time needs. This project uses C, with no garbage collector and no heap
allocation after the start.

To know _why_ a project does **not** use a tool is as useful as to know why it uses one. The main theme of
this library is small size, behavior that you can predict, and no hidden costs. That theme is the reason
for its choice of languages.

Next, see these languages arranged as the network stack that they implement:
**[the OSI model](osi-model.md)** and **[TCP/IP](tcp-ip.md)**.
