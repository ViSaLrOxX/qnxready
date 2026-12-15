# qnxready

**Is your code ready for QNX 8.0?** `qnxready` is a host-side toolkit that
answers that question *before* you install the QNX SDP. It was demonstrated on Linux with Python 3.10.12. No QNX license, target
hardware or QEMU image is required for the host checks.

It helps developers porting Linux (or other POSIX) code to the
[QNX 8.0](https://www.qnx.com/) real-time operating system, and developers
starting a fresh QNX project who want their build setup checked.

> Unofficial community tool. Not affiliated with or endorsed by QNX /
> BlackBerry. QNX is a trademark of QNX Software Systems Limited.

## Reproduce the host demo

This is a Linux-host developer tool for projects targeting **QNX 8.0**. The
verified host is Linux x86_64 with Python 3.10.12. The demo requires no SDK,
compiler, network access, or QNX guest. Run these commands at the repository root:

```sh
export PYTHONPATH=src
python3 -m qnxready scan tests/fixtures/linux_server.c --compact --head 5
python3 -m qnxready scan tests/fixtures/clean_qnx.c --require-source --compact
python3 -m qnxready ifs tests/fixtures/bad.build
python3 -m qnxready toolchain --target x86_64 -o qnx8-x86_64.cmake
python3 -m unittest discover -s tests
```

Run each line separately. The deliberately incompatible C fixture and malformed
image buildfile return exit 1; the comparison fixture, toolchain generator and
test suite return exit 0. The scanner reports source locations, rule IDs and
suggestions. Its comparison fixture having no findings does not establish that
it builds or runs on QNX.

### Optional next step with the licensed SDK

The generated CMake file uses **QNX SDP 8.0**, the `qcc`/`QCC` drivers and
`gcc_ntox86_64` for a 64-bit x86 target such as a QEMU guest. It does not contain
or install the SDK. With a licensed QNX SDP 8.0 already installed, source its
`qnxsdp-env.sh` and use the generated file in your own project:

```sh
cmake -S /path/to/your/project -B /path/to/your/qnx-build \
  -DCMAKE_TOOLCHAIN_FILE=/absolute/path/to/qnx8-x86_64.cmake
cmake --build /path/to/your/qnx-build
```

To run your resulting binary, transfer it to your compatible QNX 8.0 target
and execute it there. The submitted demonstration does not claim an SDK
compile, a guest boot, or a QNX runtime test. See the official QNX SDP
installation and target-image instructions for those steps.

## What it does

| Command | Purpose |
|---|---|
| `qnxready scan PATH...` | Static scan of C/C++ sources for Linux-isms and QNX 8.0 portability problems |
| `qnxready ifs FILE...` | Lint `mkifs` OS image buildfiles (`.build`) against documented syntax |
| `qnxready build PATH...` | Check Makefiles/CMake files for QNX build correctness |
| `qnxready toolchain --target aarch64le\|x86_64 -o qnx8.cmake` | Generate a ready-to-use CMake toolchain file for QNX SDP 8.0 |
| `qnxready report PATH...` | Aggregate report with a 0-100 readiness score (text, `--format json`, `--format html`) |

### Source scanning

Flags likely porting issues in Linux-first code targeting QNX 8.0, with
suggested fixes and documentation. Validate findings against your SDK and target.

- **Linux-only headers**: `<sys/epoll.h>`, `<sys/inotify.h>`,
  `<sys/timerfd.h>`, `<sys/sendfile.h>`, `<sys/eventfd.h>`,
  `<sys/signalfd.h>`, `<sys/prctl.h>`, `<execinfo.h>`, `<features.h>`,
  `<mcheck.h>`, `<byteswap.h>`, `<endian.h>`, `linux/*` kernel headers, and
  `<sys/*.h>` aliases that may need updating when porting.
- **Linux-first APIs and spelling** with QNX alternatives: `epoll_*` → `ionotify()`/`poll()`; `inotify_*` → `devctl()` + a resource
  manager; `timerfd_*` → `timer_create()` + `SIGEV_PULSE`; `sendfile()` →
  read/write loop; `prctl(PR_SET_NAME)` → `pthread_setname_np()`;
  `pthread_set_name_np()` → `pthread_setname_np()`; `MAP_ANONYMOUS` →
  `MAP_ANON`; `MSG_NOSIGNAL` → `SO_NOSIGPIPE`; `bswap_*` → GCC 12 builtins.
- **Supported API review**: QNX 8.0 implements
  [`fork()`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/f/fork.html).
  The scanner recommends `spawn()` or `posix_spawn()` for launching another
  program, and treats `fork()` as an advisory warning, not a compile failure.
- **64-bit discipline**: QNX SDP 8.0 targets are 64-bit only (`aarch64le`,
  `x86_64`); pointer-to-`int`/`long` casts are flagged, `uintptr_t` suggested.
- **Platform dispatch chains**: `#if __linux__ ... #elif __FreeBSD__ ...
  #else #error` chains that leave no branch for `__QNX__`.

### Buildfile linting

Catches the `mkifs` buildfile mistakes the QNX documentation explicitly warns
about: split attribute groups (`[uid=0] [gid=0]` instead of
`[uid=0 gid=0]`), inline-file content on the same line as a brace, unbalanced
braces, `#` comments without a preceding space, unquoted filenames with
special characters, and unrecognized attributes (hint level).

### Build configuration checking

- Host compiler (`gcc`/`clang`) instead of the `qcc`/`QCC` driver
- `qcc` without a `-Vgcc_nto...` target variant
- `-ldl`, `-lrt`, `-lpthread` on the link line — on QNX 8.0 all of these live
  in libc
- socket API in the sources but no `-lsocket` (QNX keeps the socket API in
  `libsocket`), math API but no `-lm`
- CMake projects with no QNX toolchain/`CMAKE_SYSTEM_NAME` setting

## Install and run

```sh
pip install .
qnxready --help
```

Or run straight from the checkout:

```sh
PYTHONPATH=src python3 -m qnxready report ./my-project
```

Example:

```console
$ PYTHONPATH=src python3 -m qnxready scan tests/fixtures/linux_server.c
[ERROR  ] QNX-HDR-001 tests/fixtures/linux_server.c:3
          Linux-only header <sys/epoll.h>: QNX 8.0 does not provide epoll ...
          -> Use poll()/select() for simple cases, or ionotify() ...
...
```

Exit codes: `0` clean, `1` errors found (scan/ifs/build), `2` usage error.

## How the score works

`report` starts at 100 and deducts 8 per error, 3 per warning and 1 per hint,
with a per-rule cap of 24 so one repeated mistake cannot zero the score.
Every finding carries a rule ID, severity, location, the fix, and the QNX
documentation reference it is grounded in.

## Sources

Rules are grounded in the QNX SDP 8.0 documentation: the QNX OS C Library
Reference, *Migrating to QNX OS 8.0*, the QNX Porting Guide (system call
replacement matrix), *Building Embedded Systems* (OS image buildfiles), the
*Programmer's Guide* (cross-development) and the `mkifs` Utilities Reference.

This is a static triage tool, not a compiler front end: it errs toward
showing a finding with a documented fix over staying silent, and it never
rewrites your code.

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT

## Authorship disclosure

Vishal Sharma set the project scope and directed the work. AI tools designed,
wrote and tested the prototype and prepared the documentation and demo.
