# qnxready feature ledger

Feature = a distinct, working, user-visible capability with at least one test.
Baseline: v0.1.0 (tag baseline-961ac38), 24 tests.

## v0.2.0 batch 1 - 18 rule features (20 new tests)
- QNX-HDR-022 <error.h>; QNX-HDR-023 <argp.h>; QNX-HDR-024 <sys/sysmacros.h>
- QNX-API-013 signalfd; 014 syscall(); 015 accept4; 016 pipe2/dup3;
  017 strdupa/strndupa; 018 secure_getenv; 019 program_invocation_name;
  020 gettid; 021 macOS 1-arg pthread_setname_np; 022 reallocarray (hint)
- QNX-BLD-007 -static; 008 -m32; 010 CMAKE_SYSTEM_NAME Linux
- QNX-IFS-007 duplicate attribute in a bracket; 008 perms not octal-shaped

## v0.2.0 batch 2 - 13 CLI/output features (14 new tests)
- --severity filter; --rule include; --exclude-rule; --strict exit mode
- inline suppression: disable-line=, disable-next-line=, --no-suppress
- --format csv; --format sarif (full SARIF 2.1.0); --format json on scan/ifs/build
- --save-baseline / --baseline diff mode; --stats per-rule counts; list-rules command

Total since baseline: 31 features, 34 new tests (58 passing overall).

## v0.3.0 batch 3 - 13 features (15 new tests)
- QNX-API-023 CPU affinity; 024 getopt_long; 025 ppoll; 026 prlimit;
  027 capabilities/seccomp; 028 namespaces; 029 kqueue; 030 /proc parsing;
  031 daemon(); 032 asprintf/vasprintf
- QNX-64-002 inline assembly (x86 asm will not build for aarch64le)
- .qnxready.json project config file (severity/rules/exclude_rules, CLI wins)
- list-rules --format json machine-readable catalog (57 rules)

Total since baseline: 44 features, 49 new tests (73 passing overall).

## v0.4.0 batch 4 - 5 features (9 new tests)
1. init: scaffold a QNX-ready CMake project (main.c, CMakeLists, toolchain
   file, README) - the scaffold itself scans clean
2. check-env: verify QNX_HOST/QNX_TARGET/qcc with setup guidance
3. --fix-suggest: patch-style preview of the mechanically safe fixes
   (#ifndef __QNX__ header guards); never applied automatically
4. per-file scores in JSON reports (per_file_scores)
5. (supporting) scaffold.check_environment API

Total since baseline: 49 features, 58 new tests (82 passing overall).

## v0.5.0 batch 5 - 6 features (9 new tests)
1. QNX-API-033 System V IPC (shmget/shmat/msgget/semget family)
2. QNX-API-034 clone()
3. QNX-HDR-025..028 System V IPC headers (sys/ipc.h, shm.h, msg.h, sem.h)
4. compat command: check any symbol against the documented-QNX whitelist,
   the known-bad rule tables, or an honest "unknown"
5. --format github: GitHub Actions annotations
6. --format gitlab: GitLab Code Quality report JSON

Total since baseline: 55 features, 67 new tests (91 passing overall).

## v0.6.0 batch 6 - 6 features (9 new tests)
1. QNX-API-035 unbounded string functions (gets/strcpy/strcat/sprintf/sscanf)
2. --target: target-aware asm findings (aarch64le vs x86_64 messaging)
3. scan --format html
4. explain RULE-ID: full message, fix and source for one rule
5. list-rules --format md (Markdown catalog)
6. QNX-IFS-009: startup-* without a procnto line in a buildfile

Total since baseline: 61 features, 76 new tests (100 passing overall).

## v0.7.0 batch 7 - 7 features (7 new tests)
1. QNX-API-036: mremap/memfd_create/splice/recvmmsg/sendmmsg (Linux-only
   memory and socket APIs; epoll/inotify/timerfd/eventfd were already covered
   by QNX-API-002/003/004/011, not double-counted)
2. QNX-FS-001: Linux /sys sysfs path reads
3. QNX-HDR-034: <sys/syscall.h>
4. scan/report --top-files N: rank files by finding count
5. scan/report --max-findings N: CI finding-budget gate
6. compat --format json
7. init --with-ci: GitHub Actions workflow in the scaffold

Total since baseline: 68 features, 83 new tests (107 passing overall).

## v0.8.0 batch 8 - 3 features (3 new tests)
1. QNX-API-038: sched_getcpu/mallopt/mallinfo/personality
2. scan --baseline / --save-baseline (report already had them)
3. report --min-score: readiness-score CI gate

Total since baseline: 71 features, 86 new tests (110 passing overall).

## v0.9.0 batch 9 - 5 features (5 new tests)
1. QNX-API-039: mount/umount/ptrace/getdents/fanotify kernel interfaces
2. QNX-HDR-035..037: <sys/mount.h>, <sys/ptrace.h>, <sys/fanotify.h>
3. QNX-IFS-010: duplicate target path in a buildfile
4. scan --changed-since REF: scan only files changed since a git ref
5. explain --format json

Total since baseline: 76 features, 91 new tests (115 passing overall).

## v0.10.0 batch 10 - 3 features (3 new tests)
1. QNX-API-040: name_to_handle_at/open_by_handle_at/process_vm_*/kcmp/bpf
2. QNX-BLD-011: -march=native/-mtune=native in build flags
3. compat --file: check a list of symbols

Total since baseline: 79 features, 94 new tests (118 passing overall).

## v0.11.0 batch 11 - 2 features (2 new tests)
1. QNX-API-041: sysinfo/quotactl/kexec_load/acct system-admin calls
2. scan --count-only: severity counts for CI logs

Total since baseline: 81 features, 96 new tests (120 passing overall).

## v0.12.0 batch 12 - 3 features (3 new tests)
1. QNX-API-042: ioprio_*/membarrier/rseq/sethostname tuning calls (a
   substring clash with sched_getcpu was caught by tests and fixed)
2. QNX-HDR-038: <sys/sysinfo.h>
3. QNX-IFS-011: [+script] inline file without a #! interpreter

Total since baseline: 84 features, 99 new tests (123 passing overall).

## v0.13.0 batch 13 - 2 features (2 new tests)
1. QNX-API-043: tee/vmsplice/iopl/ioperm/modify_ldt/nfsservctl
2. scan --json-compact: one-line JSON summary

Total since baseline: 86 features, 101 new tests (125 passing overall).

## v0.14.0 batch 14 - 2 features (2 new tests)
1. QNX-API-044: fallocate/readahead/sync_file_range/copy_file_range/statx
2. scan --rules-count: rule catalog size

Total since baseline: 88 features, 103 new tests (127 passing overall).

## v0.15.0 batch 15 - 2 features (2 new tests)
1. QNX-API-045: io_uring/openat2/pidfd_*/landlock
2. QNX-IFS-012: buildfile source file missing on the host

Total since baseline: 90 features, 105 new tests (129 passing overall).

## v0.16.0 batch 16 - 2 features (3 new tests)
1. QNX-API-046: execveat/fexecve/pivot_root/chroot/module loaders
2. explain --all: dump every rule as JSON

Total since baseline: 92 features, 108 new tests (132 passing overall).

## v0.17.0 batch 17 - 2 features (2 new tests)
1. QNX-API-047: NUMA/sched-attr/kernel-keyring calls
2. build --count-only

Total since baseline: 94 features, 110 new tests (134 passing overall).

## v0.18.0 batch 18 - 2 features (2 new tests)
1. QNX-API-048: new mount-api family (fsopen/fsmount/open_tree/
   move_mount/mount_setattr), memfd_secret, fchmodat2, prlimit64
2. scan --files-from FILE (paths positional now optional)

Total since baseline: 96 features, 112 new tests (136 passing overall).

## v0.19.0 batch 19 - 2 features (2 new tests)
1. QNX-API-049: robust-futex/tid-address/vhangup/reboot/kexec_file_load
2. ifs --count-only

Total since baseline: 98 features, 114 new tests (138 passing overall).

## v0.20.0 batch 20 - 2 features (2 new tests)
1. QNX-API-050: process_madvise/process_mrelease/cachestat/fstatfs/
   statfs/ustat
2. list-rules --severity filter

Total since baseline: 100 features, 116 new tests (140 passing overall).

## v0.21.0 batch 21 - 2 features (2 new tests)
1. QNX-API-051: _sysctl/syslog/get_kernel_syms/query_module/vm86
2. scan --compact: one-line-per-finding output

Total since baseline: 102 features, 118 new tests (142 passing overall).

## 0.22.0 (2026-12-15) - batch 22
- Rule QNX-API-052: flags stream/clone APIs with no QNX equivalent
  (clone3, getpmsg/putpmsg, vserver, security) as hard errors.
  (tests/test_batch22.py)
- `scan --min-lines N`: skip directly-named files smaller than N lines
  so one-liner probes do not pollute report totals.
  (tests/test_batch22.py)

## 0.23.0 (2026-12-15) - batch 23
- Rule QNX-API-053: flags Linux entropy/auxv/perf interfaces
  (getrandom, getauxval, perf_event_open, userfaultfd) as hard errors.
  (tests/test_batch23.py)
- `scan --head N`: print at most N findings; the exit code still
  reflects the full set. Distinct from `--max-findings`, which gates
  the exit code. (tests/test_batch23.py)

## 0.24.0 (2026-12-15) - batch 24
- Rule QNX-API-054: flags legacy Linux syscalls (swapon/swapoff,
  bdflush, sysfs, _llseek, lookup_dcookie, remap_file_pages,
  mq_getsetattr, tkill/tgkill) as hard errors. (tests/test_batch24.py)
- `scan --badge FILE`: writes a shields-style SVG badge with error/
  warning counts (green "clean" when none). (tests/test_batch24.py)

## 0.25.0 (2026-12-15) - batch 25
- Rule QNX-API-055: flags glibc extension functions (dlvsym, mallinfo2,
  GNU-order qsort_r) as warnings with migration notes. asprintf was
  already covered by QNX-API-032; not double-counted.
  (tests/test_batch25.py)
- `scan --ext LIST`: restrict directory walks to the given extensions
  (directly-named files are always scanned). (tests/test_batch25.py)

## 0.26.0 (2026-12-15) - batch 26
- Rule QNX-API-056: flags Linux-only open/mmap flags (O_DIRECT,
  O_NOATIME, O_PATH, O_TMPFILE, MAP_HUGETLB, MAP_SHARED_VALIDATE) as
  warnings. (tests/test_batch26.py)
- `list-rules --search TERM`: filter the rule catalog by id or title.
  (tests/test_batch26.py)

## 0.27.0 (2026-12-15) - batch 27 (Reviewed proposal, reviewed)
- project review's 8-rule proposal was deduplicated against the catalog:
  affinity (023), mremap (036), splice/vmsplice (043),
  copy_file_range (044), ptrace (039), process_vm_* (040) already
  existed; its two CLI suggestions (--baseline) also existed.
  Merged only the genuinely new material:
- Rule QNX-API-057: direct futex use (futex, SYS_futex, __NR_futex,
  FUTEX_WAIT/WAKE). (tests/test_batch27.py)
- Rule QNX-API-058: memfd file sealing (F_ADD_SEALS/F_GET_SEALS).
- Rule QNX-API-059: Linux Unix-socket peer credentials (SO_PEERCRED,
  SO_PASSCRED, SCM_CREDENTIALS).
- Rule QNX-API-060: glibc thread-join variants (pthread_tryjoin_np,
  pthread_timedjoin_np, pthread_clockjoin_np).
- Symbol extensions to existing rules: sched_getaffinity,
  pthread_getaffinity_np, pthread_attr_*affinity_np (023);
  PTRACE_* macros (039); SPLICE_F_* (043); process_vm_readv (040).

## v0.28.0 batch 28 - 2 features (7 new tests)
1. `scan` and `report` surface missing or unreadable scan inputs as command
   errors. Exit 2 is distinct from a portability finding. A partial scan does
   not emit a successful report or overwrite existing report output.
2. `scan --require-source` makes empty selections an explicit CI input failure,
   after extension and direct-file length filters are applied.

Total since baseline: 118 additions, 168 host tests passing overall. The first
addition was reimplemented from a project review review. No QNX execution claimed.
