"""Rule definitions for QNX 8.0 port-readiness scanning.

Every rule is grounded in QNX SDP 8.0 documentation:
- QNX OS C Library Reference (per-function header/library entries)
- "Migrating to QNX OS 8.0" (GCC 12.x toolchain; libc/libsocket split)
- QNX Porting Guide: system call replacement matrix
  (fork -> spawn/spawnp; epoll -> ionotify; inotify -> devctl + resource
  manager; timerfd -> TimerCreate + SIGEV_PULSE)
- "Building Embedded Systems": OS image buildfiles

QNX SDP 8.0 targets are 64-bit only (aarch64le and x86_64).
"""

from dataclasses import dataclass
from typing import Optional

SEVERITY_ORDER = {"error": 0, "warning": 1, "hint": 2}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str  # "error" | "warning" | "hint"
    title: str
    message: str
    suggestion: str
    source: str  # documentation citation




LINUX_ONLY_HEADERS = {
    "sys/epoll.h": Rule(
        "QNX-HDR-001", "error", "Linux-only header <sys/epoll.h>",
        "QNX 8.0 does not provide epoll; <sys/epoll.h> does not exist.",
        "Use poll()/select() for simple cases, or ionotify() (libc, <unistd.h>) "
        "for fd readiness notification; interrupt events use InterruptWait().",
        "QNX OS C Library Reference (no epoll entry); QNX Porting Guide syscall matrix",
    ),
    "sys/inotify.h": Rule(
        "QNX-HDR-002", "error", "Linux-only header <sys/inotify.h>",
        "QNX 8.0 does not provide inotify.",
        "Use devctl() commands on a resource manager, or a resource-manager "
        "based watch; QNX's model is message based, not fd-event based.",
        "QNX Porting Guide syscall matrix (inotify -> devctl + resource manager)",
    ),
    "sys/prctl.h": Rule(
        "QNX-HDR-003", "error", "Linux-only header <sys/prctl.h>",
        "QNX 8.0 does not provide prctl().",
        "For thread naming use pthread_setname_np(pthread_t, const char *) from "
        "<pthread.h>; other prctl() operations need QNX-specific equivalents.",
        "QNX OS C Library Reference (pthread_setname_np)",
    ),
    "sys/sendfile.h": Rule(
        "QNX-HDR-004", "error", "Linux-only header <sys/sendfile.h>",
        "QNX 8.0 does not provide sendfile().",
        "Use a read()/write() copy loop.",
        "QNX OS C Library Reference; io-sock User's Guide (sendfile not listed)",
    ),
    "sys/timerfd.h": Rule(
        "QNX-HDR-005", "error", "Linux-only header <sys/timerfd.h>",
        "QNX 8.0 does not provide timerfd.",
        "Use timer_create() with a SIGEV_PULSE event: timers deliver pulses over "
        "a channel/connection instead of a file descriptor.",
        "QNX Porting Guide syscall matrix (timerfd -> TimerCreate + SIGEV_PULSE)",
    ),
    "sys/eventfd.h": Rule(
        "QNX-HDR-006", "error", "Linux-only header <sys/eventfd.h>",
        "QNX 8.0 does not provide eventfd.",
        "Use a QNX channel/connection with pulses, or a pipe for a simple wakeup fd.",
        "QNX OS C Library Reference (no eventfd entry)",
    ),
    "sys/signalfd.h": Rule(
        "QNX-HDR-007", "error", "Linux-only header <sys/signalfd.h>",
        "QNX 8.0 does not provide signalfd.",
        "Block the signals and use sigwait()/sigwaitinfo() from a dedicated thread.",
        "QNX OS C Library Reference (no signalfd entry)",
    ),
    "execinfo.h": Rule(
        "QNX-HDR-008", "error", "glibc-only header <execinfo.h>",
        "QNX 8.0 does not provide backtrace()/backtrace_symbols() from glibc.",
        "Remove the include or guard it; QNX debugging uses the system log and "
        "core dumps with gdb.",
        "QNX OS C Library Reference (no entry)",
    ),
    "features.h": Rule(
        "QNX-HDR-009", "error", "glibc-only header <features.h>",
        "QNX 8.0 does not ship <features.h>.",
        "Remove the include; QNX feature macros live in <sys/platform.h> and "
        "standard headers.",
        "QNX OS C Library Reference (no entry)",
    ),
    "mcheck.h": Rule(
        "QNX-HDR-010", "error", "glibc-only header <mcheck.h>",
        "QNX 8.0 does not ship <mcheck.h> heap checking.",
        "Remove the include; use QNX malloc debug options (MALLOC_* env vars) "
        "instead.",
        "QNX OS C Library Reference (no entry)",
    ),
    "byteswap.h": Rule(
        "QNX-HDR-011", "warning", "glibc-only header <byteswap.h>",
        "QNX 8.0 does not ship <byteswap.h>.",
        "Use the GCC 12 builtins __builtin_bswap16/32/64 directly.",
        "Migrating to QNX OS 8.0: Toolchain (GCC 12.x)",
    ),
    "endian.h": Rule(
        "QNX-HDR-012", "warning", "glibc-only header <endian.h>",
        "QNX 8.0 does not ship <endian.h>; byte-order helpers are BSD macros in "
        "<net/byteorder.h> behind __EXT_BSD.",
        "Include <net/byteorder.h> and define __EXT_BSD, or use the __NET_BE*/"
        "__NET_LE* names.",
        "QNX SDP 8.0 target headers (<net/byteorder.h>)",
    ),
}

LINUX_KERNEL_HEADER_PREFIXES = ("linux/", "asm/", "asm-generic/")


EXTRA_GLIBC_HEADERS = {
    "error.h": Rule(
        "QNX-HDR-022", "error", "glibc-only header <error.h>",
        "QNX 8.0 does not provide glibc's error()/error_at_line() helpers.",
        "Replace error() calls with fprintf(stderr, ...) + exit(), or guard "
        "the include.",
        "QNX OS C Library Reference (no entry)",
    ),
    "argp.h": Rule(
        "QNX-HDR-023", "error", "glibc-only header <argp.h>",
        "QNX 8.0 does not provide glibc's argp command-line parser.",
        "Use getopt() from <unistd.h> (POSIX, in QNX libc) or a portable "
        "argument parser.",
        "QNX OS C Library Reference (no entry; getopt present)",
    ),
    "sys/sysmacros.h": Rule(
        "QNX-HDR-024", "warning", "glibc header <sys/sysmacros.h>",
        "major()/minor()/makedev() live in glibc's <sys/sysmacros.h>; verify "
        "the QNX equivalents before assuming them.",
        "Check QNX's <sys/types.h>/<sys/stat.h> for what you actually need.",
        "QNX OS C Library Reference",
    ),
}


UNSUPPORTED_SYS_HEADERS = {
    "sys/errno.h": "<errno.h>",
    "sys/signal.h": "<signal.h>",
    "sys/time.h": "<time.h>",
    "sys/fcntl.h": "<fcntl.h>",
    "sys/unistd.h": "<unistd.h>",
    "sys/wait.h": "<sys/wait.h> (present) - verify, but prefer POSIX <sys/wait.h>",
}




API_RULES = [
    Rule(
        "QNX-API-001", "warning", "fork() used",
        "fork() works on QNX but the Porting Guide recommends spawn()/spawnp(); "
        "a forked child of a multithreaded process may only call async-signal-safe "
        "functions before exec.",
        "Prefer posix_spawn()/spawn() for launch-and-forget; audit any fork() "
        "child path that does more than exec.",
        "QNX Porting Guide syscall matrix (fork -> spawn/spawnp)",
    ),
    Rule(
        "QNX-API-002", "error", "epoll API used",
        "epoll_create/epoll_ctl/epoll_wait do not exist on QNX 8.0.",
        "Use poll()/select(), or ionotify() for fd events; interrupt events use "
        "InterruptWait().",
        "QNX Porting Guide syscall matrix; QNX OS C Library Reference (ionotify)",
    ),
    Rule(
        "QNX-API-003", "error", "inotify API used",
        "inotify_init/inotify_add_watch do not exist on QNX 8.0.",
        "Use devctl() notifications from a resource manager.",
        "QNX Porting Guide syscall matrix (inotify -> devctl + resource manager)",
    ),
    Rule(
        "QNX-API-004", "error", "timerfd API used",
        "timerfd_create/timerfd_settime do not exist on QNX 8.0.",
        "Use timer_create() with SIGEV_PULSE over a channel (ChannelCreate/"
        "ConnectAttach).",
        "QNX Porting Guide syscall matrix (timerfd -> TimerCreate + SIGEV_PULSE)",
    ),
    Rule(
        "QNX-API-005", "error", "sendfile() used",
        "sendfile() does not exist on QNX 8.0.",
        "Replace with a read()/write() copy loop.",
        "QNX OS C Library Reference; io-sock User's Guide",
    ),
    Rule(
        "QNX-API-006", "warning", "prctl() used",
        "prctl() does not exist on QNX 8.0.",
        "If every call is prctl(PR_SET_NAME, name), replace with "
        "pthread_setname_np(pthread_self(), name); other operations need "
        "QNX-specific equivalents.",
        "QNX OS C Library Reference (pthread_setname_np)",
    ),
    Rule(
        "QNX-API-007", "warning", "FreeBSD pthread_set_name_np() used",
        "QNX uses the two-argument form pthread_setname_np(pthread_t, const char *), "
        "not pthread_set_name_np().",
        "Rename to pthread_setname_np().",
        "QNX OS C Library Reference (pthread_setname_np)",
    ),
    Rule(
        "QNX-API-008", "warning", "MAP_ANONYMOUS used",
        "QNX documents the flag as MAP_ANON.",
        "Define MAP_ANONYMOUS=MAP_ANON for the QNX build, or use MAP_ANON.",
        "QNX OS C Library Reference (mmap)",
    ),
    Rule(
        "QNX-API-009", "warning", "MSG_NOSIGNAL used",
        "QNX's FreeBSD-derived socket stack has no MSG_NOSIGNAL send flag.",
        "Use setsockopt(SO_NOSIGPIPE) or ignore SIGPIPE process-wide.",
        "io-sock User's Guide (FreeBSD-derived networking APIs)",
    ),
    Rule(
        "QNX-API-010", "warning", "glibc bswap_16/32/64 used",
        "<byteswap.h> bswap_* macros do not exist on QNX 8.0.",
        "Use GCC 12 builtins __builtin_bswap16/32/64.",
        "Migrating to QNX OS 8.0: Toolchain (GCC 12.x)",
    ),
    Rule(
        "QNX-API-011", "warning", "eventfd API used",
        "eventfd() does not exist on QNX 8.0.",
        "Use a QNX channel with pulses, or a pipe for a wakeup fd.",
        "QNX OS C Library Reference (no eventfd entry)",
    ),
    Rule(
        "QNX-API-012", "hint", "dlopen/-ldl usage",
        "On QNX 8.0, dlopen(), clock_gettime(), timer_create(), shm_open(), "
        "mq_open() and pthread_* all live in libc; there is no separate libdl, "
        "librt or libpthread to link.",
        "Drop -ldl/-lrt/-lpthread from QNX link lines.",
        "QNX OS C Library Reference (per-function \"Library: libc\" entries)",
    ),
]



API_NEEDLES = [
    ("epoll_create", "QNX-API-002"), ("epoll_ctl", "QNX-API-002"),
    ("epoll_wait", "QNX-API-002"), ("epoll_pwait", "QNX-API-002"),
    ("inotify_init", "QNX-API-003"), ("inotify_add_watch", "QNX-API-003"),
    ("inotify_rm_watch", "QNX-API-003"),
    ("timerfd_create", "QNX-API-004"), ("timerfd_settime", "QNX-API-004"),
    ("timerfd_gettime", "QNX-API-004"),
    ("sendfile(", "QNX-API-005"),
    ("prctl(", "QNX-API-006"),
    ("pthread_set_name_np(", "QNX-API-007"),
    ("MAP_ANONYMOUS", "QNX-API-008"),
    ("MSG_NOSIGNAL", "QNX-API-009"),
    ("bswap_16", "QNX-API-010"), ("bswap_32", "QNX-API-010"),
    ("bswap_64", "QNX-API-010"),
    ("eventfd(", "QNX-API-011"),
    ("fork(", "QNX-API-001"),
    ("dlopen(", "QNX-API-012"),
    ("signalfd(", "QNX-API-013"),
    ("syscall(", "QNX-API-014"),
    ("accept4(", "QNX-API-015"),
    ("pipe2(", "QNX-API-016"), ("dup3(", "QNX-API-016"),
    ("strdupa(", "QNX-API-017"), ("strndupa(", "QNX-API-017"),
    ("secure_getenv(", "QNX-API-018"),
    ("program_invocation_name", "QNX-API-019"),
    ("program_invocation_short_name", "QNX-API-019"),
    ("gettid(", "QNX-API-020"),
    ("reallocarray(", "QNX-API-022"),
    ("pthread_setaffinity_np(", "QNX-API-023"),
    ("sched_setaffinity(", "QNX-API-023"),
    ("sched_getaffinity(", "QNX-API-023"),
    ("pthread_getaffinity_np(", "QNX-API-023"),
    ("pthread_attr_setaffinity_np(", "QNX-API-023"),
    ("pthread_attr_getaffinity_np(", "QNX-API-023"),
    ("getopt_long(", "QNX-API-024"),
    ("ppoll(", "QNX-API-025"),
    ("prlimit(", "QNX-API-026"),
    ("capget(", "QNX-API-027"), ("capset(", "QNX-API-027"),
    ("seccomp(", "QNX-API-027"),
    ("unshare(", "QNX-API-028"), ("setns(", "QNX-API-028"),
    ("CLONE_NEW", "QNX-API-028"),
    ("kqueue(", "QNX-API-029"),
    ('"/proc/', "QNX-API-030"),
    ("daemon(", "QNX-API-031"),
    ("asprintf(", "QNX-API-032"), ("vasprintf(", "QNX-API-032"),
    ("shmget(", "QNX-API-033"), ("shmat(", "QNX-API-033"),
    ("shmdt(", "QNX-API-033"), ("shmctl(", "QNX-API-033"),
    ("msgget(", "QNX-API-033"), ("msgsnd(", "QNX-API-033"),
    ("msgrcv(", "QNX-API-033"), ("semget(", "QNX-API-033"),
    ("clone(", "QNX-API-034"),
    ("gets(", "QNX-API-035"), ("strcpy(", "QNX-API-035"),
    ("strcat(", "QNX-API-035"), ("sprintf(", "QNX-API-035"),
    ("sscanf(", "QNX-API-035"),
    ("futex(", "QNX-API-057"), ("SYS_futex", "QNX-API-057"),
    ("__NR_futex", "QNX-API-057"), ("FUTEX_WAIT", "QNX-API-057"),
    ("FUTEX_WAKE", "QNX-API-057"),
    ("F_ADD_SEALS", "QNX-API-058"), ("F_GET_SEALS", "QNX-API-058"),
    ("SO_PEERCRED", "QNX-API-059"), ("SO_PASSCRED", "QNX-API-059"),
    ("SCM_CREDENTIALS", "QNX-API-059"),
    ("pthread_tryjoin_np(", "QNX-API-060"),
    ("pthread_timedjoin_np(", "QNX-API-060"),
    ("pthread_clockjoin_np(", "QNX-API-060"),
    ("PTRACE_TRACEME", "QNX-API-039"), ("PTRACE_ATTACH", "QNX-API-039"),
    ("PTRACE_SEIZE", "QNX-API-039"), ("PTRACE_PEEKDATA", "QNX-API-039"),
    ("SPLICE_F_MOVE", "QNX-API-043"),
    ("SPLICE_F_NONBLOCK", "QNX-API-043"),
    ("process_vm_readv(", "QNX-API-040"),
    ("O_DIRECT", "QNX-API-056"), ("O_NOATIME", "QNX-API-056"),
    ("O_PATH", "QNX-API-056"), ("O_TMPFILE", "QNX-API-056"),
    ("MAP_HUGETLB", "QNX-API-056"),
    ("MAP_SHARED_VALIDATE", "QNX-API-056"),
    ("dlvsym(", "QNX-API-055"), ("mallinfo2(", "QNX-API-055"),
    ("qsort_r(", "QNX-API-055"),
    ("swapon(", "QNX-API-054"), ("swapoff(", "QNX-API-054"),
    ("bdflush(", "QNX-API-054"), ("sysfs(", "QNX-API-054"),
    ("_llseek(", "QNX-API-054"), ("lookup_dcookie(", "QNX-API-054"),
    ("remap_file_pages(", "QNX-API-054"),
    ("mq_getsetattr(", "QNX-API-054"), ("tkill(", "QNX-API-054"),
    ("tgkill(", "QNX-API-054"),
    ("getrandom(", "QNX-API-053"), ("getauxval(", "QNX-API-053"),
    ("perf_event_open(", "QNX-API-053"),
    ("userfaultfd(", "QNX-API-053"),
    ("clone3(", "QNX-API-052"), ("getpmsg(", "QNX-API-052"),
    ("putpmsg(", "QNX-API-052"), ("vserver(", "QNX-API-052"),
    ("security(", "QNX-API-052"),
    ("_sysctl(", "QNX-API-051"), ("syslog(", "QNX-API-051"),
    ("get_kernel_syms(", "QNX-API-051"), ("query_module(",
     "QNX-API-051"),
    ("vm86(", "QNX-API-051"), ("vm86old(", "QNX-API-051"),
    ("process_madvise(", "QNX-API-050"),
    ("process_mrelease(", "QNX-API-050"),
    ("cachestat(", "QNX-API-050"), ("fstatfs(", "QNX-API-050"),
    ("statfs(", "QNX-API-050"), ("ustat(", "QNX-API-050"),
    ("get_robust_list(", "QNX-API-049"),
    ("set_robust_list(", "QNX-API-049"),
    ("set_tid_address(", "QNX-API-049"),
    ("restart_syscall(", "QNX-API-049"), ("vhangup(", "QNX-API-049"),
    ("reboot(", "QNX-API-049"), ("kexec_file_load(", "QNX-API-049"),
    ("mount_setattr(", "QNX-API-048"), ("open_tree(", "QNX-API-048"),
    ("move_mount(", "QNX-API-048"), ("fsopen(", "QNX-API-048"),
    ("fspick(", "QNX-API-048"), ("fsconfig(", "QNX-API-048"),
    ("fsmount(", "QNX-API-048"), ("memfd_secret(", "QNX-API-048"),
    ("fchmodat2(", "QNX-API-048"), ("prlimit64(", "QNX-API-048"),
    ("sched_setattr(", "QNX-API-047"), ("sched_getattr(",
     "QNX-API-047"),
    ("set_mempolicy(", "QNX-API-047"), ("get_mempolicy(",
     "QNX-API-047"),
    ("mbind(", "QNX-API-047"), ("migrate_pages(", "QNX-API-047"),
    ("move_pages(", "QNX-API-047"), ("request_key(", "QNX-API-047"),
    ("keyctl(", "QNX-API-047"), ("add_key(", "QNX-API-047"),
    ("execveat(", "QNX-API-046"), ("fexecve(", "QNX-API-046"),
    ("pivot_root(", "QNX-API-046"), ("chroot(", "QNX-API-046"),
    ("uselib(", "QNX-API-046"), ("create_module(", "QNX-API-046"),
    ("init_module(", "QNX-API-046"), ("finit_module(", "QNX-API-046"),
    ("io_uring_setup(", "QNX-API-045"), ("io_uring_enter(",
     "QNX-API-045"), ("io_uring_register(", "QNX-API-045"),
    ("openat2(", "QNX-API-045"), ("pidfd_open(", "QNX-API-045"),
    ("pidfd_send_signal(", "QNX-API-045"), ("landlock_create_ruleset(",
     "QNX-API-045"),
    ("fallocate(", "QNX-API-044"), ("readahead(", "QNX-API-044"),
    ("sync_file_range(", "QNX-API-044"),
    ("copy_file_range(", "QNX-API-044"), ("statx(", "QNX-API-044"),
    ("tee(", "QNX-API-043"), ("vmsplice(", "QNX-API-043"),
    ("iopl(", "QNX-API-043"), ("ioperm(", "QNX-API-043"),
    ("modify_ldt(", "QNX-API-043"), ("nfsservctl(", "QNX-API-043"),
    ("ioprio_set(", "QNX-API-042"), ("ioprio_get(", "QNX-API-042"),
    ("membarrier(", "QNX-API-042"), ("rseq(", "QNX-API-042"),
    ("sethostname(", "QNX-API-042"),
    ("setdomainname(", "QNX-API-042"),
    ("sysinfo(", "QNX-API-041"), ("quotactl(", "QNX-API-041"),
    ("kexec_load(", "QNX-API-041"), ("kexec_file_load(", "QNX-API-041"),
    ("acct(", "QNX-API-041"),
    ("name_to_handle_at(", "QNX-API-040"),
    ("open_by_handle_at(", "QNX-API-040"),
    ("process_vm_readv(", "QNX-API-040"),
    ("process_vm_writev(", "QNX-API-040"), ("kcmp(", "QNX-API-040"),
    ("bpf(", "QNX-API-040"),
    ("mount(", "QNX-API-039"), ("umount(", "QNX-API-039"),
    ("umount2(", "QNX-API-039"), ("ptrace(", "QNX-API-039"),
    ("getdents64(", "QNX-API-039"), ("getdents(", "QNX-API-039"),
    ("fanotify_init(", "QNX-API-039"), ("fanotify_mark(", "QNX-API-039"),
    ("sched_getcpu(", "QNX-API-038"), ("mallopt(", "QNX-API-038"),
    ("mallinfo(", "QNX-API-038"), ("personality(", "QNX-API-038"),
    ("mremap(", "QNX-API-036"), ("memfd_create(", "QNX-API-036"),
    ("splice(", "QNX-API-036"), ("recvmmsg(", "QNX-API-036"),
    ("sendmmsg(", "QNX-API-036"),
    ('"/sys/', "QNX-FS-001"),
]

SYSV_HEADERS = {
    "sys/ipc.h": Rule(
        "QNX-HDR-025", "error", "System V IPC header <sys/ipc.h>",
        "QNX 8.0 does not provide System V IPC.",
        "Use POSIX IPC: shm_open(), mq_open(), sem_open().",
        "QNX OS C Library Reference",
    ),
    "sys/shm.h": Rule(
        "QNX-HDR-026", "error", "System V shared memory header <sys/shm.h>",
        "QNX 8.0 does not provide System V shared memory.",
        "Use shm_open()+mmap() from <sys/mman.h>/<fcntl.h>.",
        "QNX OS C Library Reference (shm_open)",
    ),
    "sys/msg.h": Rule(
        "QNX-HDR-027", "error", "System V message queue header <sys/msg.h>",
        "QNX 8.0 does not provide System V message queues.",
        "Use POSIX mq_open() (<mqueue.h>) or QNX native pulses.",
        "QNX OS C Library Reference (mq_open)",
    ),
    "sys/sem.h": Rule(
        "QNX-HDR-028", "error", "System V semaphore header <sys/sem.h>",
        "QNX 8.0 does not provide System V semaphores.",
        "Use POSIX sem_open()/sem_init() (<semaphore.h>).",
        "QNX OS C Library Reference (sem_open, sem_init)",
    ),
}
EXTRA_GLIBC_HEADERS.update(SYSV_HEADERS)

BATCH6_API_RULES = [
    Rule(
        "QNX-API-035", "warning", "unbounded string function",
        "gets/strcpy/strcat/sprintf/sscanf have no length bound; safety-"
        "critical reviews (the norm in QNX shops) reject them.",
        "Use bounded forms: fgets, strlcpy-style or snprintf, and always "
        "size-checked copies.",
        "General C safety practice; not QNX-specific",
    ),
]





KNOWN_QNX_SYMBOLS = {
    "MsgSend", "MsgSendv", "MsgReceive", "MsgReply", "MsgError",
    "ChannelCreate", "ChannelDestroy", "ConnectAttach", "ConnectDetach",
    "SyncMutexLock", "SyncMutexUnlock", "name_attach", "name_detach",
    "name_open", "name_close", "resmgr_attach", "resmgr_detach",
    "resmgr_context_alloc", "dispatch_create", "dispatch_block",
    "dispatch_handler", "message_attach", "TimerCreate", "TimerDelete",
    "TimerTimeout", "ionotify", "InterruptWait", "InterruptAttach",
    "InterruptDetach", "InterruptWait_r", "spawn", "spawnp", "spawnl",
    "spawnv", "posix_spawn", "pthread_create", "pthread_join",
    "pthread_setname_np", "pthread_self", "procmgr_daemon",
    "procmgr_ability", "ThreadCtl", "devctl", "poll", "pselect",
    "getrlimit", "setrlimit", "timer_create", "timer_settime",
    "timer_gettime", "timer_delete", "mmap", "munmap", "shm_open",
    "shm_unlink", "mq_open", "mq_send", "mq_receive", "mq_close",
    "sem_open", "sem_init", "sem_wait", "sem_post", "clock_gettime",
    "clock_nanosleep", "sigwait", "sigwaitinfo", "getopt",
    "pthread_mutex_init", "pthread_cond_wait", "pthread_barrier_wait",
    "sched_yield", "getaddrinfo", "socket", "bind", "listen", "accept",
    "connect", "setsockopt", "dlopen", "dlsym", "getpagesize",
}

EXTRA_API_RULES = [
    Rule(
        "QNX-API-013", "error", "signalfd API used",
        "signalfd()/signalfd4() do not exist on QNX 8.0.",
        "Block the signals and use sigwait()/sigwaitinfo() in a dedicated "
        "thread.",
        "QNX OS C Library Reference (no signalfd entry)",
    ),
    Rule(
        "QNX-API-014", "error", "direct syscall() used",
        "syscall() numbers are Linux kernel ABI; none of them exist on QNX.",
        "Replace with the QNX libc call; kernel control goes through "
        "devctl() or the specific QNX API.",
        "QNX OS C Library Reference",
    ),
    Rule(
        "QNX-API-015", "error", "accept4() used",
        "accept4() is Linux-specific.",
        "Use accept() then set FD_CLOEXEC/O_NONBLOCK with fcntl().",
        "QNX OS C Library Reference (accept, fcntl)",
    ),
    Rule(
        "QNX-API-016", "error", "pipe2()/dup3() used",
        "pipe2() and dup3() are Linux-specific.",
        "Use pipe()/dup2() then fcntl() for the flags.",
        "QNX OS C Library Reference (pipe, dup2, fcntl)",
    ),
    Rule(
        "QNX-API-017", "error", "glibc strdupa()/strndupa() used",
        "strdupa()/strndupa() are glibc-only alloca variants.",
        "Use strdup()/strndup() and free(), or a fixed buffer.",
        "QNX OS C Library Reference (strdup, strndup)",
    ),
    Rule(
        "QNX-API-018", "error", "glibc secure_getenv() used",
        "secure_getenv() is glibc-only.",
        "Use getenv(); QNX has no glibc-style secure execution mode.",
        "QNX OS C Library Reference (getenv)",
    ),
    Rule(
        "QNX-API-019", "error", "glibc program_invocation_name used",
        "program_invocation_name/_short_name are glibc-only globals.",
        "Keep argv[0] from main() instead.",
        "QNX OS C Library Reference (no entry)",
    ),
    Rule(
        "QNX-API-020", "error", "Linux gettid() used",
        "gettid() is Linux-specific; QNX identifies threads differently.",
        "Use pthread_self() or the QNX thread id from the _NTO_TID APIs.",
        "QNX OS C Library Reference (pthread_self)",
    ),
    Rule(
        "QNX-API-021", "warning", "macOS one-argument pthread_setname_np()",
        "QNX's pthread_setname_np takes two arguments: thread first, then "
        "name. The macOS one-argument form will not compile.",
        "Pass the thread: pthread_setname_np(pthread_self(), name).",
        "QNX OS C Library Reference (pthread_setname_np)",
    ),
    Rule(
        "QNX-API-022", "hint", "reallocarray() used",
        "reallocarray() is a BSD/glibc extension; verify availability on your "
        "QNX 8.0 target before relying on it.",
        "Guard it, or multiply with an explicit overflow check.",
        "QNX OS C Library Reference",
    ),
]

BATCH3_API_RULES = [
    Rule(
        "QNX-API-023", "error", "Linux CPU-affinity API used",
        "pthread_setaffinity_np()/sched_setaffinity() are Linux-specific; QNX "
        "uses runmasks through ThreadCtl().",
        "Use ThreadCtl(_NTO_TCTL_RUNMASK, ...) from <sys/neutrino.h>.",
        "QNX OS C Library Reference (ThreadCtl)",
    ),
    Rule(
        "QNX-API-024", "warning", "GNU getopt_long() used",
        "getopt_long() is a GNU extension not guaranteed on QNX 8.0.",
        "Use POSIX getopt() from <unistd.h>, or verify against your target "
        "headers.",
        "QNX OS C Library Reference (getopt)",
    ),
    Rule(
        "QNX-API-025", "error", "ppoll() used",
        "ppoll() is Linux-specific.",
        "Use pselect() or poll() with a signal mask set around the call.",
        "QNX OS C Library Reference (pselect, poll)",
    ),
    Rule(
        "QNX-API-026", "error", "prlimit() used",
        "prlimit() is Linux-specific.",
        "Use getrlimit()/setrlimit().",
        "QNX OS C Library Reference (getrlimit, setrlimit)",
    ),
    Rule(
        "QNX-API-027", "hint", "Linux capabilities/seccomp used",
        "capget()/capset()/seccomp() are Linux kernel features; QNX 8.0 uses "
        "its own abilities model instead.",
        "Redesign privilege dropping around QNX abilities (procmgr_ability()).",
        "QNX OS C Library Reference (procmgr_ability)",
    ),
    Rule(
        "QNX-API-028", "error", "Linux namespace API used",
        "unshare()/setns()/clone() with CLONE_NEW* flags are Linux "
        "namespaces; nothing equivalent exists on QNX 8.0.",
        "Isolate with separate processes and QNX channels instead.",
        "QNX OS C Library Reference",
    ),
    Rule(
        "QNX-API-029", "warning", "kqueue() used",
        "kqueue is the FreeBSD event API; QNX 8.0 does not provide it even "
        "though its socket stack is FreeBSD-derived.",
        "Use ionotify() or poll().",
        "QNX OS C Library Reference (ionotify)",
    ),
    Rule(
        "QNX-API-030", "warning", "/proc filesystem read",
        "QNX has a /proc filesystem, but its layout and file semantics differ "
        "from Linux /proc; code parsing Linux /proc files will misread.",
        "Use QNX's devctl() interfaces (e.g. DCMD_PROC_*) instead of parsing "
        "/proc text.",
        "QNX Programmer's Guide (process filesystem)",
    ),
    Rule(
        "QNX-API-031", "error", "daemon() used",
        "daemon() is a glibc/BSD convenience function not in QNX libc.",
        "Use procmgr_daemon() from <sys/procmgr.h>.",
        "QNX OS C Library Reference (procmgr_daemon)",
    ),
    Rule(
        "QNX-API-032", "warning", "asprintf()/vasprintf() used",
        "asprintf() is a GNU/BSD extension; verify it exists on your QNX 8.0 "
        "target before relying on it.",
        "Use snprintf() with a sized buffer for portable code.",
        "QNX OS C Library Reference (snprintf)",
    ),
]

BATCH5_API_RULES = [
    Rule(
        "QNX-API-033", "error", "System V IPC used",
        "shmget/shmat/msgget/semget (System V IPC) are not the QNX way; QNX "
        "8.0 provides POSIX IPC instead.",
        "Shared memory: shm_open()+mmap(); message queues: mq_open(); "
        "semaphores: sem_open(). Or use QNX native pulses.",
        "QNX OS C Library Reference (shm_open, mq_open, sem_open)",
    ),
    Rule(
        "QNX-API-034", "error", "clone() used",
        "clone() is the Linux-specific process/thread creation call.",
        "Threads: pthread_create(); processes: posix_spawn() or fork()+exec.",
        "QNX OS C Library Reference (pthread_create, posix_spawn)",
    ),
]

BATCH7_API_RULES = [
    Rule(
        "QNX-API-036", "error", "Linux-only memory/socket API used",
        "mremap(), memfd_create(), splice(), recvmmsg() and sendmmsg() are "
        "Linux-specific; none exist on QNX 8.0.",
        "mremap: mmap()+memcpy. memfd_create: shm_open(). splice: read()+"
        "write(). recvmmsg/sendmmsg: a recvmsg/sendmsg loop.",
        "QNX OS C Library Reference (no entries for these); Porting Guide",
    ),
    Rule(
        "QNX-API-038", "error", "Linux-specific tuning/introspection API",
        "sched_getcpu(), mallopt(), mallinfo() and personality() are "
        "Linux/glibc-specific; none exist on QNX 8.0.",
        "sched_getcpu: drop it or use ThreadCtl(). mallopt/mallinfo: tune "
        "via QNX allocator options instead. personality: not applicable.",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-039", "error", "Linux kernel-control API used",
        "mount()/umount(), ptrace(), getdents() and fanotify() are Linux "
        "kernel interfaces with no QNX 8.0 equivalent.",
        "Filesystems: the QNX mount utility or io-blk options, not mount(2). "
        "Debugging: the QNX gdb and procfs devctl() interface. Directory "
        "reads: readdir(). File events: a resource manager.",
        "QNX OS C Library Reference (no entries for these); Porting Guide",
    ),
    Rule(
        "QNX-API-040", "error", "Linux kernel introspection API used",
        "name_to_handle_at/open_by_handle_at, process_vm_*, kcmp() and "
        "bpf() are Linux kernel interfaces absent from QNX 8.0.",
        "These rarely have a portable path: restructure to use sockets, "
        "POSIX IPC or QNX devctl() instead.",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-041", "error", "Linux system-admin API used",
        "sysinfo(), quotactl(), kexec_load() and acct() are Linux "
        "system-administration calls with no QNX 8.0 equivalent.",
        "System info: QNX syspage and devctl() interfaces. Quotas and "
        "kexec have no QNX counterpart.",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-042", "error", "Linux scheduling/system-tuning API used",
        "ioprio_*, membarrier(), rseq() and sethostname()/"
        "setdomainname() are Linux-specific.",
        "I/O priority: QNX io-pkt and thread priorities. CPU affinity: "
        "ThreadCtl(). Hostname: the QNX hostname utility or confstr().",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-043", "error", "Linux low-level kernel API used",
        "tee()/vmsplice(), iopl()/ioperm(), modify_ldt() and nfsservctl() "
        "are low-level Linux kernel calls absent from QNX 8.0.",
        "Zero-copy pipes: read()+write(). Raw I/O ports: a QNX resource "
        "manager with ThreadCtl(_NTO_TCTL_IO, ...) privileges.",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-044", "error", "Linux filesystem-tuning API used",
        "fallocate(), readahead(), sync_file_range(), copy_file_range() "
        "and statx() are Linux-specific file interfaces.",
        "Preallocation: posix_fallocate() is not on QNX either - write or "
        "truncate the file. Metadata: stat()/fstat(). Copies: read()+"
        "write() or sendfile-free loops.",
        "QNX OS C Library Reference (stat, fstat)",
    ),
    Rule(
        "QNX-API-045", "error", "modern Linux-only syscall API used",
        "io_uring, openat2(), pidfd_* and landlock are newer Linux-only "
        "kernel interfaces; none exist on QNX 8.0.",
        "Async I/O: QNX pulses + poll/ionotify. pidfd: plain POSIX "
        "kill()/waitpid(). Sandboxing: QNX abilities via "
        "procmgr_ability().",
        "QNX OS C Library Reference; Porting Guide",
    ),
    Rule(
        "QNX-API-046", "error", "Linux exec/root/module API used",
        "execveat()/fexecve(), pivot_root()/chroot() and the kernel "
        "module loaders are Linux-specific process and kernel control.",
        "Execution: spawn/exec family. QNX has no chroot or kernel "
        "modules; isolation comes from separate processes and abilities.",
        "QNX OS C Library Reference (spawn, exec*)",
    ),
    Rule(
        "QNX-API-047", "error", "Linux NUMA/keyring API used",
        "sched_*attr, the NUMA memory-policy calls and the kernel keyring "
        "(add_key/keyctl/request_key) are Linux-only.",
        "Scheduling: ThreadCtl() and POSIX scheduling. QNX has no NUMA "
        "API on its supported targets and no kernel keyring.",
        "QNX OS C Library Reference (ThreadCtl)",
    ),
    Rule(
        "QNX-API-048", "error", "new Linux mount/fs API used",
        "The mount-api family (fsopen/fsconfig/fsmount/open_tree/"
        "move_mount/mount_setattr), memfd_secret(), fchmodat2() and "
        "prlimit64() are newer Linux-only syscalls.",
        "QNX mounts filesystems with the mount utility at boot or via "
        "io-blk; there is no syscall-level mount API to port to.",
        "QNX OS C Library Reference; Porting Guide",
    ),
    Rule(
        "QNX-API-049", "error", "Linux thread/reboot internals used",
        "robust-futex lists, set_tid_address(), restart_syscall(), "
        "vhangup() and reboot()/kexec_file_load() are Linux thread and "
        "system-control internals.",
        "These rarely appear in portable code; on QNX use POSIX threads "
        "and the system shutdown utilities.",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-050", "error", "Linux memory/filesystem introspection "
        "API used",
        "process_madvise/process_mrelease, cachestat(), fstatfs(), "
        "statfs() and ustat() are Linux-specific.",
        "Filesystem space: statvfs() is POSIX and on QNX. The rest have "
        "no QNX equivalent.",
        "QNX OS C Library Reference (statvfs)",
    ),
    Rule(
        "QNX-API-051", "error", "Linux kernel sysctl/log API used",
        "_sysctl(), syslog(), get_kernel_syms(), query_module() and "
        "vm86() are Linux kernel management interfaces.",
        "Kernel log and tuning: QNX uses devctl() and the system "
        "consoles; there is no direct equivalent.",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-052", "error", "Linux streams/clone API with no QNX "
        "equivalent used",
        "clone3(), getpmsg()/putpmsg() (STREAMS), vserver() and "
        "security() are Linux-specific interfaces.",
        "No QNX equivalent: clone3 is covered by fork()/posix_spawn(), "
        "STREAMS and vserver have no counterpart.",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-053", "error", "Linux entropy/auxv/perf API used",
        "getrandom(), getauxval(), perf_event_open() and userfaultfd() "
        "are Linux-specific interfaces.",
        "Entropy: read from /dev/urandom on QNX. auxv, perf events and "
        "userfaultfd have no direct QNX 8.0 equivalent.",
        "QNX OS C Library Reference (no entries for these); Porting "
        "Guide syscall matrix",
    ),
    Rule(
        "QNX-API-054", "error", "Linux legacy syscall used",
        "swapon()/swapoff(), bdflush(), sysfs(), _llseek(), "
        "lookup_dcookie(), remap_file_pages(), mq_getsetattr() and "
        "tkill()/tgkill() are legacy Linux syscalls.",
        "None of these exist on QNX 8.0; swap and bdflush have no "
        "counterpart, mq_getsetattr is internal, tkill/tgkill are "
        "covered by pthread_kill()/kill().",
        "QNX OS C Library Reference (no entries for these)",
    ),
    Rule(
        "QNX-API-055", "warning", "GNU libc extension used",
        "dlvsym(), mallinfo2() and qsort_r() are glibc extensions.",
        "qsort_r exists on QNX but with the BSD argument order, not "
        "the GNU one - check the thunk argument positions. dlvsym and "
        "mallinfo2 have no equivalent.",
        "QNX OS C Library Reference (qsort_r); glibc manuals",
    ),
    Rule(
        "QNX-API-056", "warning", "Linux-only open/mmap flag used",
        "O_DIRECT, O_NOATIME, O_PATH, O_TMPFILE, MAP_HUGETLB and "
        "MAP_SHARED_VALIDATE are Linux-specific flags.",
        "Drop the flag or gate it behind an #ifdef: none of these "
        "exist on QNX 8.0. O_DIRECT semantics have no QNX equivalent.",
        "QNX OS C Library Reference (open, mmap); Porting Guide",
    ),
    Rule(
        "QNX-API-057", "error", "direct futex use",
        "futex() and FUTEX_* operations are Linux kernel interfaces; "
        "QNX 8.0 has no futex.",
        "Use pthread_mutex_t with pthread_cond_t, or sem_t; across "
        "processes place them in shared memory with "
        "PTHREAD_PROCESS_SHARED attributes.",
        "QNX OS C Library Reference (pthread_cond_wait, "
        "pthread_mutexattr_setpshared); Porting Guide syscall matrix",
    ),
    Rule(
        "QNX-API-058", "error", "memfd file sealing used",
        "F_ADD_SEALS/F_GET_SEALS are Linux memfd sealing interfaces; "
        "QNX 8.0 has no seal support.",
        "Shared memory on QNX: shm_open(SHM_ANON, ...) + ftruncate() + "
        "mmap(); enforce read-only sharing with an O_RDONLY handle via "
        "shm_create_handle().",
        "QNX OS C Library Reference (shm_open, shm_create_handle)",
    ),
    Rule(
        "QNX-API-059", "error", "Linux Unix-socket peer credentials",
        "SO_PEERCRED, SO_PASSCRED and SCM_CREDENTIALS are Linux socket "
        "interfaces.",
        "Use getpeereid() for the peer uid/gid (no PID); QNX message "
        "passing offers ConnectClientInfo() for client identity.",
        "QNX OS C Library Reference (getpeereid, ConnectClientInfo)",
    ),
    Rule(
        "QNX-API-060", "error", "glibc non-portable thread join",
        "pthread_tryjoin_np(), pthread_timedjoin_np() and "
        "pthread_clockjoin_np() are glibc extensions.",
        "Use pthread_timedjoin() or pthread_timedjoin_monotonic() with "
        "an absolute deadline; note EBUSY on QNX means another thread "
        "is already joining, not 'still running'.",
        "QNX OS C Library Reference (pthread_timedjoin, "
        "pthread_timedjoin_monotonic)",
    ),
    Rule(
        "QNX-FS-001", "error", "sysfs path read",
        "QNX has no Linux-style /sys sysfs; device information is not "
        "available at those paths.",
        "Query devices with devctl() commands or the QNX system "
        "information interfaces (syspage).",
        "QNX Programmer's Guide (system information); Porting Guide",
    ),
]

LINUX_ONLY_HEADERS["sys/syscall.h"] = Rule(
    "QNX-HDR-034", "error", "Linux-only header <sys/syscall.h>",
    "<sys/syscall.h> exposes Linux kernel syscall numbers; none apply to "
    "the QNX 8.0 microkernel.",
    "Call the QNX libc function directly; kernel control goes through "
    "devctl() or the specific QNX API.",
    "QNX OS C Library Reference; Porting Guide",
)
EXTRA_GLIBC_HEADERS["sys/syscall.h"] = LINUX_ONLY_HEADERS["sys/syscall.h"]

for _hdr, _rid, _why in (
    ("sys/sysinfo.h", "QNX-HDR-038", "sysinfo() is a Linux-only interface"),
    ("sys/mount.h", "QNX-HDR-035", "mount(2) is a Linux kernel interface"),
    ("sys/ptrace.h", "QNX-HDR-036", "ptrace is a Linux debugging interface"),
    ("sys/fanotify.h", "QNX-HDR-037", "fanotify is Linux-only"),
):
    _rule = Rule(
        _rid, "error", f"Linux-only header <{_hdr}>",
        f"{_why}; QNX 8.0 does not provide it.",
        "Use the QNX-native mechanism (see QNX-API-039 guidance).",
        "QNX OS C Library Reference; Porting Guide",
    )
    LINUX_ONLY_HEADERS[_hdr] = _rule
    EXTRA_GLIBC_HEADERS[_hdr] = _rule

API_RULES = API_RULES + EXTRA_API_RULES + BATCH3_API_RULES + BATCH5_API_RULES + BATCH6_API_RULES + BATCH7_API_RULES

API_RULES_BY_ID = {r.rule_id: r for r in API_RULES}



BITNESS_RULE = Rule(
    "QNX-64-001", "warning", "pointer stored in a 32-bit type",
    "QNX SDP 8.0 targets are 64-bit only (aarch64le, x86_64): pointers do not "
    "fit in int/unsigned int/long on all hosts.",
    "Use uintptr_t/intptr_t from <stdint.h> for pointer-to-integer casts.",
    "Migrating to QNX OS 8.0: C and C++ applications",
)

BITNESS_ASM_RULE = Rule(
    "QNX-64-002", "warning", "inline assembly",
    "Inline asm is CPU-specific: x86 asm cannot build for aarch64le. QNX 8.0 "
    "targets are 64-bit only but they are not all x86.",
    "Guard asm per-CPU, or replace with C intrinsics.",
    "QNX SDP 8.0 documentation (supported targets)",
)



PLATFORM_GUARD_RULE = Rule(
    "QNX-PLT-001", "error", "platform #if chain has no QNX branch",
    "A platform dispatch chain ending in #error unsupported matches no branch "
    "under __QNX__; the file will fail to compile for QNX 8.0.",
    "Add || defined(__QNX__) to the closest matching branch (QNX networking is "
    "FreeBSD-derived, so the BSD branch is usually nearest).",
    "io-sock User's Guide (FreeBSD-derived stack); QNX Porting Guide",
)
