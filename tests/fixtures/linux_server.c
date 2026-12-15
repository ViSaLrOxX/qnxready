/* Fixture: Linux-first code that must NOT pass a QNX 8.0 scan cleanly. */
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/timerfd.h>
#include <sys/sendfile.h>
#include <execinfo.h>
#include <features.h>
#include <byteswap.h>
#include <endian.h>
#include <linux/netlink.h>
#include <sys/errno.h>
#include <pthread.h>

int main(void)
{
    int ep = epoll_create1(0);
    struct epoll_event ev;
    epoll_ctl(ep, EPOLL_CTL_ADD, 0, &ev);
    epoll_wait(ep, &ev, 1, -1);
    int ifd = inotify_init();
    inotify_add_watch(ifd, "/tmp", IN_MODIFY);
    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    timerfd_settime(tfd, 0, NULL, NULL);
    sendfile(1, 0, NULL, 4096);
    prctl(PR_SET_NAME, "worker");
    pthread_set_name_np(pthread_self(), "worker");
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    send(0, "x", 1, MSG_NOSIGNAL);
    uint32_t v = bswap_32(42);
    pid_t pid = fork();
    (void)pid;
    unsigned int addr = (unsigned int)p;
    printf("%u %lu\n", addr, v);
    return 0;
}
