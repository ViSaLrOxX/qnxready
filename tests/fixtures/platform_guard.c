/* Fixture: platform dispatch chain with no QNX branch. */
#if defined(__linux__)
#include <sys/epoll.h>
#elif defined(__FreeBSD__)
#include <sys/event.h>
#else
#error unsupported platform
#endif

int platform_init(void)
{
    return 0;
}
