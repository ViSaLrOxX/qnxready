/* Fixture: QNX-native resource manager skeleton that should scan clean. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/resmgr.h>
#include <sys/neutrino.h>

int main(void)
{
    dispatch_t *dpp = dispatch_create();
    resmgr_attr_t resmgr_attr;
    memset(&resmgr_attr, 0, sizeof resmgr_attr);
    uintptr_t token = (uintptr_t)dpp;
    printf("qnx resource manager ready %ju\n", (uintmax_t)token);
    return EXIT_SUCCESS;
}
