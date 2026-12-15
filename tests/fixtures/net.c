/* Fixture used with Makefile.linux: uses sockets so -lsocket must be flagged. */
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int open_listener(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(8080);
    inet_pton(AF_INET, "0.0.0.0", &addr.sin_addr);
    bind(fd, (struct sockaddr *)&addr, sizeof addr);
    listen(fd, 8);
    return accept(fd, NULL, NULL);
}
