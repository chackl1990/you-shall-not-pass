/* Probe Nginx, Puma and the isolated renderer through the private status socket. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(void)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    const char *data = getenv("DATA");
    int n = snprintf(addr.sun_path, sizeof addr.sun_path, "%s/nginx/status.sock",
                     data ? data : "/data");
    if (n < 0 || (size_t)n >= sizeof addr.sun_path)
        return 1;

    static const char request[] = "GET /health HTTP/1.0\r\nConnection: close\r\n\r\n";
    char status[sizeof "HTTP/1.1 204 " - 1];

    /* Bound the entire exchange within Docker's five-second timeout. */
    alarm(4);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr) ||
        send(fd, request, sizeof request - 1, MSG_NOSIGNAL) != sizeof request - 1 ||
        recv(fd, status, sizeof status, MSG_WAITALL) != sizeof status)
        return 1;

    return memcmp(status, "HTTP/1.1 204 ", sizeof status) &&
           memcmp(status, "HTTP/1.0 204 ", sizeof status);
}
