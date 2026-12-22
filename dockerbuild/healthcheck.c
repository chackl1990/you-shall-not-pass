/* Probe Nginx, Puma and the isolated renderer through the private status socket. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Docker measures its interval from completion. Aim at wall-clock seconds
 * 18 and 48 independently each time, so the exchange cannot accumulate drift. */
static int wait_for_slot(void)
{
    struct timespec slot;
    if (clock_gettime(CLOCK_REALTIME, &slot))
        return 1;
    int delay = (48 - slot.tv_sec % 30) % 30;
    if (!delay)
        return 0;
    slot.tv_sec += delay;
    slot.tv_nsec = 0;
    int error;
    do {
        error = clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &slot, NULL);
    } while (error == EINTR);
    return error != 0;
}

int main(int argc, char **argv)
{
    if (argc != 1 && (argc != 2 || strcmp(argv[1], "--scheduled") || wait_for_slot()))
        return 1;

    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    const char *data = getenv("DATA");
    int n = snprintf(addr.sun_path, sizeof addr.sun_path, "%s/nginx/status.sock",
                     data ? data : "/data");
    if (n < 0 || (size_t)n >= sizeof addr.sun_path)
        return 1;

    static const char request[] = "GET /health HTTP/1.0\r\nConnection: close\r\n\r\n";
    char status[sizeof "HTTP/1.1 204 " - 1];

    /* The network deadline starts after the optional sleep. */
    alarm(4);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr) ||
        send(fd, request, sizeof request - 1, MSG_NOSIGNAL) != sizeof request - 1 ||
        recv(fd, status, sizeof status, MSG_WAITALL) != sizeof status)
        return 1;

    return memcmp(status, "HTTP/1.1 204 ", sizeof status) &&
           memcmp(status, "HTTP/1.0 204 ", sizeof status);
}
