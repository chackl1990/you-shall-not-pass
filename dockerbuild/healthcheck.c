/* Process presence only. No sockets, runtime startup, shell or PID files. */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef PROC_ROOT
#define PROC_ROOT "/proc"
#endif

static int read_field(int dir, const char *name, char *buffer, size_t size)
{
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t n = read(fd, buffer, size - 1);
    close(fd);
    if (n <= 0 || (size_t)n == size - 1)
        return 0;
    buffer[n] = '\0';
    return (int)n;
}

/* Linux stat field 2 can contain spaces and closing parentheses. */
static long live_parent(int dir)
{
    char stat[2048];
    if (!read_field(dir, "stat", stat, sizeof stat))
        return -1;
    char *end = strrchr(stat, ')');
    if (!end || end[1] != ' ' || !end[2] || !strchr("RSDI", end[2]) || end[3] != ' ')
        return -1;
    return strtol(end + 4, NULL, 10);
}

enum role { OTHER, MANAGEMENT, PUBLIC, NGINX };

static int app_script(const char *arg, const char *path)
{
    size_t n = strlen(arg), m = strlen(path);
    return n >= m && !strcmp(arg + n - m, path);
}

static enum role identify(int dir)
{
    char args[8192];
    int length = read_field(dir, "cmdline", args, sizeof args);
    if (!length || args[length - 1] != '\0')
        return OTHER;
    int ruby = 0;
    for (char *arg = args; arg < args + length; arg += strlen(arg) + 1) {
        const char *slash = strrchr(arg, '/');
        const char *base = slash ? slash + 1 : arg;
        if (!ruby) {
            if (!strncmp(arg, "nginx: master process ", 22) || !strcmp(base, "nginx"))
                return NGINX;
            ruby = !strcmp(base, "ruby") || (!strncmp(base, "ruby", 4) &&
                   base[4] >= '0' && base[4] <= '9' && !base[4 + strspn(base + 4, "0123456789.")]);
            if (!ruby && strncmp(base, "qemu-", 5))
                return OTHER;
        } else if (!strcmp(arg, "bin/start") || app_script(arg, "/app/bin/start")) {
            return MANAGEMENT;
        } else if (app_script(arg, "/app/bin/portal")) {
            return PUBLIC;
        }
    }
    return OTHER;
}

int main(void)
{
    DIR *proc = opendir(PROC_ROOT);
    if (!proc)
        return 1;
    long management = -1;
    int found = 0;
    /* The master and renderer are both direct children of bin/start, even
     * across management exec and NGINX reload. Do not rely on PID 1. */
    for (int pass = 0; pass < 2; pass++) {
        struct dirent *entry;
        while ((entry = readdir(proc))) {
            if (entry->d_name[0] < '1' || entry->d_name[0] > '9')
                continue;
            int dir = openat(dirfd(proc), entry->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dir < 0)
                continue;
            long parent = live_parent(dir);
            enum role role = parent >= 0 && (!pass || parent == management) ? identify(dir) : OTHER;
            close(dir);
            if (!pass && role == MANAGEMENT) {
                management = strtol(entry->d_name, NULL, 10);
                break;
            }
            if (pass && (role == PUBLIC || role == NGINX))
                found |= 1 << role;
        }
        if (management < 0)
            break;
        if (!pass)
            rewinddir(proc);
    }
    closedir(proc);
    return found == ((1 << PUBLIC) | (1 << NGINX)) ? 0 : 1;
}
