// One lifetime, one preselected upstream. Only inherited anonymous pipes.
// stdin/stdout: client. argv: control input, upstream input, upstream output.
// The trusted owner sends 'P' once for a pinned session, then 'H' heartbeats.
// Every other byte (including 'D' for direct) permanently revokes the session.
#include <sys/stat.h>
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>
#include <stdlib.h>
#include <time.h>
#include <signal.h>
#include <limits.h>
#include <errno.h>

#ifndef LEASE_MS
#define LEASE_MS 2000
#endif

static long long now(void) {
    return (long long)(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000);
}

static int descriptor(const char *s) {
    char *end;
    long n = strtol(s, &end, 10);
    return (*end || n < 3 || n > INT_MAX) ? -1 : (int)n;
}

struct stream {
    unsigned char bytes[512];
    size_t offset, length;
};

int main(int argc, char **argv) {
    if (argc != 4) return 64;
    signal(SIGPIPE, SIG_IGN);
    struct pollfd f[5] = {
        {descriptor(argv[1]), POLLIN, 0},
        {0, 0, 0}, {descriptor(argv[3]), 0, 0},
        {descriptor(argv[2]), 0, 0}, {1, 0, 0}
    };
    for (int i = 0; i < 5; ++i) {
        struct stat st;
        int fd = f[i].fd, flags = fcntl(fd, F_GETFL);
        if (flags < 0 || fstat(fd, &st) || !S_ISFIFO(st.st_mode)
            || (flags & O_ACCMODE) != ((i == 2 || i == 4) ? O_WRONLY : O_RDONLY)
            || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) return 65;
        for (int j = 0; j < i; ++j) if (fd == f[j].fd) return 65;
    }
    struct stream streams[2] = {0};
    long long deadline = now() + LEASE_MS;
    int active = 0;
    for (;;) {
        for (int i = 0; i < 2; ++i) {
            f[1+2*i].events = !streams[i].length ? POLLIN : 0;
            f[2+2*i].events = active && streams[i].length ? POLLOUT : 0;
        }
        long long left = deadline - now();
        if (left <= 0) return 2;
        int result = poll(f, 5, (int)left);
        if (result < 0) return 1;
        if (!result || now() >= deadline) return 2;
        for (int i = 0; i < 5; ++i)
            if (f[i].revents & (POLLHUP | POLLERR | POLLNVAL)) return 1;
        if (!active && ((f[1].revents | f[3].revents) & POLLIN)) return 1;
        if (f[0].revents & POLLIN) {

            // Reject queued stale heartbeats, duplicate grants and malformed frames.
            char frame[2];
            if (read(f[0].fd, frame, sizeof frame) != 1) return 1;
            char op = frame[0];
            if (op != (active ? 'H' : 'P')) return 1;
            if (!active) {
                // Release the clients only after the owner observes this acknowledgement.
                if (write(STDERR_FILENO, "READY\n", 6) != 6) return 1;
            }
            active = 1;
            deadline = now() + LEASE_MS;
            continue;
        }
        if (!active) continue;
        for (int i = 0; i < 2; ++i) {
            struct stream *s = &streams[i];
            struct pollfd *in = &f[1+2*i], *out = in+1;
            if (in->revents & POLLIN) {
                ssize_t n = read(in->fd, s->bytes, sizeof s->bytes);
                if (n <= 0) return 1;
                s->offset = 0;
                s->length = (size_t)n;
            } else if (out->revents & POLLOUT) {
                // Recheck revocation before each bounded nonblocking write.
                if (poll(f, 1, 0) != 0) break;
                if (now() >= deadline) return 2;
                ssize_t n = write(out->fd, s->bytes+s->offset, s->length);
                if (n < 0 && errno == EAGAIN) continue;
                if (n <= 0) return 1;
                s->length -= (size_t)n;
                s->offset += (size_t)n;
            }
        }
    }
}
