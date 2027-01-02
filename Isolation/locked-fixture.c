// Manual test only: no hostname lookup or address input.
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>

static int denied(int type, int port) {
    int fd = socket(AF_INET, type, 0);
    if (fd < 0) return errno == EACCES || errno == EPERM;
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_port=htons(port),
                               .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int result = connect(fd, (void *)&addr, sizeof(addr));
    int saved = errno;
    close(fd);
    return result < 0 && (saved == EACCES || saved == EPERM);
}

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    int core = atoi(argv[1]), peer = atoi(argv[2]);
    if (!denied(SOCK_STREAM, core) || !denied(SOCK_STREAM, peer) || !denied(SOCK_DGRAM, peer)) return 1;
    if (write(1, "probe", 5) != 5) return 2;
    char c;
    if (read(0, &c, 1) != 1 || c != '!') return 3;
    if (write(1, "ack", 3) != 3) return 4;
    if (read(0, &c, 1) != 0) return 5;
    return denied(SOCK_STREAM, peer) && denied(SOCK_STREAM, core) ? 0 : 6;
}
