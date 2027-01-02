// Offline quarantine only. No proxy-port exception and no unsandboxed fallback.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <spawn.h>
#include <sys/stat.h>
#include <string.h>
#include "policy.h"

static int isdevnull(int fd) {
    struct stat st, null;
    return !fstat(fd, &st) && !stat("/dev/null", &null) && st.st_rdev == null.st_rdev;
}

int main(int argc, char **argv) {
    if (argc < 2 || argv[1][0] != '/') return 64;
    // Never pass through existing network connections or broker descriptors.
    for (int i = 0; i < 3; ++i) {
        struct stat st;
        if (fstat(i, &st) || !(S_ISFIFO(st.st_mode) || isatty(i) || S_ISREG(st.st_mode)
            || (S_ISCHR(st.st_mode) && isatty(i) == 0 && isdevnull(i)))) return 65;
    }

    char **args = calloc((size_t)argc + 3, sizeof(char *));
    if (!args) return 66;
    args[0] = "/usr/bin/sandbox-exec";
    args[1] = "-p";
    args[2] = policy;
    for (int i = 1; i < argc; ++i) args[i+2] = argv[i];
    char *env[] = {"PATH=/usr/bin:/bin", "LANG=C", NULL};
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t actions;
    if (posix_spawnattr_init(&attr) || posix_spawn_file_actions_init(&actions)
        || posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT)) return 68;
    for (int i = 0; i < 3; ++i)
        if (posix_spawn_file_actions_addinherit_np(&actions, i)) return 69;
    int err = posix_spawn(NULL, args[0], &actions, &attr, args, env);
    fprintf(stderr, "quarantine unavailable: %s\n", strerror(err));

    return 67;
}
