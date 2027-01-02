// No socket operations. Query the current OS policy only, never use this as a release gate.
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdlib.h>
static int inspect(int expected) {
    int (*check)(pid_t, const char *, int, ...) = dlsym(RTLD_DEFAULT, "sandbox_check");
    if (!check) return 2;
    const char *ops[] = {"network-outbound", "network-inbound", "network-bind", "mach-lookup"};
    for (int i=0; i<4; ++i) {
        int result = check(getpid(), ops[i], 0);

        if (result != expected) return 3;
    }
    return 0;
}
int main(int argc, char **argv) {
    if (argc == 2) return inspect(0);
    if (inspect(1)) return 4;
    if (argc == 3) { puts("PASS"); return 0; }
    puts("locked");
    fflush(stdout);
    if (getchar() != 'x' || inspect(1)) return 5;
    pid_t pid = fork();
    if (pid < 0) return 6;
    if (!pid) _exit(inspect(1));
    int status;
    if (waitpid(pid, &status, 0) != pid || status != 0) return 7;
    execl(argv[0], argv[0], "check", "again", NULL);
    return 8;
}
