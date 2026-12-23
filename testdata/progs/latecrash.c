/* Runs for a while, then crashes: a target for 'faultline attach'. With an
 * argument it exits cleanly instead, to test detaching. */
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    printf("ready\n");
    fflush(stdout);
    for (int i = 0; i < 20; i++) {
        int fd = open("/nonexistent/state.db", O_RDONLY);
        if (fd >= 0)
            close(fd);
        usleep(50000);
    }
    if (argc > 1)
        return 7;
    return *(volatile int *)8;
}
