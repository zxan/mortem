#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    pid_t c = fork();
    if (c == 0) {
        char *argv[] = {"/bin/true", NULL};
        execv("/nonexistent/helper", argv);   /* ENOENT, child carries on */
        *(volatile int *)0 = 0;               /* child crashes */
    }
    int st;
    waitpid(c, &st, 0);
    printf("child status %d\n", st);
    return 0;
}
