/* Threads that spawn children with posix_spawn (vfork) and then exit while
 * others are still spawning. Freezing a process whose thread waits on a
 * vfork child used to deadlock the tracer. */
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>

extern char **environ;

static void *spawn(void *arg) {
    (void)arg;
    for (int i = 0; i < 3; i++) {
        pid_t p;
        char *argv[] = {"true", NULL};
        if (posix_spawnp(&p, "true", NULL, NULL, argv, environ) == 0)
            waitpid(p, NULL, 0);
    }
    return NULL;
}

int main(void) {
    pthread_t t[6];
    for (int i = 0; i < 6; i++)
        pthread_create(&t[i], NULL, spawn, NULL);
    for (int i = 0; i < 6; i++)
        pthread_join(t[i], NULL);
    puts("done");
    return 0;
}
