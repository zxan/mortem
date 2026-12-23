/* One thread closes a descriptor another thread is still using: the reader
 * gets EBADF, treats the failed read as end-of-data, and the consumer then
 * dereferences a record that was never filled in. */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int fds[2];
static char *record;

static void *closer(void *arg) {
    (void)arg;
    usleep(20000);
    close(fds[0]);                       /* the bug: reader still needs it */
    return NULL;
}

static void *reader(void *arg) {
    (void)arg;
    char buf[64];
    usleep(40000);
    ssize_t n = read(fds[0], buf, sizeof buf);   /* EBADF */
    if (n > 0) {
        record = malloc(n + 1);
        memcpy(record, buf, n);
        record[n] = 0;
    }
    return NULL;
}

int main(void) {
    pthread_t a, b;
    pipe(fds);
    write(fds[1], "hello", 5);
    pthread_create(&a, NULL, closer, NULL);
    pthread_create(&b, NULL, reader, NULL);
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    return record[0];                    /* NULL */
}
