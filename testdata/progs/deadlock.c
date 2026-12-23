/* The classic lock-order inversion: each thread takes one mutex and waits
 * for the other's. 'faultline snapshot' or 'run --timeout' should name the
 * cycle. */
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static pthread_mutex_t accounts = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t ledger = PTHREAD_MUTEX_INITIALIZER;

static void *transfer(void *arg) {
    (void)arg;
    pthread_mutex_lock(&accounts);
    usleep(50000);
    pthread_mutex_lock(&ledger);      /* waits for audit's lock */
    pthread_mutex_unlock(&ledger);
    pthread_mutex_unlock(&accounts);
    return NULL;
}

static void *audit(void *arg) {
    (void)arg;
    pthread_mutex_lock(&ledger);
    usleep(50000);
    pthread_mutex_lock(&accounts);    /* waits for transfer's lock */
    pthread_mutex_unlock(&accounts);
    pthread_mutex_unlock(&ledger);
    return NULL;
}

int main(void) {
    pthread_t a, b;
    printf("ready\n");
    fflush(stdout);
    pthread_create(&a, NULL, transfer, NULL);
    pthread_create(&b, NULL, audit, NULL);
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    return 0;
}
