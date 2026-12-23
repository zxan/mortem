/* Two workers park in blocking calls; the main thread then crashes. The
 * report should show each thread's last call and how long it has waited. */
#include <pthread.h>
#include <unistd.h>

static int p[2];

static void *waiter(void *a) { char c; (void)a; read(p[0], &c, 1); return NULL; }
static void *sleeper(void *a) { (void)a; sleep(30); return NULL; }

int main(void) {
    pthread_t t1, t2;
    pipe(p);
    pthread_create(&t1, NULL, waiter, NULL);
    pthread_create(&t2, NULL, sleeper, NULL);
    usleep(50000);
    *(volatile int *)16 = 1;
    return 0;
}
