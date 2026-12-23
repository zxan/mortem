/* SIGSEGV sent with kill(2): no fault happened, and no address exists. */
#include <signal.h>
#include <unistd.h>

int main(void) {
    kill(getpid(), SIGSEGV);
    return 0;
}
