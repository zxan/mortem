#include <string.h>
#include <unistd.h>

int main(void) {
    int p[2];
    pipe(p);
    close(p[0]);                         /* nobody will ever read */
    const char *msg = "anyone there?\n";
    write(p[1], msg, strlen(msg));       /* SIGPIPE kills the process */
    return 0;
}
