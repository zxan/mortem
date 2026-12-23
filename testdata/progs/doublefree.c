#include <stdlib.h>
#include <string.h>

struct conn { char *buf; };

static void conn_close(struct conn *c) { free(c->buf); }

int main(void) {
    struct conn c = { malloc(64) };
    strcpy(c.buf, "payload");
    conn_close(&c);
    conn_close(&c);                      /* double free: glibc aborts */
    return 0;
}
