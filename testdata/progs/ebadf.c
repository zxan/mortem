/* open() fails, its -1 is used as an fd, the empty buffer is parsed, and the
 * parse result (NULL) is dereferenced. Every step is visible in the history. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

struct cfg { char *port; };

static void parse(char *buf, struct cfg *c) { c->port = strstr(buf, "port="); }

int main(void) {
    char buf[256] = {0};
    struct cfg c;
    int fd = open("/nonexistent/server.ini", O_RDONLY);
    read(fd, buf, sizeof buf - 1);
    parse(buf, &c);
    return c.port[5] - '0';              /* NULL + 5 */
}
