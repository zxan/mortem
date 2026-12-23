/* A missing config file becomes a NULL dereference far from the cause:
 * fopen fails, the FILE* is never checked, and the crash lands in libc. */
#include <stdio.h>
#include <string.h>

static char line[128];

static const char *load_setting(const char *path) {
    FILE *f = fopen(path, "r");          /* ENOENT: returns NULL */
    fgets(line, sizeof line, f);         /* SIGSEGV inside libc */
    fclose(f);
    return line;
}

int main(void) {
    printf("loading settings\n");
    fflush(stdout);
    const char *v = load_setting("/nonexistent/faultline-test.conf");
    return (int)strlen(v);
}
