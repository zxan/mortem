#include <string.h>

static void copy_name(const char *src) {
    char name[8];
    strcpy(name, src);                   /* overflows into the canary */
}

int main(void) {
    copy_name("a name far longer than eight bytes");
    return 0;
}
