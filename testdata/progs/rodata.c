#include <ctype.h>

static void shout(char *s) { for (; *s; s++) *s = toupper((unsigned char)*s); }

int main(void) {
    char *msg = (char *)"quiet please";  /* string literal: read-only */
    shout(msg);
    return 0;
}
