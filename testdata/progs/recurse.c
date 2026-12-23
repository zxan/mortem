/* Unbounded recursion: the stack runs into its guard page. */
#include <stdio.h>

static unsigned long walk(unsigned long depth, volatile char *prev) {
    volatile char frame[512];
    frame[0] = (char)depth;
    frame[511] = prev ? prev[0] : 0;
    return walk(depth + 1, frame) + frame[1];
}

int main(void) {
    printf("%lu\n", walk(0, NULL));
    return 0;
}
