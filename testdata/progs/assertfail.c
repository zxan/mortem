#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static int checked_div(int a, int b) {
    assert(b != 0 && "divisor must be non-zero");
    return a / b;
}

int main(int argc, char **argv) {
    int d = argc > 1 ? atoi(argv[1]) : 0;
    printf("result %d\n", checked_div(10, d));
    return 0;
}
