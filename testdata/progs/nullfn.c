#include <stdio.h>

typedef int (*handler)(int);
static handler table[4];                 /* never initialised */

static int dispatch(int op, int arg) { return table[op](arg); }

int main(void) {
    printf("dispatching\n");
    fflush(stdout);
    return dispatch(2, 7);
}
