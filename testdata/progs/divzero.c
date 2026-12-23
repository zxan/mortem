#include <stdlib.h>

static int average(const int *v, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += v[i];
    return s / n;                        /* n == 0 */
}

int main(int argc, char **argv) {
    (void)argv;
    int v[1] = {5};
    return average(v, argc - 1);
}
