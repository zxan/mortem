/* Built with -O2 and no frame pointers by the tests: the crash sits in code
 * inlined two levels deep, below a non-inlined recursive chain. */
#include <stdio.h>
#include <stdlib.h>

struct item { int key; struct item *next; };

static inline int key_of(const struct item *it) { return it->key; }

static inline int sum_two(const struct item *a) { return key_of(a) + key_of(a->next); }

__attribute__((noinline)) static int descend(const struct item *it, int depth) {
    if (depth == 0)
        return sum_two(it);
    return descend(it, depth - 1) + 1;
}

int main(int argc, char **argv) {
    struct item *head = calloc(1, sizeof *head);   /* head->next == NULL */
    head->key = argc;
    printf("%d\n", descend(head, argc + 3));
    return 0;
}
