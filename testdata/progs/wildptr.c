#include <stdint.h>

struct node { struct node *next; int value; };

int main(void) {
    struct node n = { (struct node *)(uintptr_t)0xdeadbeef0000ULL, 1 };
    return n.next->value;                /* far from any mapping */
}
