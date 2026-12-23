#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    char buf[64];
    int fd = open("/proc/self/stat", O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    printf("read %zd bytes\n", n);
    return 0;
}
