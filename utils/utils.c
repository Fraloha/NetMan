#include "utils.h"

void hex_dump(const void *data, size_t size) {
    const unsigned char *byte_data = (const unsigned char *)data;
    for (size_t i = 0; i < size; i++) {
        printf("%02X ", byte_data[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n");
        }
    }
    if (size % 16 != 0) {
        printf("\n");
    }
}

void reverse(char s[], size_t len) {
    if (len < 2) return;
    len--;

    for (size_t i = 0; i < len / 2; i++) {
        char tmp = s[i];
        s[i] = s[len - 1 - i];
        s[len - 1 - i] = tmp;
    }
}