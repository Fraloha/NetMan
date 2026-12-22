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

void print_mac(BYTE *mac_address) {
    for (long unsigned int i = 0; i < MAC_ADDRESS_LENGTH; i++) {
            printf("%02X", (unsigned int) *(mac_address + i));
            if (i < MAC_ADDRESS_LENGTH - 1) {
                printf("-");
            }
    }
}

char* get_mac_string(BYTE *mac_address, size_t length) {

    if (length == 0)
        return "N/A";

    char *string = calloc(32, sizeof(char));
    char buffer[3];
    for (long unsigned int i = 0; i < length; i++) {
            sprintf(buffer, "%02X", (unsigned int) *(mac_address + i));
            strcat(string, buffer);
            if (i < length - 1) {
                //sprintf(string + i + 1, "-");
                strcat(string, "-");
            }
    }
    return string;
}