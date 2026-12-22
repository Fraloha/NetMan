#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>
#define MAC_ADDRESS_LENGTH 8
#pragma once

void hex_dump(const void *data, size_t size);
void reverse(char s[], size_t len);
void print_mac(BYTE *mac_address);
char* get_mac_string(BYTE *mac_address, size_t length);