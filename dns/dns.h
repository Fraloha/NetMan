#include <stdlib.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <string.h>
#include <stdint.h>
#pragma once

size_t reverse_DNS(IPAddr address, char *name_buffer, size_t buffer_len);