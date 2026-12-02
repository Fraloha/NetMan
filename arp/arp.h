#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <stdint.h>
#include "utils.h"
#define MAX_COMMAND_LENGTH 100
#define THREAD_WORKERS 32
#define MAX_HOST_SUBNET 256
#define OFFSET i + batch

#pragma once