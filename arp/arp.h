#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <stdint.h>
#include "../utils/utils.h"
#define MAX_COMMAND_LENGTH 100
#define THREAD_WORKERS 32
#define MAX_HOST_SUBNET 256
#define OFFSET i + batch

#pragma once

typedef struct {
    IPAddr target;
    IPAddr src;
    BYTE mac[MAC_ADDRESS_LENGTH];
    BOOL found;
} RECORD_NETWORK_DATA;

DWORD WINAPI ArpSweepThread(LPVOID param);
void ARP_sweep_seq(const char *srcIP, int subnet_prefix);
void ARP_sweep(const char *srcIP, int subnet_prefix);
