#include "arp.h"

typedef struct {
    IPAddr target;
    IPAddr src;
    BYTE mac[MAC_ADDRESS_LENGTH];
    BOOL found;
} RECORD_NETWORK_DATA;

RECORD_NETWORK_DATA info[MAX_HOST_SUBNET - 1];

DWORD WINAPI ArpSweepThread(LPVOID param) {
    ULONG length = MAC_ADDRESS_LENGTH;
    RECORD_NETWORK_DATA *data = (RECORD_NETWORK_DATA *)param;

    int res = SendARP(data->target, data->src, (PULONG)data->mac, &length);

    if (res == NO_ERROR)  data->found = TRUE;
    else data->found = FALSE;

    return data->found;
}

void ARP_sweep_seq(const char *srcIP, int subnet_prefix) {
    IPAddr src;
    char ipStr[INET_ADDRSTRLEN]; 

    inet_pton(AF_INET, srcIP, &src);
    unsigned int subnet_mask = (0xFFFFFFFF << (32 - subnet_prefix)) & 0xFFFFFFFF;
    IPAddr start_ip = htonl(ntohl(src) & subnet_mask);
    unsigned int current_host = ntohl(start_ip);

    uint64_t total_hosts = (1ULL << (32 - subnet_prefix)) - 2;
    
    for(uint64_t i = 1; i <= total_hosts; i++) {
        IPAddr target = htonl(current_host + i);
        BYTE *mac_addr = malloc(sizeof(char) * MAC_ADDRESS_LENGTH);
        ULONG length = MAC_ADDRESS_LENGTH;

        int res = SendARP(target, src, (PULONG)mac_addr, &length);
        if (res == NO_ERROR) {
            inet_ntop(AF_INET, &target, ipStr, INET_ADDRSTRLEN);
            printf("Host : %s\t", ipStr);
            print_mac(mac_addr);
            printf("\n");
        }
        free(mac_addr);
    }
}

void ARP_sweep(const char *srcIP, int subnet_prefix) {
    IPAddr src;
    char ipStr[INET_ADDRSTRLEN];

    inet_pton(AF_INET, srcIP, &src);
    unsigned int subnet_mask = (0xFFFFFFFF << (32 - subnet_prefix)) & 0xFFFFFFFF;
    IPAddr start_ip = htonl(ntohl(src) & subnet_mask);

    unsigned int current_host = ntohl(start_ip);
    uint64_t total_hosts = (1ULL << (32 - subnet_prefix)) - 2;

    uint64_t thread_workers = 0;

    if (total_hosts < THREAD_WORKERS) thread_workers = total_hosts;
    else thread_workers = THREAD_WORKERS;

    for(uint64_t batch = 1; batch <= total_hosts; batch+=thread_workers) {
        HANDLE *t = calloc(thread_workers, sizeof(HANDLE));
        for(uint64_t i = 0; i < thread_workers; i++) {
            if (OFFSET > total_hosts) break;

            IPAddr target = htonl(current_host + OFFSET);

            info[OFFSET].src = src;
            info[OFFSET].target = target;

            t[i] = CreateThread(NULL, 0, ArpSweepThread, &info[OFFSET], 0, NULL);
        }

        //Closing all the threads.
        for(uint64_t i = 0; i < thread_workers; i++) {

            if (t[i] == NULL)  continue;

            WaitForSingleObject(t[i], INFINITE);
            CloseHandle(t[i]);

            if (info[OFFSET].found == TRUE) {
                inet_ntop(AF_INET, &(info[OFFSET].target), ipStr, INET_ADDRSTRLEN);
                printf("Host : %s\t", ipStr);
                print_mac(info[OFFSET].mac);
                printf("\n");
            }
        }
        free(t);
    }
}
