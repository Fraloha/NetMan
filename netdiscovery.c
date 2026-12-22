#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>
#include <stdint.h>
#include "dns/dns.h"
#include "utils/utils.h"
#include "arp/arp.h"


void show_info(IP_ADAPTER_ADDRESSES *adapter) {
    char IPV4[16];

    while (adapter != NULL) {
        printf("Adapter Name: %s\n", adapter->AdapterName);
        wprintf(L"Description: %ls\n", (wchar_t *)adapter->Description);

        
        PIP_ADAPTER_UNICAST_ADDRESS addressCursor = adapter->FirstUnicastAddress;
        if (addressCursor != NULL) addressCursor = addressCursor->Next; //Skipping 0.0.0.0 address.

        printf("IP address: ");
        while (addressCursor != NULL) {
            struct sockaddr_in *sa_in = (struct sockaddr_in *) addressCursor->Address.lpSockaddr;

            if (sa_in->sin_family == AF_INET) {
                inet_ntop(AF_INET, &sa_in->sin_addr, IPV4, 16);
                printf("%s\n", IPV4);
            }

            addressCursor = addressCursor->Next;
        }


        printf("MAC Address: ");
        print_mac(adapter->PhysicalAddress);
        printf("\n");
        printf("MAC Address: ");
        char *mac_string = get_mac_string(adapter->PhysicalAddress, adapter->PhysicalAddressLength);
        printf("%s\n", mac_string);
        
        printf("\n\n");
        adapter = adapter->Next;
    }
}

void print_help() {
    printf("Usage: netdiscovery [options]\n");
    printf("Options:\n");
    printf("  -h, --help                Show this help message and exit\n");
    printf("  -show-interfaces          Show information about network interfaces\n");
    printf("  -interface <IP_ADDRESS>   Specify the source IP address for ARP sweep\n");
    printf("  -arp-sweep                Perform an ARP sweep on the specified interface\n");
    printf("  -mt                       Use multi-threading for ARP sweep (optional)\n");
}

short int *create_DNS_packet();



int main(int argc, char *argv[]) {
    
    IP_ADAPTER_ADDRESSES *adapterAddresses = NULL;
    IP_ADAPTER_ADDRESSES *adapterCursor = NULL;
    ULONG outBufLen = 15000; // Initial buffer size for adapter information.
    const char *interfaceAddress = NULL;

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("Errore inizializzazione Winsock.\n");
        return 1;
    }

    adapterAddresses = (IP_ADAPTER_ADDRESSES *)malloc(outBufLen);
    if (adapterAddresses == NULL) {
        printf("Error allocating adapter buffer.\n");
        return 1;
    }


    ULONG adapterErrorCode;
    do{

        adapterErrorCode = GetAdaptersAddresses(AF_UNSPEC, 0, NULL, adapterAddresses, &outBufLen);

        if (adapterErrorCode == ERROR_BUFFER_OVERFLOW){
            adapterAddresses = (IP_ADAPTER_ADDRESSES *) realloc(adapterAddresses, outBufLen);
        }
        
        if (adapterErrorCode != ERROR_SUCCESS && adapterErrorCode != ERROR_BUFFER_OVERFLOW) {
            printf("An error occured!\nAdapter error code : %ld\nTerminating the process...", adapterErrorCode);
            free(adapterAddresses);
            WSACleanup();
            return -1;
        }

    } while (adapterErrorCode != ERROR_SUCCESS);

    adapterCursor = adapterAddresses;

    if (argc == 1 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) print_help();
    else if (argc == 2 && strcmp(argv[1], "-show-interfaces") == 0) show_info(adapterCursor);
    else if (argc >= 3 && strcmp(argv[1], "-interface") == 0) {
        interfaceAddress = argv[2];
        char IPV4[16];
        int subnet_prefix = -1;

        //Zeroing the IPV4 buffer array
        memset(IPV4, 0, 16 * sizeof(char));

        while (adapterCursor != NULL) {

            PIP_ADAPTER_UNICAST_ADDRESS addressCursor = adapterCursor->FirstUnicastAddress;
            if (addressCursor != NULL) 
                addressCursor = addressCursor->Next; //Skipping 0.0.0.0 address.
            else break;
            
            while (addressCursor != NULL) {
                struct sockaddr_in *sa_in = (struct sockaddr_in *) addressCursor->Address.lpSockaddr;
                inet_ntop(AF_INET, &sa_in->sin_addr, IPV4, 16);
                if (strcmp(IPV4, interfaceAddress) == 0) {
                    subnet_prefix = addressCursor->OnLinkPrefixLength;
                    break;
                }
                //Next address
                addressCursor = addressCursor->Next;
            }

            if (subnet_prefix != -1)
                break;
            adapterCursor = adapterCursor->Next;
        }
        IPAddr addr;
        char name[30];
        inet_pton(AF_INET, interfaceAddress, &addr);
        reverse_DNS(addr, name, 30);

        if (subnet_prefix == -1)
            printf("An adapter with this address does not exist in the current computer.\n\n");
        else if (argc == 4 && strcmp(argv[3], "-arp-sweep") == 0)
            ARP_sweep_seq(interfaceAddress, subnet_prefix);
        else if (argc == 5 && strcmp(argv[3], "-arp-sweep") == 0 && strcmp(argv[4], "-mt") == 0)
            ARP_sweep(interfaceAddress, subnet_prefix);
    } else printf("Invalid command or option. Use -h or --help for usage information.\n");


    free(adapterAddresses);
    WSACleanup();
    return 0;
}