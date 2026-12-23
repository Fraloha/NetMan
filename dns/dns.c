#include "dns.h"
#include "utils/utils.h"
#include <stdio.h>

size_t reverse_DNS(IPAddr address, char *name_buffer, size_t buffer_len) {
    //DNS query
    unsigned short int header[6];
    const char *label_in_addr = "in-addr";
    const char *label_arpa = "arpa";
    char name[16];
    char q_name[30];

    inet_ntop(AF_INET, &address, name, 16);

    char *first_octet = strtok(name, ".");
    char *second_octet = strtok(NULL, ".");
    char *third_octet = strtok(NULL, ".");
    char *fourth_octet = strtok(NULL, ".");

    q_name[0] = strlen(fourth_octet);
    memcpy(q_name + 1, fourth_octet, q_name[0]);
    q_name[q_name[0] + 1] = strlen(third_octet);
    memcpy(q_name + q_name[0] + 2, third_octet, q_name[q_name[0] + 1]);
    q_name[q_name[0] + q_name[0] + 2] = strlen(second_octet);
    memcpy(q_name + q_name[0] + q_name[q_name[0] + 2] + 1, second_octet, q_name[q_name[0] + q_name[q_name[0] + 2] + 1]);
    q_name[q_name[0] + q_name[q_name[0] + 2] + 1] = strlen(first_octet);
    memcpy(q_name + q_name[0] + q_name[q_name[0] + q_name[q_name[0] + 2] + 1] + 1, first_octet, q_name[q_name[0] + q_name[q_name[0] + 2] + 1]);


    //Adding the labels to the name buffer.
    uint8_t offset = strlen(label_in_addr);
    name[15] = offset;
    memcpy(name + 16, label_in_addr, name[15]);

    offset += strlen(label_arpa) + 1; // +1 for the length byte of the label_arpa
    name[16 + offset] = strlen(label_arpa);
    memcpy(name + 17 + offset, label_arpa, name[16 + offset]);

    //Building it up
    header[0] = htons(100);         //ID
    header[1] = htons(1 << 8);      //Flags
    header[2] = htons(1);           //QDCOUNT
    header[3] = htons(0);           //ANCOUNT
    header[4] = htons(0);           //NSCOUNT
    header[5] = htons(0);           //ARCOUNT

    //Building the QTYPE e QCLASS.
    short int q_type = htons(12);
    short int q_class = htons(1);

    printf("Header:\n");
    hex_dump(header, sizeof(header));
    printf("Payload:\n");
    hex_dump(name, 30);
    

    //Temporary: remove these casts when the values get used.
    (void) header;
    (void) q_type;
    (void) q_class;
    (void) name_buffer;
    (void) buffer_len;

    return 0;
}