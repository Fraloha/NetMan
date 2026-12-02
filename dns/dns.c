#include "dns.h"
#include "utils/utils.h"

size_t reverse_DNS(IPAddr address, char *name_buffer, size_t buffer_len) {
    //DNS query
    unsigned short int header[6];
    char host_name[30] = "arpa.in-addr.";
    char IP[16];

    //Creating the QNAME
    inet_ntop(AF_INET, &address, IP, 16);
    strcat(host_name, IP);

    //Reversing the string.
    reverse(host_name, 30);

    //Building it up
    header[0] = htons(100);         //ID
    header[1] = htons(1 << 8);      //Flags
    header[2] = htons(1);           //QDCOUNT
    header[3] = htons(0);           //ANCOUNT
    header[4] = htons(0);           //NSCOUNT
    header[5] = htons(0);           //ARCOUNT

    //Building the QNAME.
    unsigned int offset = 0;
    //uint16_t *word_data = calloc(strlen(host_name) + 2, sizeof(uint16_t));
    char *tokens = strtok(host_name, ".");
    uint8_t *data = calloc(strlen(host_name), sizeof(uint8_t));

    while (tokens != NULL) {
        unsigned int i = 0;

        data[offset] = (uint8_t) strlen(tokens);
        for (i = 0; i < data[offset]; i++) {
            data[offset + i] = (uint8_t) tokens[i];
        }
        offset += i;
        tokens = strtok(NULL, ".");
    }
    data[offset + 1] = 0;

    //Building the QTYPE e QCLASS.
    short int q_type = htons(12);
    short int q_class = htons(1);

    hex_dump(header, sizeof(header));
    hex_dump(data, sizeof(char) * strlen(host_name));
    

    //Temporary: remove these casts when the values get used.
    (void) header;
    (void) q_type;
    (void) q_class;
    (void) name_buffer;
    (void) buffer_len;

    return 0;
}