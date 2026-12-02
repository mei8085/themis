#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

#include "soter/soter_container.h"
#include <themis/secure_session.h>

static uint8_t client_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x51, 0xf4, 0xaa, 0x72, 0x00, 0x9f, 0x0f, 0x09, 0xce, 0xbe, 0x09, 0x33, 0xc2, 0x5e, 0x9a, 0x05, 0x99, 0x53, 0x9d, 0xb2, 0x32, 0xa2, 0x34, 0x64, 0x7a, 0xde, 0xde, 0x83, 0x8f, 0x65, 0xa9, 0x2a, 0x14, 0x6d, 0xaa, 0x90, 0x01};

static int get_key(const void* id, size_t id_len, void* buf, size_t buf_len, void* user) {
    (void)id; (void)id_len; (void)buf; (void)buf_len; (void)user;
    return -1;
}

int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    /* two pages; second is PROT_NONE so any read past page 0 faults */
    uint8_t* base = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) { perror("mmap"); return 2; }
    if (mprotect(base + page, page, PROT_NONE) != 0) { perror("mprotect"); return 2; }

    /* place a 12-byte TSSC header exactly at the end of the readable page */
    soter_container_hdr_t* hdr = (soter_container_hdr_t*)(base + page - 12);
    memset(hdr, 0, 12);
    memcpy(hdr->tag, "TSSC", 4);
    soter_container_set_data_size(hdr, 0);   /* declares size = 12, i.e. zero data bytes */
    soter_update_container_checksum(hdr);    /* valid CRC over exactly 12 bytes */

    printf("blob bytes at %p..%p, guard page after\n", (void*)hdr, (void*)(base + page - 1));
    fflush(stdout);

    secure_session_user_callbacks_t cb;
    memset(&cb, 0, sizeof(cb));
    cb.get_public_key_for_id = get_key;
    secure_session_t* s = secure_session_create("client", 6, client_priv, sizeof(client_priv), &cb);
    if (!s) { puts("create failed"); return 2; }

    themis_status_t r = secure_session_load(s, hdr, 12, &cb);
    printf("secure_session_load(declared-size=12, supplied=12) -> %d\n", r);
    return 0;
}
