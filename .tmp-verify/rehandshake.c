#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include <themis/secure_session.h>
#include "themis/secure_session_t.h"

#define SERVER_ID "server"
#define CLIENT_ID "client"
#define CLIENT2_ID "client-2"

static uint8_t client_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x13, 0x8b, 0xdf, 0x0c, 0x02, 0x1f, 0x09, 0x88, 0x39, 0xd9, 0x73, 0x3a, 0x84, 0x8f, 0xa8, 0x50, 0xd9, 0x2b, 0xed, 0x3d, 0x38, 0xcf, 0x1d, 0xd0, 0xce, 0xf4, 0xae, 0xdb, 0xcf, 0xaf, 0xcb, 0x6b, 0xa5, 0x4a, 0x08, 0x11, 0x21};
static uint8_t client_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x51, 0xf4, 0xaa, 0x72, 0x00, 0x9f, 0x0f, 0x09, 0xce, 0xbe, 0x09, 0x33, 0xc2, 0x5e, 0x9a, 0x05, 0x99, 0x53, 0x9d, 0xb2, 0x32, 0xa2, 0x34, 0x64, 0x7a, 0xde, 0xde, 0x83, 0x8f, 0x65, 0xa9, 0x2a, 0x14, 0x6d, 0xaa, 0x90, 0x01};
static uint8_t server_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x49, 0x87, 0x04, 0x6b, 0x00, 0xf2, 0x06, 0x07, 0x7d, 0xc7, 0x1c, 0x59, 0xa1, 0x8f, 0x39, 0xfc, 0x94, 0x81, 0x3f, 0x9e, 0xc5, 0xba, 0x70, 0x6f, 0x93, 0x08, 0x8d, 0xe3, 0x85, 0x82, 0x5b, 0xf8, 0x3f, 0xc6, 0x9f, 0x0b, 0xdf};
static uint8_t server_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x75, 0x58, 0x33, 0xd4, 0x02, 0x12, 0xdf, 0x1f, 0xe9, 0xea, 0x48, 0x11, 0xe1, 0xf9, 0x71, 0x8e, 0x24, 0x11, 0xcb, 0xfd, 0xc0, 0xa3, 0x6e, 0xd6, 0xac, 0x88, 0xb6, 0x44, 0xc2, 0x9a, 0x24, 0x84, 0xee, 0x50, 0x4c, 0x3e, 0xa0};

typedef struct { const uint8_t* key; size_t len; } blob;
static int get_key(const void* id, size_t id_len, void* buf, size_t buf_len, void* user) {
    blob* k = user; (void)id; (void)id_len;
    if (k->len > buf_len) return -1;
    memcpy(buf, k->key, k->len); return 0;
}

static secure_session_t* mk(const char* id, const uint8_t* priv, size_t privlen, secure_session_user_callbacks_t* cb) {
    return secure_session_create(id, strlen(id), priv, privlen, cb);
}
static void dump_id(const char* who, secure_session_t* s) {
    uint8_t out[128]; size_t ol = sizeof(out);
    themis_status_t r = secure_session_get_remote_id(s, out, &ol);
    printf("  %s remote id: status=%d len=%zu", who, r, ol);
    if (r == THEMIS_SUCCESS && ol) { printf(" id='"); for (size_t i=0;i<ol;i++) putchar(out[i]); printf("'"); }
    printf(" (peer.id_length=%zu)\n", s->peer.id_length);
}

int main(void) {
    blob ck = {server_pub, sizeof(server_pub)};
    blob sk = {client_pub, sizeof(client_pub)};
    secure_session_user_callbacks_t cc = {0}, sc = {0}, cc2 = {0};
    cc.get_public_key_for_id = get_key; cc.user_data = &ck;
    cc2.get_public_key_for_id = get_key; cc2.user_data = &ck;
    sc.get_public_key_for_id = get_key; sc.user_data = &sk;

    secure_session_t* c1 = mk(CLIENT_ID, client_priv, sizeof(client_priv), &cc);
    secure_session_t* c2 = mk(CLIENT2_ID, client_priv, sizeof(client_priv), &cc2);
    secure_session_t* s = mk(SERVER_ID, server_priv, sizeof(server_priv), &sc);

    uint8_t req[4096], resp[4096], fin[4096], ack[4096];
    size_t rl = sizeof(req), sl = sizeof(resp), fl = sizeof(fin), al = sizeof(ack);

    /* handshake 1 with client-1 */
    secure_session_generate_connect_request(c1, req, &rl);
    secure_session_unwrap(s, req, rl, resp, &sl);
    secure_session_unwrap(c1, resp, sl, fin, &fl);
    secure_session_unwrap(s, fin, fl, ack, &al);
    secure_session_unwrap(c1, ack, al, NULL, &(size_t){0});
    printf("H1 established=%d; server sees:\n", secure_session_is_established(s));
    dump_id("server", s);

    /* complete-handshake 2 with client-2 on the SAME server object */
    rl = sizeof(req); sl = sizeof(resp); fl = sizeof(fin); al = sizeof(ack);
    secure_session_generate_connect_request(c2, req, &rl);
    printf("H2 server accepts second request -> %d\n", secure_session_unwrap(s, req, rl, resp, &sl));
    printf("H2 server sees AFTER accept (before finish):\n");
    dump_id("server", s);
    secure_session_unwrap(c2, resp, sl, fin, &fl);
    printf("H2 server finish -> %d\n", secure_session_unwrap(s, fin, fl, ack, &al));
    printf("H2 server sees AFTER finish:\n");
    dump_id("server", s);
    secure_session_unwrap(c2, ack, al, NULL, &(size_t){0});
    printf("H2 established=%d/%d\n", secure_session_is_established(c2), secure_session_is_established(s));

    /* can old client-1's ciphertext still open on this server? (different session) */
    printf("H2 note: server state_handler != NULL during H2 accept means is_established()==0\n");
    return 0;
}
