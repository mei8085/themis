#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include <themis/secure_session.h>

#define SERVER_ID "server"
#define CLIENT_ID "client"

static uint8_t client_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x13, 0x8b, 0xdf, 0x0c, 0x02, 0x1f, 0x09, 0x88, 0x39, 0xd9, 0x73, 0x3a, 0x84, 0x8f, 0xa8, 0x50, 0xd9, 0x2b, 0xed, 0x3d, 0x38, 0xcf, 0x1d, 0xd0, 0xce, 0xf4, 0xae, 0xdb, 0xcf, 0xaf, 0xcb, 0x6b, 0xa5, 0x4a, 0x08, 0x11, 0x21};
static uint8_t client_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x51, 0xf4, 0xaa, 0x72, 0x00, 0x9f, 0x0f, 0x09, 0xce, 0xbe, 0x09, 0x33, 0xc2, 0x5e, 0x9a, 0x05, 0x99, 0x53, 0x9d, 0xb2, 0x32, 0xa2, 0x34, 0x64, 0x7a, 0xde, 0xde, 0x83, 0x8f, 0x65, 0xa9, 0x2a, 0x14, 0x6d, 0xaa, 0x90, 0x01};
static uint8_t server_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x49, 0x87, 0x04, 0x6b, 0x00, 0xf2, 0x06, 0x07, 0x7d, 0xc7, 0x1c, 0x59, 0xa1, 0x8f, 0x39, 0xfc, 0x94, 0x81, 0x3f, 0x9e, 0xc5, 0xba, 0x70, 0x6f, 0x93, 0x08, 0x8d, 0xe3, 0x85, 0x82, 0x5b, 0xf8, 0x3f, 0xc6, 0x9f, 0x0b, 0xdf};
static uint8_t server_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x75, 0x58, 0x33, 0xd4, 0x02, 0x12, 0xdf, 0x1f, 0xe9, 0xea, 0x48, 0x11, 0xe1, 0xf9, 0x71, 0x8e, 0x24, 0x11, 0xcb, 0xfd, 0xc0, 0xa3, 0x6e, 0xd6, 0xac, 0x88, 0xb6, 0x44, 0xc2, 0x9a, 0x24, 0x84, 0xee, 0x50, 0x4c, 0x3e, 0xa0};

typedef struct { const uint8_t* key; size_t len; int has_send; } blob;
static int get_key(const void* id, size_t id_len, void* buf, size_t buf_len, void* user) {
    blob* k = user; (void)id; (void)id_len;
    if (k->len > buf_len) return -1;
    memcpy(buf, k->key, k->len); return 0;
}
static ssize_t on_send_ok(const uint8_t* d, size_t n, void* u) { (void)d; (void)u; return (ssize_t)n; }

static void setup(secure_session_t** c, secure_session_t** s, blob* ck, blob* sk,
                  secure_session_user_callbacks_t* cc, secure_session_user_callbacks_t* sc) {
    ck->key = server_pub; ck->len = sizeof(server_pub); ck->has_send = 1;
    sk->key = client_pub; sk->len = sizeof(client_pub); sk->has_send = 1;
    memset(cc, 0, sizeof(*cc)); memset(sc, 0, sizeof(*sc));
    cc->send_data = on_send_ok; cc->get_public_key_for_id = get_key; cc->user_data = ck;
    sc->send_data = on_send_ok; sc->get_public_key_for_id = get_key; sc->user_data = sk;
    *c = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), cc);
    *s = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), sc);
}

int main(void) {
    blob ck, sk; secure_session_user_callbacks_t cc, sc; secure_session_t *c, *s;
    setup(&c, &s, &ck, &sk, &cc, &sc);
    uint8_t req[4096], resp[4096], fin[4096], ack[4096];
    size_t rl = sizeof(req), sl = sizeof(resp), fl = sizeof(fin), al = sizeof(ack);
    secure_session_generate_connect_request(c, req, &rl);
    secure_session_unwrap(s, req, rl, resp, &sl);
    secure_session_unwrap(c, resp, sl, fin, &fl);
    secure_session_unwrap(s, fin, fl, ack, &al);
    secure_session_unwrap(c, ack, al, NULL, &(size_t){0});
    printf("established=%d/%d\n", secure_session_is_established(c), secure_session_is_established(s));

    /* remove send callback: send() will fail with TRANSPORT_ERROR=20 */
    cc.send_data = NULL;
    char msg20[20]; memset(msg20, 'A', 20);
    ssize_t r = secure_session_send(c, msg20, 20);
    printf("send(20-byte msg) with no transport -> %zd  (input len=20, TRANSPORT=%d)  => %s\n",
           r, THEMIS_SSESSION_TRANSPORT_ERROR,
           (r == (ssize_t)20) ? "INDISTINGUISHABLE from success" : "distinguishable");

    char msg5[5]; memset(msg5, 'B', 5);
    ssize_t r5 = secure_session_send(c, msg5, 5);
    printf("send(5-byte msg) with no transport -> %zd (TRANSPORT=%d)\n", r5, THEMIS_SSESSION_TRANSPORT_ERROR);
    cc.send_data = on_send_ok;
    return 0;
}
