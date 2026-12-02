#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>

#include <themis/secure_session.h>

#define SERVER_ID "server"
#define CLIENT_ID "client"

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
static void setup(secure_session_t** c, secure_session_t** s,
                  secure_session_user_callbacks_t* cc, secure_session_user_callbacks_t* sc) {
    static blob ck = {server_pub, sizeof(server_pub)}, sk = {client_pub, sizeof(client_pub)};
    memset(cc, 0, sizeof(*cc)); memset(sc, 0, sizeof(*sc));
    cc->get_public_key_for_id = get_key; cc->user_data = &ck;
    sc->get_public_key_for_id = get_key; sc->user_data = &sk;
    *c = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), cc);
    *s = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), sc);
}

int main(void) {
    /* R1: server recovers after a bogus "finish" message */
    {
        secure_session_user_callbacks_t cc, sc;
        secure_session_t *c, *s;
        uint8_t req[4096], resp[4096], bogus[4096], fin[4096], ack[4096];
        size_t rl = sizeof(req), sl = sizeof(resp), bl = sizeof(bogus), fl = sizeof(fin), al = sizeof(ack);
        setup(&c, &s, &cc, &sc);
        secure_session_generate_connect_request(c, req, &rl);
        printf("R1 server accept -> %d\n", secure_session_unwrap(s, req, rl, resp, &sl));
        secure_session_unwrap(c, resp, sl, fin, &fl);
        memset(bogus, 0xAA, sizeof(bogus));
        printf("R1 bogus input to server -> %d, established=%d\n",
               secure_session_unwrap(s, bogus, 100, ack, &bl), secure_session_is_established(s));
        al = sizeof(ack);
        printf("R1 legit finish AFTER bogus -> %d (send-out=%d)\n",
               secure_session_unwrap(s, fin, fl, ack, &al), THEMIS_SSESSION_SEND_OUTPUT_TO_PEER);
        size_t zero = 0;
        printf("R1 client consumes ack -> %d, established=%d/%d\n",
               secure_session_unwrap(c, ack, al, NULL, &zero),
               secure_session_is_established(c), secure_session_is_established(s));
    }

    /* R2: server stale-rejects its own peer state after a second (duplicate) connect request */
    {
        secure_session_user_callbacks_t cc, sc;
        secure_session_t *c, *s;
        uint8_t req[4096], resp[4096], resp2[4096];
        size_t rl = sizeof(req), sl = sizeof(resp), sl2 = sizeof(resp2);
        setup(&c, &s, &cc, &sc);
        secure_session_generate_connect_request(c, req, &rl);
        printf("R2 accept#1 -> %d\n", secure_session_unwrap(s, req, rl, resp, &sl));
        printf("R2 accept#2 (duplicate request in accept state) -> %d\n",
               secure_session_unwrap(s, req, rl, resp2, &sl2));
    }

    /* R3: client-side second handshake step: does it fail if library state was already advanced
       by a failed transport? simulate by calling proceed twice */
    {
        secure_session_user_callbacks_t cc, sc;
        secure_session_t *c, *s;
        uint8_t req[4096], resp[4096], fin1[4096], fin2[4096];
        size_t rl = sizeof(req), sl = sizeof(resp), f1 = sizeof(fin1), f2 = sizeof(fin2);
        setup(&c, &s, &cc, &sc);
        secure_session_generate_connect_request(c, req, &rl);
        secure_session_unwrap(s, req, rl, resp, &sl);
        themis_status_t a = secure_session_unwrap(c, resp, sl, fin1, &f1);
        themis_status_t b = secure_session_unwrap(c, resp, sl, fin2, &f2);
        printf("R3 client step2 first -> %d (%zu bytes), retry -> %d (%zu bytes), established=%d\n",
               a, f1, b, f2, secure_session_is_established(c));
    }

    /* R4: business message delivered while server established but client not yet */
    {
        secure_session_user_callbacks_t cc, sc;
        secure_session_t *c, *s;
        uint8_t req[4096], resp[4096], fin[4096], ack[4096], biz[4096], out[4096];
        size_t rl = sizeof(req), sl = sizeof(resp), fl = sizeof(fin), al = sizeof(ack), bz = sizeof(biz), ol = sizeof(out);
        setup(&c, &s, &cc, &sc);
        secure_session_generate_connect_request(c, req, &rl);
        secure_session_unwrap(s, req, rl, resp, &sl);
        secure_session_unwrap(c, resp, sl, fin, &fl);
        /* server consumes finish, is established, emits ack; client has NOT consumed ack */
        secure_session_unwrap(s, fin, fl, ack, &al);
        printf("R4 server established=%d client established=%d\n",
               secure_session_is_established(s), secure_session_is_established(c));
        /* server now wraps a business message while client is still negotiating */
        themis_status_t wr = secure_session_wrap(s, "biz", 3, biz, &bz);
        printf("R4 server wrap -> %d\n", wr);
        themis_status_t cr = secure_session_unwrap(c, biz, bz, out, &ol);
        printf("R4 client unwrap of business BEFORE ack -> %d (INVALID_SIGNATURE=%d)\n",
               cr, THEMIS_INVALID_SIGNATURE);
    }
    return 0;
}
