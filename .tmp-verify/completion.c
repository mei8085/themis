#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include <themis/secure_session.h>
#include "themis/secure_session_t.h"

#define SERVER_ID "server"
#define CLIENT_ID "client"

static uint8_t client_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x13, 0x8b, 0xdf, 0x0c, 0x02, 0x1f, 0x09, 0x88, 0x39, 0xd9, 0x73, 0x3a, 0x84, 0x8f, 0xa8, 0x50, 0xd9, 0x2b, 0xed, 0x3d, 0x38, 0xcf, 0x1d, 0xd0, 0xce, 0xf4, 0xae, 0xdb, 0xcf, 0xaf, 0xcb, 0x6b, 0xa5, 0x4a, 0x08, 0x11, 0x21};
static uint8_t client_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x51, 0xf4, 0xaa, 0x72, 0x00, 0x9f, 0x0f, 0x09, 0xce, 0xbe, 0x09, 0x33, 0xc2, 0x5e, 0x9a, 0x05, 0x99, 0x53, 0x9d, 0xb2, 0x32, 0xa2, 0x34, 0x64, 0x7a, 0xde, 0xde, 0x83, 0x8f, 0x65, 0xa9, 0x2a, 0x14, 0x6d, 0xaa, 0x90, 0x01};
static uint8_t server_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x49, 0x87, 0x04, 0x6b, 0x00, 0xf2, 0x06, 0x07, 0x7d, 0xc7, 0x1c, 0x59, 0xa1, 0x8f, 0x39, 0xfc, 0x94, 0x81, 0x3f, 0x9e, 0xc5, 0xba, 0x70, 0x6f, 0x93, 0x08, 0x8d, 0xe3, 0x85, 0x82, 0x5b, 0xf8, 0x3f, 0xc6, 0x9f, 0x0b, 0xdf};
static uint8_t server_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x75, 0x58, 0x33, 0xd4, 0x02, 0x12, 0xdf, 0x1f, 0xe9, 0xea, 0x48, 0x11, 0xe1, 0xf9, 0x71, 0x8e, 0x24, 0x11, 0xcb, 0xfd, 0xc0, 0xa3, 0x6e, 0xd6, 0xac, 0x88, 0xb6, 0x44, 0xc2, 0x9a, 0x24, 0x84, 0xee, 0x50, 0x4c, 0x3e, 0xa0};

typedef struct {
    const uint8_t* key; size_t len;
    uint8_t pending[8192]; size_t pending_len;
    uint8_t sent[8192]; size_t sent_len;
    int fail_send;
    int events[16]; int event_count;
} ctx_t;

static int get_key(const void* id, size_t id_len, void* buf, size_t buf_len, void* user) {
    ctx_t* k = user; (void)id; (void)id_len;
    if (k->len > buf_len) return -1;
    memcpy(buf, k->key, k->len); return 0;
}
static ssize_t on_send(const uint8_t* d, size_t n, void* u) {
    ctx_t* k = u;
    if (k->fail_send) return -1;
    memcpy(k->sent, d, n); k->sent_len = n; return (ssize_t)n;
}
static ssize_t on_recv(uint8_t* d, size_t n, void* u) {
    ctx_t* k = u;
    if (k->pending_len == 0 || k->pending_len > n) return -1;
    memcpy(d, k->pending, k->pending_len);
    size_t r = k->pending_len; k->pending_len = 0; return (ssize_t)r;
}
static void on_state(int event, void* u) {
    ctx_t* k = u;
    if (k->event_count < 16) k->events[k->event_count++] = event;
}
static void feed(ctx_t* k, const void* b, size_t n) { memcpy(k->pending, b, n); k->pending_len = n; }

static void setup(secure_session_t** c, secure_session_t** s, ctx_t* cc_, ctx_t* sc_,
                  secure_session_user_callbacks_t* cc, secure_session_user_callbacks_t* sc) {
    cc_->key = server_pub; cc_->len = sizeof(server_pub); cc_->pending_len = 0; cc_->sent_len = 0;
    cc_->fail_send = 0; cc_->event_count = 0;
    sc_->key = client_pub; sc_->len = sizeof(client_pub); sc_->pending_len = 0; sc_->sent_len = 0;
    sc_->fail_send = 0; sc_->event_count = 0;
    memset(cc, 0, sizeof(*cc)); memset(sc, 0, sizeof(*sc));
    cc->send_data = on_send; cc->receive_data = on_recv; cc->state_changed = on_state;
    cc->get_public_key_for_id = get_key; cc->user_data = cc_;
    sc->send_data = on_send; sc->receive_data = on_recv; sc->state_changed = on_state;
    sc->get_public_key_for_id = get_key; sc->user_data = sc_;
    *c = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), cc);
    *s = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), sc);
}

int main(void) {
    ctx_t cctx, sctx; secure_session_t *c, *s; secure_session_user_callbacks_t cc, sc;
    setup(&c, &s, &cctx, &sctx, &cc, &sc);
    uint8_t req[4096]; size_t rl = sizeof(req);
    secure_session_generate_connect_request(c, req, &rl);

    feed(&sctx, req, rl); secure_session_receive(s, NULL, 0);
    feed(&cctx, sctx.sent, sctx.sent_len); secure_session_receive(c, NULL, 0);

    /* now the client's finish is the next frame; make the server's ack send fail */
    sctx.fail_send = 1;
    feed(&sctx, cctx.sent, cctx.sent_len);
    ssize_t r = secure_session_receive(s, NULL, 0);
    printf("Q1 server finish with failing ack send -> %zd; established=%d; handler=%s\n",
           r, secure_session_is_established(s), s->state_handler ? "non-NULL" : "NULL");
    printf("Q1 server events:"); for (int i = 0; i < sctx.event_count; i++) printf(" %d", sctx.events[i]); printf("\n");

    /* retry the same finish with working transport */
    sctx.fail_send = 0;
    feed(&sctx, cctx.sent, cctx.sent_len);
    ssize_t r2 = secure_session_receive(s, NULL, 0);
    printf("Q2 retry finish -> %zd; established=%d; handler=%s\n",
           r2, secure_session_is_established(s), s->state_handler ? "non-NULL" : "NULL");
    printf("Q2 server events:"); for (int i = 0; i < sctx.event_count; i++) printf(" %d", sctx.events[i]); printf("\n");

    /* client consumes the ack */
    feed(&cctx, sctx.sent, sctx.sent_len); secure_session_receive(c, NULL, 0);
    printf("Q2 client established=%d, events:", secure_session_is_established(c));
    for (int i = 0; i < cctx.event_count; i++) printf(" %d", cctx.events[i]); printf("\n");
    return 0;
}
