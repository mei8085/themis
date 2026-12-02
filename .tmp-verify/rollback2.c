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
    uint8_t  pending[8192]; size_t pending_len;
    int      fail_send;
    int      sends, receives;
} ctx_t;

static int get_key(const void* id, size_t id_len, void* buf, size_t buf_len, void* user) {
    ctx_t* k = user; (void)id; (void)id_len;
    if (k->len > buf_len) return -1;
    memcpy(buf, k->key, k->len); return 0;
}
static ssize_t on_send(const uint8_t* data, size_t n, void* user) {
    ctx_t* k = user; k->sends++;
    if (k->fail_send) return -1;
    return (ssize_t)n;
}
static ssize_t on_receive(uint8_t* data, size_t n, void* user) {
    ctx_t* k = user; k->receives++;
    if (k->pending_len == 0 || k->pending_len > n) return -1;
    memcpy(data, k->pending, k->pending_len);
    size_t r = k->pending_len; k->pending_len = 0;
    return (ssize_t)r;
}

/* launch helper: current handler pointer, to observe rollback */
static const char* handler_name(secure_session_t* s) {
    if (!s->state_handler) return "NULL(established)";

    if (s->is_client) return "proceed/finish client"; return "accept/finish server";
}

int main(void) {
    ctx_t cctx = {server_pub, sizeof(server_pub), {0}, 0, 0, 0};
    ctx_t sctx = {client_pub, sizeof(client_pub), {0}, 0, 0, 0};
    secure_session_user_callbacks_t cc = {on_send, on_receive, NULL, get_key, &cctx};
    secure_session_user_callbacks_t sc = {on_send, on_receive, NULL, get_key, &sctx};
    secure_session_t* c = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cc);
    secure_session_t* s = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), &sc);

    uint8_t req[4096]; size_t rl = sizeof(req);
    secure_session_generate_connect_request(c, req, &rl);
    printf("V0 client handler after connect_request: %s\n", handler_name(c));

    /* --- server: receive handshake request while its send fails --- */
    memcpy(sctx.pending, req, rl); sctx.pending_len = rl; sctx.fail_send = 1;
    printf("V1 server state before receive: %s\n", handler_name(s));
    ssize_t r = secure_session_receive(s, NULL, 0);   /* handshake: message args unused */
    printf("V1 server receive w/ failing send -> %zd, state after: %s\n", r, handler_name(s));
    sctx.fail_send = 0;

    /* retry: same request still pending */
    memcpy(sctx.pending, req, rl); sctx.pending_len = rl;
    r = secure_session_receive(s, NULL, 0);
    printf("V1 retry receive -> %zd, state after: %s, established=%d\n", r, handler_name(s), secure_session_is_established(s));

    /* server produced response in its send callback; peek by using last_out? not stored in this stub.
       Instead drive the client via unwrap using a captured copy from the server's handler output. */
    /* Simpler: use unwrap to regenerate server response deterministically? No — ecdh/ephemeral
       state changed. So capture response via a send that buffers it. Re-run the pair with capture. */
    (void)r;
    return 0;
}
