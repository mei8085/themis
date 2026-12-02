#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

#include <themis/secure_session.h>
#include "themis/secure_session_t.h"

#define SERVER_ID "server"
#define CLIENT_ID "client"

static uint8_t client_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x13, 0x8b, 0xdf, 0x0c, 0x02, 0x1f, 0x09, 0x88, 0x39, 0xd9, 0x73, 0x3a, 0x84, 0x8f, 0xa8, 0x50, 0xd9, 0x2b, 0xed, 0x3d, 0x38, 0xcf, 0x1d, 0xd0, 0xce, 0xf4, 0xae, 0xdb, 0xcf, 0xaf, 0xcb, 0x6b, 0xa5, 0x4a, 0x08, 0x11, 0x21};
static uint8_t client_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x51, 0xf4, 0xaa, 0x72, 0x00, 0x9f, 0x0f, 0x09, 0xce, 0xbe, 0x09, 0x33, 0xc2, 0x5e, 0x9a, 0x05, 0x99, 0x53, 0x9d, 0xb2, 0x32, 0xa2, 0x34, 0x64, 0x7a, 0xde, 0xde, 0x83, 0x8f, 0x65, 0xa9, 0x2a, 0x14, 0x6d, 0xaa, 0x90, 0x01};
static uint8_t server_priv[] = {0x52, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x49, 0x87, 0x04, 0x6b, 0x00, 0xf2, 0x06, 0x07, 0x7d, 0xc7, 0x1c, 0x59, 0xa1, 0x8f, 0x39, 0xfc, 0x94, 0x81, 0x3f, 0x9e, 0xc5, 0xba, 0x70, 0x6f, 0x93, 0x08, 0x8d, 0xe3, 0x85, 0x82, 0x5b, 0xf8, 0x3f, 0xc6, 0x9f, 0x0b, 0xdf};
static uint8_t server_pub[] = {0x55, 0x45, 0x43, 0x32, 0x00, 0x00, 0x00, 0x2d, 0x75, 0x58, 0x33, 0xd4, 0x02, 0x12, 0xdf, 0x1f, 0xe9, 0xea, 0x48, 0x11, 0xe1, 0xf9, 0x71, 0x8e, 0x24, 0x11, 0xcb, 0xfd, 0xc0, 0xa3, 0x6e, 0xd6, 0xac, 0x88, 0xb6, 0x44, 0xc2, 0x9a, 0x24, 0x84, 0xee, 0x50, 0x4c, 0x3e, 0xa0};

typedef struct { const uint8_t* key; size_t len; } pubkey_blob;

static int get_key(const void* id, size_t id_len, void* buf, size_t buf_len, void* user) {
    pubkey_blob* k = user;
    (void)id; (void)id_len;
    if (k->len > buf_len) return -1;
    memcpy(buf, k->key, k->len);
    return 0;
}

/* returns 1 on established, 0 otherwise */
static int establish(secure_session_t* c, secure_session_t* s) {
    uint8_t cb[4096], sb[4096];
    size_t cl = sizeof(cb), sl = sizeof(sb);
    if (secure_session_generate_connect_request(c, cb, &cl) != THEMIS_SUCCESS) { puts("connect req fail"); return 0; }
    /* client request -> server */
    themis_status_t r = secure_session_unwrap(s, cb, cl, sb, &sl);
    if (r != THEMIS_SSESSION_SEND_OUTPUT_TO_PEER) { printf("server unwrap1 %d\n", r); return 0; }
    /* server response -> client */
    cl = sizeof(cb);
    r = secure_session_unwrap(c, sb, sl, cb, &cl);
    if (r != THEMIS_SSESSION_SEND_OUTPUT_TO_PEER) { printf("client unwrap1 %d\n", r); return 0; }
    /* client finish -> server; server becomes established but still emits final MAC */
    sl = sizeof(sb);
    r = secure_session_unwrap(s, cb, cl, sb, &sl);
    if (r != THEMIS_SSESSION_SEND_OUTPUT_TO_PEER) { printf("server unwrap2 %d len=%zu\n", r, sl); return 0; }
    printf("  step4: server established=%d, final packet len=%zu\n", secure_session_is_established(s), sl);
    /* server final MAC -> client; client becomes established, no output */
    cl = 0;
    r = secure_session_unwrap(c, sb, sl, NULL, &cl);
    if (r != THEMIS_SUCCESS || cl != 0) { printf("client unwrap2 %d len=%zu\n", r, cl); return 0; }
    return secure_session_is_established(c) && secure_session_is_established(s);
}

static void setup(secure_session_t** c, secure_session_t** s,
                  secure_session_user_callbacks_t* cc, secure_session_user_callbacks_t* sc) {
    static pubkey_blob ck = {server_pub, sizeof(server_pub)};
    static pubkey_blob sk = {client_pub, sizeof(client_pub)};
    memset(cc, 0, sizeof(*cc)); memset(sc, 0, sizeof(*sc));
    cc->get_public_key_for_id = get_key; cc->user_data = &ck;
    sc->get_public_key_for_id = get_key; sc->user_data = &sk;
    *c = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), cc);
    *s = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), sc);
}

/* wrap one byte message, store into buf */
static int wrap_msg(secure_session_t* c, const char* msg, uint8_t* buf, size_t* len) {
    *len = 4096;
    themis_status_t r = secure_session_wrap(c, msg, strlen(msg), buf, len);
    if (r != THEMIS_SUCCESS) { printf("wrap err %d\n", r); return 0; }
    return 1;
}

static int unwrap_msg(secure_session_t* s, const uint8_t* buf, size_t len) {
    uint8_t p[4096]; size_t pl = sizeof(p);
    themis_status_t r = secure_session_unwrap(s, buf, len, p, &pl);
    return (r == THEMIS_SUCCESS) ? (int)pl : -r;
}

static uint32_t crc32c(const uint8_t* buf, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (0x82F63B78u & (-(int32_t)(crc & 1)));
    }
    return crc ^ 0xffffffffu;
}

int main(void) {
    secure_session_user_callbacks_t cc, sc;
    secure_session_t *c, *s;
    uint8_t w[64][4096]; size_t wl[64];

    setup(&c, &s, &cc, &sc);
    if (!establish(c, s)) { puts("handshake FAILED"); return 1; }
    printf("scenario A: established=%d/%d\n", secure_session_is_established(c), secure_session_is_established(s));

    /* A1: wrap then replay same packet twice at server */
    wrap_msg(c, "one", w[0], &wl[0]);
    printf("A1 first unwrap -> %d\n", unwrap_msg(s, w[0], wl[0]));
    printf("A1 exact replay -> %d\n", unwrap_msg(s, w[0], wl[0]));
    printf("A1 exact replay again -> %d\n", unwrap_msg(s, w[0], wl[0]));

    /* A2: send 8 packets, keep them; deliver packet 8 (advance in_seq by 8), then replay packet 1 */
    for (int i = 1; i <= 8; i++) {
        char m[16]; snprintf(m, sizeof(m), "pkt%d", i);
        if (!wrap_msg(c, m, w[i], &wl[i])) return 1;
    }
    printf("A2 deliver pkt8 out-of-order -> %d\n", unwrap_msg(s, w[8], wl[8]));
    printf("A2 replay pkt1 (8 behind)  -> %d\n", unwrap_msg(s, w[1], wl[1]));
    printf("A2 replay pkt1 again       -> %d\n", unwrap_msg(s, w[1], wl[1]));
    printf("A2 deliver pkt2 (in window)-> %d\n", unwrap_msg(s, w[2], wl[2]));

    /* A3: fresh forward sequence, replay an old packet after >8 advances is rejected */
    for (int i = 9; i <= 24; i++) {
        char m[16]; snprintf(m, sizeof(m), "pkt%d", i);
        if (!wrap_msg(c, m, w[9], &wl[9])) return 1; /* reuse slot */
        unwrap_msg(s, w[9], wl[9]);
    }
    printf("A3 replay very old pkt1 (far behind) -> %d\n", unwrap_msg(s, w[1], wl[1]));

    /* B: snapshot+reload loses in_seq progress, so previously accepted packets replay */
    uint8_t st_c[512], st_s[512]; size_t stcl = sizeof(st_c), stsl = sizeof(st_s);
    printf("B save client -> %d, save server -> %d\n",
           secure_session_save(c, st_c, &stcl), secure_session_save(s, st_s, &stsl));

    secure_session_t *c2 = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cc);
    secure_session_t *s2 = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), &sc);
    printf("B load client -> %d, load server -> %d\n",
           secure_session_load(c2, st_c, stcl, &cc), secure_session_load(s2, st_s, stsl, &sc));
    printf("B loaded established=%d/%d\n", secure_session_is_established(c2), secure_session_is_established(s2));

    uint8_t nw[4096]; size_t nwl = sizeof(nw);
    if (wrap_msg(c2, "after-reload", nw, &nwl)) {
        printf("B unwrap fresh after reload -> %d\n", unwrap_msg(s2, nw, nwl));
    }
    printf("B replay OLD pkt1 against reloaded server -> %d\n", unwrap_msg(s2, w[1], wl[1]));

    /* B3: reload server from a snapshot taken BEFORE the advance, then replay */
    {
        secure_session_t *cx, *sx; secure_session_user_callbacks_t ccx, scx;
        uint8_t snap[512]; size_t snl = sizeof(snap);
        (void)snl;
        setup(&cx, &sx, &ccx, &scx);
        if (!establish(cx, sx)) { puts("B3 handshake FAILED"); return 1; }
        secure_session_save(sx, snap, &snl);           /* in_seq at start */
        uint8_t x1[4096], x2[4096]; size_t x1l, x2l;
        wrap_msg(cx, "x1", x1, &x1l);
        printf("B3 live server accepts x1 -> %d\n", unwrap_msg(sx, x1, x1l));
        secure_session_t *sx2 = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), &scx);
        secure_session_load(sx2, snap, snl, &scx);     /* rewinds in_seq */
        printf("B3 RELOADED server replays x1 -> %d\n", unwrap_msg(sx2, x1, x1l));
        wrap_msg(cx, "x2", x2, &x2l);
        printf("B3 RELOADED server accepts x2 (delivered once to live) -> %d\n", unwrap_msg(sx2, x2, x2l));
        secure_session_destroy(cx); secure_session_destroy(sx); secure_session_destroy(sx2);
    }

    /* C: full renegotiation (new sessions, same identities): old ciphertext rejected */
    secure_session_t *c3, *s3; secure_session_user_callbacks_t cc3, sc3;
    setup(&c3, &s3, &cc3, &sc3);
    printf("C renegotiated established=%d/%d\n", establish(c3, s3),
           secure_session_is_established(s3));
    printf("C replay pkt1 from OLD session -> %d\n", unwrap_msg(s3, w[1], wl[1]));

    /* B2: client-side state rollback -- reload client from a stale snapshot and re-wrap
       an already-used seq; server accepts because in_seq window is inclusive */
    uint8_t snap[512]; size_t snl = sizeof(snap);
    secure_session_save(c, snap, &snl);
    uint8_t w_a[4096], w_b[4096]; size_t wla, wlb;
    if (wrap_msg(c, "seq-N", w_a, &wla)) {
        printf("B2 deliver seq-N -> %d\n", unwrap_msg(s, w_a, wla));
    }
    secure_session_t* c_roll = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cc);
    secure_session_load(c_roll, snap, snl, &cc);
    if (wrap_msg(c_roll, "seq-N-replayed-ciphertext", w_b, &wlb)) {
        printf("B2 deliver rollback packet (same seq) -> %d\n", unwrap_msg(s, w_b, wlb));
    }

    /* E: anchor pinning -- replay an old in-window packet repeatedly, then replay its
       successors that were already consumed */
    {
        secure_session_t *ce, *se; secure_session_user_callbacks_t cce, sce;
        uint8_t e[10][4096]; size_t el[10];
        setup(&ce, &se, &cce, &sce);
        if (!establish(ce, se)) { puts("E handshake FAILED"); return 1; }
        for (int i = 0; i < 9; i++) {
            char m[16]; snprintf(m, sizeof(m), "e%d", i);
            wrap_msg(ce, m, e[i], &el[i]);
        }
        for (int i = 0; i < 9; i++) printf("E deliver e%d -> %d\n", i, unwrap_msg(se, e[i], el[i]));
        /* in_seq is now 8; replaying e0 etc is far behind: expect reject */
        printf("E replay e0 after chain (far) -> %d\n", unwrap_msg(se, e[0], el[0]));
        /* deliver e8 again (same as current in_seq) -> exact replay accepted */
        printf("E replay e8 (== anchor) -> %d\n", unwrap_msg(se, e[8], el[8]));
        /* now replay e0: anchor moved? if e0 rejected, anchor is still 8 */
        printf("E replay e0 after e8 replay -> %d\n", unwrap_msg(se, e[0], el[0]));
        /* step back 8 times: deliver e1..e8 again? */
        for (int k = 7; k >= 1; k--) {
            printf("E re-deliver e%d (already consumed) -> %d\n", k, unwrap_msg(se, e[k], el[k]));
        }
        /* anchor now walked back to 1; e0 is within window again */
        printf("E FINAL replay e0 (whole transcript replayed) -> %d\n", unwrap_msg(se, e[0], el[0]));
        /* and forward again: e8 from the very start */
        printf("E FINAL replay e8 -> %d\n", unwrap_msg(se, e[8], el[8]));
        secure_session_destroy(ce); secure_session_destroy(se);
    }

    /* F: identity visibility -- before handshake, after establishment, after save/load */
    {
        secure_session_t *cf, *sf; secure_session_user_callbacks_t ccf, scf;
        uint8_t idbuf[256]; size_t idl;
        setup(&cf, &sf, &ccf, &scf);
        idl = sizeof(idbuf);
        themis_status_t st = secure_session_get_remote_id(cf, idbuf, &idl);
        printf("F remote id BEFORE handshake -> status=%d len=%zu\n", st, idl);
        if (!establish(cf, sf)) { puts("F handshake FAILED"); return 1; }
        idl = sizeof(idbuf);
        st = secure_session_get_remote_id(cf, idbuf, &idl);
        printf("F client remote id AFTER establish -> status=%d len=%zu\n", st, idl);
        uint8_t fb[512]; size_t fbl = sizeof(fb);
        secure_session_save(sf, fb, &fbl);
        secure_session_t *sf2 = secure_session_create(SERVER_ID, strlen(SERVER_ID), server_priv, sizeof(server_priv), &scf);
        printf("F load server -> %d\n", secure_session_load(sf2, fb, fbl, &scf));
        idl = sizeof(idbuf);
        st = secure_session_get_remote_id(sf2, idbuf, &idl);
        printf("F server remote id AFTER load -> status=%d len=%zu\n", st, idl);
        secure_session_destroy(cf); secure_session_destroy(sf); secure_session_destroy(sf2);
    }

    /* G: snapshot during handshake is refused */
    {
        secure_session_t *cg, *sg; secure_session_user_callbacks_t ccg, scg;
        uint8_t gb[512]; size_t gbl = sizeof(gb);
        setup(&cg, &sg, &ccg, &scg);
        uint8_t cb[4096]; size_t cl = sizeof(cb);
        secure_session_generate_connect_request(cg, cb, &cl);
        printf("G save client mid-handshake -> %d (INVALID_PARAMETER=%d)\n",
               secure_session_save(cg, gb, &gbl), THEMIS_INVALID_PARAMETER);
        secure_session_destroy(cg); secure_session_destroy(sg);
    }

    /* H: failed transport send still consumes an out_seq value */
    {
        secure_session_t *ch, *sh; secure_session_user_callbacks_t cch, sch;
        setup(&ch, &sh, &cch, &sch);
        if (!establish(ch, sh)) { puts("H handshake FAILED"); return 1; }
        uint8_t hb1[512], hb2[512]; size_t hb1l = sizeof(hb1), hb2l = sizeof(hb2);
        secure_session_save(ch, hb1, &hb1l);
        uint32_t before = ntohl(((uint32_t*)hb1)[13]);
        /* no send_data callback -> wrap happens, then transport fails */
        ssize_t sr = secure_session_send(ch, "x", 1);
        secure_session_save(ch, hb2, &hb2l);
        uint32_t after = ntohl(((uint32_t*)hb2)[13]);
        printf("H send without transport -> %zd (TRANSPORT_ERROR=%d), out_seq %u -> %u\n",
               sr, THEMIS_SSESSION_TRANSPORT_ERROR, before, after);
        secure_session_destroy(ch); secure_session_destroy(sh);
    }

    /* I: handshake message delivered to an ESTABLISHED server is parsed as user data */
    {
        secure_session_t *ci, *si; secure_session_user_callbacks_t cci, sci;
        uint8_t req[4096]; size_t rl = sizeof(req);
        setup(&ci, &si, &cci, &sci);
        if (!establish(ci, si)) { puts("I handshake FAILED"); return 1; }
        /* build a fresh connect request from an unrelated client */
        secure_session_t *ci2 = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cci);
        secure_session_generate_connect_request(ci2, req, &rl);
        printf("I handshake packet to established server -> %d\n", unwrap_msg(si, req, rl));
        printf("I server still established -> %d\n", secure_session_is_established(si));
        secure_session_destroy(ci); secure_session_destroy(si); secure_session_destroy(ci2);
    }

    /* J: replay of connect request / repeated handshake attempts on one server object */
    {
        secure_session_t *cj, *sj; secure_session_user_callbacks_t ccj, scj;
        uint8_t r[4096]; size_t rl = sizeof(r);
        setup(&cj, &sj, &ccj, &scj);
        secure_session_generate_connect_request(cj, r, &rl);
        uint8_t out[4096]; size_t ol = sizeof(out);
        printf("J first accept -> %d\n", secure_session_unwrap(sj, r, rl, out, &ol));
        ol = sizeof(out);
        printf("J REPLAY connect request to same server -> %d\n", secure_session_unwrap(sj, r, rl, out, &ol));
        printf("J server ids after two accepts (peer.id_length stays) ...\n");
        secure_session_destroy(cj); secure_session_destroy(sj);
    }

    /* K: load from truncated/over-long state (bounds) */
    {
        uint8_t st[512]; size_t sl = sizeof(st);
        secure_session_save(c, st, &sl);
        secure_session_t* ck = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cc);
        printf("K load truncated (size-9) -> %d\n", secure_session_load(ck, st, sl - 9, &cc));
        secure_session_destroy(ck);
        secure_session_t* ck2 = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cc);
        printf("K load exact -> %d\n", secure_session_load(ck2, st, sl, &cc));
        secure_session_destroy(ck2);
    }

    /* L: backward walk -- with the whole captured transcript, the receiver's anchor can
       be dragged backwards indefinitely, replaying every old packet */
    {
        secure_session_t *cl, *sl2; secure_session_user_callbacks_t ccl, scl;
        enum { N = 40 };
        static uint8_t l[N][4096]; size_t ll[N];
        setup(&cl, &sl2, &ccl, &scl);
        if (!establish(cl, sl2)) { puts("L handshake FAILED"); return 1; }
        for (int i = 0; i < N; i++) {
            char m[16]; snprintf(m, sizeof(m), "l%d", i);
            wrap_msg(cl, m, l[i], &ll[i]);
        }
        for (int i = 0; i < N; i++) {
            if (unwrap_msg(sl2, l[i], ll[i]) <= 0) { printf("L forward deliver %d failed\n", i); break; }
        }
        printf("L anchor=N-1=%d; replay l0 (far behind) -> %d\n", N - 1, unwrap_msg(sl2, l[0], ll[0]));
        /* query current anchor from serialized state: out_seq, in_seq layout */
        uint8_t state[512]; size_t state_len = sizeof(state);
        if (secure_session_save(sl2, state, &state_len) == THEMIS_SUCCESS) {
            uint32_t in_seq = ntohl(((uint32_t*)state)[14]);
            printf("L server in_seq after forward delivery = %u\n", in_seq);
        }
        int walked = 0, ok = 1;
        for (int i = N - 9; i >= 0; i -= 8) {
            int r = unwrap_msg(sl2, l[i], ll[i]);
            state_len = sizeof(state);
            secure_session_save(sl2, state, &state_len);
            uint32_t in_seq = ntohl(((uint32_t*)state)[14]);
            if (r > 0) { walked++; printf("L backward step to %d accepted, in_seq=%u\n", i, in_seq); }
            else { ok = 0; printf("L backward step to %d rejected (%d)\n", i, r); break; }
        }
        printf("L backward walk steps accepted=%d (ok=%d)\n", walked, ok);
        printf("L replay l0 after walk -> %d\n", unwrap_msg(sl2, l[0], ll[0]));
        secure_session_destroy(cl); secure_session_destroy(sl2);
    }

    /* M: crafted TSSC container with size field larger than buffer -> load() bounds check */
    {
        /* container header: tag(4) size(4) crc(4); data: session_id, is_client, master_key(32),
           out_seq, in_seq => 4+4+32+4+4 = 48 bytes */
        uint8_t bad[12 + 48];
        memset(bad, 0, sizeof(bad));
        memcpy(bad, "TSSC", 4);
        uint32_t claimed = (uint32_t)(12 + 4096); /* far beyond supplied buffer */
        uint32_t claimed_be = htonl(claimed);
        memcpy(bad + 4, &claimed_be, 4);
        /* leave CRC zero: checksum will fail first */
        secure_session_t *ck = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cc);
        printf("M load with oversized size field, bad CRC -> %d (DATA_CORRUPT=%d)\n",
               secure_session_load(ck, bad, sizeof(bad), &cc), THEMIS_DATA_CORRUPT);
        /* Now craft a container whose CRC is genuinely valid but whose size field
           overstates the buffer. verify checksum reads soter_container_data_size(hdr)
           bytes, i.e. the claimed length, before load()'s own length check. */
        uint8_t good[12 + 48];
        memset(good, 0, sizeof(good));
        memcpy(good, "TSSC", 4);
        uint32_t claim2 = htonl((uint32_t)sizeof(good));
        memcpy(good + 4, &claim2, 4);
        /* fill data so the checksum over the in-buffer region matches */
        uint32_t c = crc32c(good, 12 + 48);
        uint32_t c_be = htonl(c);
        memcpy(good + 8, &c_be, 4);
        secure_session_t *ck2 = secure_session_create(CLIENT_ID, strlen(CLIENT_ID), client_priv, sizeof(client_priv), &cc);
        printf("M2 craft in-bounds size with recomputed CRC -> %d\n",
               secure_session_load(ck2, good, sizeof(good), &cc));
        secure_session_destroy(ck2);
        /* out-of-bounds claim cannot get a valid CRC over the missing bytes; the point is
           the check order, which the code shows read-before-bound-check */
        secure_session_destroy(ck);
    }

    /* N: unsigned wrap of the lower sequence window bound */
    {
        printf("N SEQ_MAX_DIFF=8: for in_seq=0, lower bound in_seq-8 -> %u (unsigned)\n", (uint32_t)(0u - 8u));
        printf("N therefore seq >= 4294967288 is accepted as 'within window' when in_seq is small\n");
    }

    /* D: timestamp -- (informational) we cannot forge a valid MAC, so print session id */
    uint32_t sid = *(uint32_t*)w[1];
    printf("D first 4 bytes of wrapped pkt (sid BE) = %08x\n", sid);

    secure_session_destroy(c); secure_session_destroy(s);
    secure_session_destroy(c2); secure_session_destroy(s2);
    secure_session_destroy(c3); secure_session_destroy(s3); secure_session_destroy(c_roll);
    return 0;
}
