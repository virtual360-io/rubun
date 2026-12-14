#include "rubun_rt.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/event.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <ctype.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#define MAX_EVENTS   256
#define MAX_CONNS    4096
#define INIT_RBUF    8192
#define MAX_RBUF     (16 * 1024 * 1024)
#define INIT_WBUF    32768

typedef struct {
    int    fd;
    char  *rbuf;
    size_t rlen;
    size_t rcap;
    char  *wbuf;
    size_t wlen;
    size_t wpos;
    size_t wcap;
    int    close_after_write;
} RubunConn;

static RubunConn *conn_table[MAX_CONNS];
static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

/* Pre-interned Rack env keys and values */
static VALUE k_request_method;
static VALUE k_path_info;
static VALUE k_query_string;
static VALUE k_original_fullpath;
static VALUE k_server_name;
static VALUE k_server_port;
static VALUE k_http_host;
static VALUE k_url_scheme;
static VALUE k_rack_input;
static VALUE k_content_type;
static VALUE k_content_length;
static VALUE k_remote_addr;

static VALUE v_get;
static VALUE v_post;
static VALUE v_put;
static VALUE v_patch;
static VALUE v_delete;
static VALUE v_head;
static VALUE v_empty;
static VALUE v_localhost;
static VALUE v_http;
static VALUE v_remote_addr;
static VALUE v_port_str;
static VALUE v_default_host;
static VALUE v_empty_io;

static ID id_run_rack;
static ID id_call;
static ID id_stringio_new;
static ID id_close;
static VALUE cStringIO;
static RubunIC ic_run_rack = { 0, NULL, 0, 0, ~0ULL };

static void http_init_constants(int port) {
    k_request_method    = rb_str_new_frozen(rb_utf8_str_new_lit("REQUEST_METHOD"));
    k_path_info         = rb_str_new_frozen(rb_utf8_str_new_lit("PATH_INFO"));
    k_query_string      = rb_str_new_frozen(rb_utf8_str_new_lit("QUERY_STRING"));
    k_original_fullpath = rb_str_new_frozen(rb_utf8_str_new_lit("ORIGINAL_FULLPATH"));
    k_server_name       = rb_str_new_frozen(rb_utf8_str_new_lit("SERVER_NAME"));
    k_server_port       = rb_str_new_frozen(rb_utf8_str_new_lit("SERVER_PORT"));
    k_http_host         = rb_str_new_frozen(rb_utf8_str_new_lit("HTTP_HOST"));
    k_url_scheme        = rb_str_new_frozen(rb_utf8_str_new_lit("rack.url_scheme"));
    k_rack_input        = rb_str_new_frozen(rb_utf8_str_new_lit("rack.input"));
    k_content_type      = rb_str_new_frozen(rb_utf8_str_new_lit("CONTENT_TYPE"));
    k_content_length    = rb_str_new_frozen(rb_utf8_str_new_lit("CONTENT_LENGTH"));
    k_remote_addr       = rb_str_new_frozen(rb_utf8_str_new_lit("REMOTE_ADDR"));

    v_get          = rb_str_new_frozen(rb_utf8_str_new_lit("GET"));
    v_post         = rb_str_new_frozen(rb_utf8_str_new_lit("POST"));
    v_put          = rb_str_new_frozen(rb_utf8_str_new_lit("PUT"));
    v_patch        = rb_str_new_frozen(rb_utf8_str_new_lit("PATCH"));
    v_delete       = rb_str_new_frozen(rb_utf8_str_new_lit("DELETE"));
    v_head         = rb_str_new_frozen(rb_utf8_str_new_lit("HEAD"));
    v_empty        = rb_str_new_frozen(rb_utf8_str_new_lit(""));
    v_localhost    = rb_str_new_frozen(rb_utf8_str_new_lit("127.0.0.1"));
    v_http         = rb_str_new_frozen(rb_utf8_str_new_lit("http"));
    v_remote_addr  = rb_str_new_frozen(rb_utf8_str_new_lit("127.0.0.1"));

    char pbuf[32], hbuf[64];
    snprintf(pbuf, sizeof(pbuf), "%d", port);
    snprintf(hbuf, sizeof(hbuf), "127.0.0.1:%d", port);
    v_port_str     = rb_str_new_frozen(rb_utf8_str_new_cstr(pbuf));
    v_default_host = rb_str_new_frozen(rb_utf8_str_new_cstr(hbuf));

    rb_require("stringio");
    cStringIO = rb_const_get(rb_cObject, rb_intern("StringIO"));
    id_run_rack = rb_intern("run_rack");
    id_call = rb_intern("call");
    id_stringio_new = rb_intern("new");
    id_close = rb_intern("close");
    v_empty_io = rb_funcallv(cStringIO, id_stringio_new, 1, &v_empty);

    VALUE pins[] = {
        k_request_method, k_path_info, k_query_string, k_original_fullpath,
        k_server_name, k_server_port, k_http_host, k_url_scheme, k_rack_input,
        k_content_type, k_content_length, k_remote_addr,
        v_get, v_post, v_put, v_patch, v_delete, v_head, v_empty,
        v_localhost, v_http, v_remote_addr, v_port_str, v_default_host, v_empty_io
    };
    for (size_t i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
        rubun_gc_pin(pins[i]);
    }
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static RubunConn *conn_create(int fd) {
    if (fd < 0 || fd >= MAX_CONNS) return NULL;
    RubunConn *c = (RubunConn *)calloc(1, sizeof(RubunConn));
    c->fd   = fd;
    c->rbuf = (char *)malloc(INIT_RBUF);
    c->rcap = INIT_RBUF;
    c->wbuf = (char *)malloc(INIT_WBUF);
    c->wcap = INIT_WBUF;
    conn_table[fd] = c;
    return c;
}

static void conn_destroy(int kq, RubunConn *c) {
    if (!c) return;
    int fd = c->fd;
    struct kevent ev[2];
    EV_SET(&ev[0], fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&ev[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    kevent(kq, ev, 2, NULL, 0, NULL);
    close(fd);
    if (fd >= 0 && fd < MAX_CONNS) conn_table[fd] = NULL;
    free(c->rbuf);
    free(c->wbuf);
    free(c);
}

static void wbuf_ensure(RubunConn *c, size_t extra) {
    size_t need = c->wlen + extra;
    if (need <= c->wcap) return;
    size_t ncap = c->wcap * 2;
    while (ncap < need) ncap *= 2;
    c->wbuf = (char *)realloc(c->wbuf, ncap);
    c->wcap = ncap;
}

static inline void wbuf_append(RubunConn *c, const char *s, size_t len) {
    wbuf_ensure(c, len);
    memcpy(c->wbuf + c->wlen, s, len);
    c->wlen += len;
}

static const char *status_reason(int code) {
    switch (code) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 422: return "Unprocessable Entity";
    case 429: return "Too Many Requests";
    case 500: return "Internal Server Error";
    default:  return "OK";
    }
}

typedef struct {
    VALUE app;
    VALUE env;
    int   use_run_rack;
} DispatchArg;

static VALUE dispatch_protected(VALUE ptr) {
    DispatchArg *d = (DispatchArg *)ptr;
    if (d->use_run_rack) {
        return rubun_ic_call1(&ic_run_rack, d->app, id_run_rack, d->env);
    }
    return rb_funcallv(d->app, id_call, 1, &d->env);
}

typedef struct {
    RubunConn *c;
    int has_content_length;
} HeaderIterCtx;

static int append_header_cb(VALUE key, VALUE val, VALUE arg) {
    HeaderIterCtx *hctx = (HeaderIterCtx *)arg;
    if (!RB_TYPE_P(key, T_STRING)) key = rb_obj_as_string(key);
    const char *ks = RSTRING_PTR(key);
    long kl = RSTRING_LEN(key);
    if (kl == 14 && strncasecmp(ks, "content-length", 14) == 0) {
        hctx->has_content_length = 1;
    }
    if (RB_TYPE_P(val, T_ARRAY)) {
        long n = RARRAY_LEN(val);
        for (long i = 0; i < n; i++) {
            VALUE el = RARRAY_CONST_PTR(val)[i];
            if (!RB_TYPE_P(el, T_STRING)) el = rb_obj_as_string(el);
            wbuf_append(hctx->c, ks, (size_t)kl);
            wbuf_append(hctx->c, ": ", 2);
            wbuf_append(hctx->c, RSTRING_PTR(el), (size_t)RSTRING_LEN(el));
            wbuf_append(hctx->c, "\r\n", 2);
        }
    } else {
        if (!RB_TYPE_P(val, T_STRING)) val = rb_obj_as_string(val);
        const char *vs = RSTRING_PTR(val);
        long vl = RSTRING_LEN(val);
        /* Handle newline-separated multi-headers (Rack 2/3 compat) */
        const char *p = vs;
        const char *end = vs + vl;
        while (p <= end) {
            const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
            size_t seg = nl ? (size_t)(nl - p) : (size_t)(end - p);
            wbuf_append(hctx->c, ks, (size_t)kl);
            wbuf_append(hctx->c, ": ", 2);
            wbuf_append(hctx->c, p, seg);
            wbuf_append(hctx->c, "\r\n", 2);
            if (!nl) break;
            p = nl + 1;
        }
    }
    return ST_CONTINUE;
}

static VALUE method_to_val(const char *m, size_t mlen) {
    if (mlen == 3 && memcmp(m, "GET", 3) == 0) return v_get;
    if (mlen == 4 && memcmp(m, "POST", 4) == 0) return v_post;
    if (mlen == 3 && memcmp(m, "PUT", 3) == 0) return v_put;
    if (mlen == 5 && memcmp(m, "PATCH", 5) == 0) return v_patch;
    if (mlen == 6 && memcmp(m, "DELETE", 6) == 0) return v_delete;
    if (mlen == 4 && memcmp(m, "HEAD", 4) == 0) return v_head;
    return rb_utf8_str_new(m, (long)mlen);
}

/* Parse & handle as many complete HTTP/1.1 requests as exist in c->rbuf */
static void handle_requests(RubunConn *c, VALUE app, int use_run_rack) {
    while (c->rlen > 0) {
        /* Find end of HTTP header block */
        const char *hdr_end = (const char *)memmem(c->rbuf, c->rlen, "\r\n\r\n", 4);
        if (!hdr_end) break;

        size_t hdr_bytes = (size_t)(hdr_end - c->rbuf) + 4;
        const char *line_end = (const char *)memchr(c->rbuf, '\r', hdr_bytes);
        if (!line_end) break;

        /* Request line: METHOD SP TARGET SP HTTP/1.x */
        const char *sp1 = (const char *)memchr(c->rbuf, ' ', (size_t)(line_end - c->rbuf));
        if (!sp1) { c->close_after_write = 1; break; }
        const char *sp2 = (const char *)memchr(sp1 + 1, ' ', (size_t)(line_end - (sp1 + 1)));
        if (!sp2) { c->close_after_write = 1; break; }

        const char *meth = c->rbuf;
        size_t meth_len = (size_t)(sp1 - meth);
        const char *target = sp1 + 1;
        size_t target_len = (size_t)(sp2 - target);
        int is_http10 = ((size_t)(line_end - (sp2 + 1)) >= 8 && memcmp(sp2 + 1, "HTTP/1.0", 8) == 0);

        /* Scan headers for Content-Length, Connection, Host, Content-Type, Cookie, etc. */
        size_t content_length = 0;
        int want_close = is_http10;
        VALUE env = rb_hash_new_capa(16);

        const char *qmark = (const char *)memchr(target, '?', target_len);
        size_t path_len = qmark ? (size_t)(qmark - target) : target_len;
        VALUE path_val = rb_utf8_str_new(target, (long)path_len);
        VALUE query_val = qmark ? rb_utf8_str_new(qmark + 1, (long)(target_len - path_len - 1)) : v_empty;
        VALUE full_val = qmark ? rb_utf8_str_new(target, (long)target_len) : path_val;

        rb_hash_aset(env, k_request_method, method_to_val(meth, meth_len));
        rb_hash_aset(env, k_path_info, path_val);
        rb_hash_aset(env, k_query_string, query_val);
        rb_hash_aset(env, k_original_fullpath, full_val);
        rb_hash_aset(env, k_server_name, v_localhost);
        rb_hash_aset(env, k_server_port, v_port_str);
        rb_hash_aset(env, k_http_host, v_default_host);
        rb_hash_aset(env, k_url_scheme, v_http);
        rb_hash_aset(env, k_remote_addr, v_remote_addr);

        const char *p = line_end + 2;
        while (p < hdr_end) {
            const char *nl = (const char *)memchr(p, '\r', (size_t)(hdr_end - p));
            if (!nl) nl = hdr_end;
            const char *colon = (const char *)memchr(p, ':', (size_t)(nl - p));
            if (colon) {
                const char *hk = p;
                size_t hkl = (size_t)(colon - hk);
                const char *hv = colon + 1;
                while (hv < nl && (*hv == ' ' || *hv == '\t')) hv++;
                size_t hvl = (size_t)(nl - hv);

                if (hkl == 4 && strncasecmp(hk, "host", 4) == 0) {
                    rb_hash_aset(env, k_http_host, rb_utf8_str_new(hv, (long)hvl));
                } else if (hkl == 14 && strncasecmp(hk, "content-length", 14) == 0) {
                    content_length = (size_t)strtoull(hv, NULL, 10);
                    rb_hash_aset(env, k_content_length, rb_utf8_str_new(hv, (long)hvl));
                } else if (hkl == 12 && strncasecmp(hk, "content-type", 12) == 0) {
                    rb_hash_aset(env, k_content_type, rb_utf8_str_new(hv, (long)hvl));
                } else if (hkl == 10 && strncasecmp(hk, "connection", 10) == 0) {
                    if (hvl >= 5 && strncasecmp(hv, "close", 5) == 0) want_close = 1;
                    else if (hvl >= 10 && strncasecmp(hv, "keep-alive", 10) == 0) want_close = 0;
                } else if (hkl < 120) {
                    char rkey[128];
                    memcpy(rkey, "HTTP_", 5);
                    for (size_t i = 0; i < hkl; i++) {
                        unsigned char ch = (unsigned char)hk[i];
                        rkey[5 + i] = (ch == '-') ? '_' : (char)toupper(ch);
                    }
                    rb_hash_aset(env, rb_utf8_str_new(rkey, (long)(5 + hkl)), rb_utf8_str_new(hv, (long)hvl));
                }
            }
            p = nl + 2;
        }

        /* Wait if request body not fully arrived yet */
        if (c->rlen < hdr_bytes + content_length) break;

        if (content_length == 0) {
            rb_hash_aset(env, k_rack_input, v_empty_io);
        } else {
            VALUE body_str = rb_str_new(c->rbuf + hdr_bytes, (long)content_length);
            rb_hash_aset(env, k_rack_input, rb_funcallv(cStringIO, id_stringio_new, 1, &body_str));
        }

        /* Advance read buffer */
        size_t consumed = hdr_bytes + content_length;
        if (consumed < c->rlen) {
            memmove(c->rbuf, c->rbuf + consumed, c->rlen - consumed);
            c->rlen -= consumed;
        } else {
            c->rlen = 0;
        }

        /* Dispatch into AOT Ruby! */
        DispatchArg darg = { app, env, use_run_rack };
        int state = 0;
        VALUE resp = rb_protect(dispatch_protected, (VALUE)&darg, &state);

        if (state != 0 || !RB_TYPE_P(resp, T_ARRAY) || RARRAY_LEN(resp) < 3) {
            if (state != 0) {
                VALUE exc = rb_errinfo();
                if (!NIL_P(exc)) {
                    VALUE msg = rb_funcallv(exc, rb_intern("message"), 0, NULL);
                    fprintf(stderr, "[rubun_http] error: %s\n", StringValueCStr(msg));
                }
                rb_set_errinfo(Qnil);
            }
            const char *err500 = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 21\r\nConnection: keep-alive\r\n\r\nInternal Server Error";
            wbuf_append(c, err500, strlen(err500));
            continue;
        }

        int status = FIXNUM_P(RARRAY_CONST_PTR(resp)[0]) ? (int)FIX2LONG(RARRAY_CONST_PTR(resp)[0]) : (int)NUM2LONG(RARRAY_CONST_PTR(resp)[0]);
        VALUE hdrs = RARRAY_CONST_PTR(resp)[1];
        VALUE body = RARRAY_CONST_PTR(resp)[2];

        /* Flatten body parts and compute total body length */
        VALUE single_chunk = Qnil;
        VALUE body_joined = Qnil;
        size_t body_len = 0;
        if (RB_TYPE_P(body, T_ARRAY)) {
            long blen = RARRAY_LEN(body);
            if (blen == 1 && RB_TYPE_P(RARRAY_CONST_PTR(body)[0], T_STRING)) {
                single_chunk = RARRAY_CONST_PTR(body)[0];
                body_len = (size_t)RSTRING_LEN(single_chunk);
            } else if (blen > 1) {
                body_joined = rb_ary_join(body, v_empty);
                body_len = (size_t)RSTRING_LEN(body_joined);
            }
        } else if (RB_TYPE_P(body, T_STRING)) {
            single_chunk = body;
            body_len = (size_t)RSTRING_LEN(single_chunk);
        } else {
            body_joined = rb_str_buf_new(256);
            /* Iterate via each */
            VALUE arr = rb_funcallv(body, rubun_id_to_a, 0, NULL);
            if (RB_TYPE_P(arr, T_ARRAY)) body_joined = rb_ary_join(arr, v_empty);
            body_len = (size_t)RSTRING_LEN(body_joined);
            if (rb_respond_to(body, id_close)) rb_funcallv(body, id_close, 0, NULL);
        }

        char status_line[96];
        int slen = snprintf(status_line, sizeof(status_line), "HTTP/1.1 %d %s\r\n", status, status_reason(status));
        wbuf_append(c, status_line, (size_t)slen);

        HeaderIterCtx hctx = { c, 0 };
        if (RB_TYPE_P(hdrs, T_HASH)) {
            rb_hash_foreach(hdrs, append_header_cb, (VALUE)&hctx);
        }

        if (!hctx.has_content_length) {
            char cl_buf[64];
            int cl_len = snprintf(cl_buf, sizeof(cl_buf), "content-length: %zu\r\n", body_len);
            wbuf_append(c, cl_buf, (size_t)cl_len);
        }

        if (want_close) {
            wbuf_append(c, "connection: close\r\n\r\n", 21);
            c->close_after_write = 1;
        } else {
            wbuf_append(c, "connection: keep-alive\r\n\r\n", 26);
        }

        if (body_len > 0) {
            VALUE bsrc = !NIL_P(single_chunk) ? single_chunk : body_joined;
            wbuf_append(c, RSTRING_PTR(bsrc), body_len);
        }

        if (c->close_after_write) break;
    }
}

static int flush_write(int kq, RubunConn *c) {
    while (c->wpos < c->wlen) {
        ssize_t n = write(c->fd, c->wbuf + c->wpos, c->wlen - c->wpos);
        if (n > 0) {
            c->wpos += (size_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct kevent ev;
            EV_SET(&ev, c->fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, c);
            kevent(kq, &ev, 1, NULL, 0, NULL);
            return 0;
        } else {
            return -1;
        }
    }
    c->wpos = 0;
    c->wlen = 0;
    struct kevent ev;
    EV_SET(&ev, c->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    kevent(kq, &ev, 1, NULL, 0, NULL);
    return c->close_after_write ? -1 : 0;
}

int rubun_http_serve(VALUE app, int port, int threads) {
    (void)threads;
    http_init_constants(port);
    int use_run_rack = rb_respond_to(app, id_run_rack) ? 1 : 0;

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }

    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(lfd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    set_nonblock(lfd);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(lfd);
        return 1;
    }
    if (listen(lfd, 1024) < 0) {
        perror("listen");
        close(lfd);
        return 1;
    }

    int kq = kqueue();
    if (kq < 0) { perror("kqueue"); close(lfd); return 1; }

    struct kevent lev;
    EV_SET(&lev, lfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    kevent(kq, &lev, 1, NULL, 0, NULL);

    fprintf(stderr, "Rubun native HTTP server listening on http://127.0.0.1:%d (YJIT: OFF, eval: %s)\n",
            port, rubun_disallow_eval ? "DISABLED" : "ENABLED (YARV fallback)");
    fflush(stderr);

    struct kevent events[MAX_EVENTS];
    while (!g_stop) {
        struct timespec ts = { 0, 200000000 }; /* 200ms wakeup for clean signal handling */
        int nev = kevent(kq, NULL, 0, events, MAX_EVENTS, &ts);
        if (nev < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < nev; i++) {
            int fd = (int)events[i].ident;
            if (fd == lfd) {
                for (;;) {
                    int cfd = accept(lfd, NULL, NULL);
                    if (cfd < 0) break;
                    if (cfd >= MAX_CONNS) { close(cfd); continue; }
                    set_nonblock(cfd);
                    int nd = 1;
                    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof(nd));
                    RubunConn *c = conn_create(cfd);
                    struct kevent cev;
                    EV_SET(&cev, cfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, c);
                    kevent(kq, &cev, 1, NULL, 0, NULL);
                }
            } else {
                RubunConn *c = (RubunConn *)events[i].udata;
                if (!c) continue;
                if (events[i].flags & EV_EOF) {
                    /* Drain any remaining readable bytes before closing */
                    if (events[i].filter == EVFILT_READ && events[i].data > 0) {
                        /* fall through to read */
                    } else {
                        conn_destroy(kq, c);
                        continue;
                    }
                }
                if (events[i].filter == EVFILT_READ) {
                    int dead = 0;
                    for (;;) {
                        if (c->rlen + 4096 > c->rcap) {
                            if (c->rcap >= MAX_RBUF) { dead = 1; break; }
                            c->rcap *= 2;
                            c->rbuf = (char *)realloc(c->rbuf, c->rcap);
                        }
                        ssize_t n = read(c->fd, c->rbuf + c->rlen, c->rcap - c->rlen);
                        if (n > 0) {
                            c->rlen += (size_t)n;
                        } else if (n == 0) {
                            dead = 1;
                            break;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        } else {
                            dead = 1;
                            break;
                        }
                    }
                    if (c->rlen > 0) {
                        handle_requests(c, app, use_run_rack);
                    }
                    if (c->wlen > 0) {
                        if (flush_write(kq, c) < 0) dead = 1;
                    }
                    if (dead) conn_destroy(kq, c);
                } else if (events[i].filter == EVFILT_WRITE) {
                    if (flush_write(kq, c) < 0) conn_destroy(kq, c);
                }
            }
        }
    }

    close(kq);
    close(lfd);
    return 0;
}
