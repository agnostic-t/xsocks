#ifndef STB_SOCKS5_PROXY_H
#define STB_SOCKS5_PROXY_H

#include <stdlib.h>
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdint.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>

#include <string.h>
#include <sys/epoll.h>
#include <netdb.h>

#define S5_MAX_EPOLL 64
#define S5_STREAM_SZ 8192


/* TCP */
typedef struct {
    size_t need_to_process;
    size_t already_done;
    uint8_t *buffer;
} btcp_buff;

int btcp_init_buffer(size_t size, btcp_buff *buff);
void btcp_end_buffer(btcp_buff *buff);

/*
 * Non-blocking read from `fd` to `buff`
 *
 * Returns:
 * - `0` on full read
 * - `1` on partial read => function needs to be called more
 * - `-1` on error => need to close connection
 * - `2` on EOF and partial read
 */
int btcp_read_ex(int fd, btcp_buff *buff);

/*
 * Non-blocking write from `buff` to `fd`
 *
 * Returns:
 * - `0` on full read
 * - `1` on partial read => function needs to be called more
 * - `-1` on error => need to close connection
 * - `2` on EOF and partial read
 */
int btcp_write_ex(int fd, btcp_buff *buff);

int btcp_accept4(int fd, struct sockaddr_in *addr);

/* S5_TYPES */

typedef struct {
    uint8_t version;
    uint8_t num_methods;
} socks5_client_hello_t;

typedef struct {
    uint8_t version;
    uint8_t method;
} socks5_server_hello_t;

typedef struct {
    uint8_t version;
    uint8_t command;
    uint8_t reserved;
    uint8_t addr_type;
} socks5_request_t;

typedef struct {
    uint8_t version;
    uint8_t reply;
    uint8_t reserved;
    uint8_t addr_type;
} socks5_reply_t;

#define SOCKS5_VERSION 0x05

#define SOCKS5_AUTH_NO_AUTH 0x00
#define SOCKS5_AUTH_NOT_ACCEPT 0xff

#define SOCKS5_CMD_CONNECT 0x01
#define SOCKS5_CMD_BIND 0x02
#define SOCKS5_CMD_ASSOCIATE 0x03

#define SOCKS5_ATYP_IPV4 0x01
#define SOCKS5_ATYP_DOMAIN_NAME 0x03
#define SOCKS5_ATYP_IPV6 0x04

#define SOCKS5_REP_SUCCESS 0x00
#define SOCKS5_REP_GENERAL_FAILURE 0x01
#define SOCKS5_REP_CONNECTION_NOT_ALLOWED 0x02
#define SOCKS5_REP_NET_UNREACHABLE 0x03
#define SOCKS5_REP_HOST_UNREACHABLE 0x04
#define SOCKS5_REP_CONNECTION_REFUSED 0x05
#define SOCKS5_REP_TTL_EXPIRED 0x06
#define SOCKS5_REP_COMMAND_NOT_SUPPORTED 0x07
#define SOCKS5_REP_ADDR_TYPE_NOT_SUPPORTED 0x08

/* S5_EVENTS */

typedef enum {
    EV_CONN,
    EV_CONNECT_REQ,
    EV_REM_CONN,
    EV_CLI_DATA,
    EV_REM_DATA
} s5_evtype;

typedef enum {
    S5_RX_FIXED,
    S5_RX_STREAMING
} s5_rx_mode;

typedef enum {
    S5_ST_GREETING,
    S5_ST_METHODS,
    S5_ST_REQ_HEAD,
    S5_ST_REQ_BODY,
    S5_ST_CONNECTING,
    S5_ST_STREAMING
} s5_cli_state;

typedef struct {
    struct sockaddr_in addr;
    int fd;
    int peer_fd;
    s5_cli_state state;
    uint8_t pending;

    btcp_buff rx_buff;
    btcp_buff tx_buff;
    btcp_buff rem_rx_buff;
    btcp_buff rem_tx_buff;
    s5_rx_mode rx_mode;

    struct sockaddr_in rem_addr;
} s5_client;

typedef struct {
    struct sockaddr_in addr;
    char domain[256];
    uint8_t domlen;
    in_port_t port;
    bool is_domain;
} s5_target;

typedef struct {
    int       fd;
    s5_evtype type;
    union {
        struct sockaddr_in addr;
        s5_target target;
        struct {
            uint8_t *buf;
            size_t   size;
        } buffer;
    } metadata;
} s5_event;


typedef enum {
    S5_PROTO_CONTINUE,
    S5_PROTO_READY,
    S5_PROTO_ERROR
} s5_proto_status;

typedef struct s5_ctx s5_ctx;

s5_proto_status s5_ctx_process_proto(
    s5_ctx *ctx, s5_client *cli,
    uint8_t *d, size_t n,
    s5_target *out_tgt
);

/* lifecycle */
s5_ctx* s5_ctx_new (int listen_fd);
void    s5_ctx_free(s5_ctx *ctx);

int  s5_ctx_tx       (s5_ctx *ctx, int cfd, uint8_t *buff, size_t buff_size);
int  s5_ctx_rem_tx   (s5_ctx *ctx, int cfd, uint8_t *buff, size_t buff_size);
bool s5_ctx_poll     (s5_ctx *ctx, int timeout);
bool s5_ctx_pop_event(s5_ctx *ctx, s5_event *event);

int s5_ctx_add_peer(s5_ctx *ctx, int peer_fd);

s5_client* s5_ctx_get_client(s5_ctx *ctx, int fd);
int        s5_ctx_del_client(s5_ctx *ctx, int fd);

/* S5_API */

int s5_ctx_connect_target(s5_ctx *ctx, int cfd, s5_target *tgt);

int s5_ctx_resolve_addr(
    int fd, s5_ctx *ctx, s5_target *tgt, struct sockaddr_in *output
);

void send_reply(
    s5_ctx *ctx, int cfd, uint8_t rep, in_addr_t ip, in_port_t port
);

int start_nonblock_connect(
    s5_ctx *ctx, s5_client *cli, const struct sockaddr_in *target
);

#endif

#ifdef STB_SOCKS5_PROXY_IMPLEMENTATION
#include <errno.h>

/* TCP */
int btcp_init_buffer(size_t size, btcp_buff *buff){
    if (!buff || size == 0) return -1;

    buff->already_done = 0;
    buff->need_to_process = size;

    buff->buffer = NULL;
    buff->buffer = malloc(size);
    if (!buff->buffer)
        return -1;

    return 0;
}

void btcp_end_buffer(btcp_buff *buff){
    if (!buff) return;
    if (buff->buffer) {
        free(buff->buffer);
        buff->buffer = NULL;
    }

    buff->already_done = 0;
    buff->need_to_process = 0;
}

int btcp_read_ex(int fd, btcp_buff *buff){
    if (!buff || !buff->buffer) return -1;
    if (fd < 0) return -1;

    if (buff->already_done >= buff->need_to_process) return 0;
    size_t remaining = buff->need_to_process - buff->already_done;

    ssize_t rr = read(fd, buff->buffer + buff->already_done, remaining);

    if (rr == -1 && (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR))
        return 1;
    else if (rr == 0)
        return buff->need_to_process == buff->already_done ? 0: 2;
    else if (rr < 0)
        return -1;

    buff->already_done += rr;
    if (buff->need_to_process == buff->already_done)
        return 0;

    return 1;
}

int btcp_write_ex(int fd, btcp_buff *buff){
    if (!buff || !buff->buffer) return -1;
    if (fd < 0) return -1;

    if (buff->already_done >= buff->need_to_process) return 0;
    size_t remaining = buff->need_to_process - buff->already_done;

    ssize_t wr = write(fd, buff->buffer + buff->already_done, remaining);

    if (wr == -1 && (errno == EWOULDBLOCK || errno == EAGAIN || errno == EINTR))
        return 1;
    else if (wr == 0)
        return buff->need_to_process == buff->already_done ? 0: 2;
    else if (wr < 0)
        return -1;

    buff->already_done += wr;
    if (buff->need_to_process == buff->already_done)
        return 0;

    return 1;
}


int btcp_accept4(int fd, struct sockaddr_in *addr){
    if (fd < 0 || !addr) return -1;

    socklen_t len = sizeof(*addr);

#ifdef __linux
    int new_fd = accept4(
        fd, (struct sockaddr*)addr, &len,
        SOCK_NONBLOCK | SOCK_CLOEXEC
    );
#else
    int new_fd = accept(fd, (struct sockaddr*)addr, &len);
    fcntl(new_fd, F_SETFL, O_NONBLOCK);
    fcntl(new_fd, F_SETFD, FD_CLOEXEC);
#endif

    if (new_fd < 0)
        return -1;

    return new_fd;
}

/* S5_EVENTS */
struct s5_ctx {
    s5_event *events;
    size_t    n_events, cap_events;
    int sfd, epfd;
    s5_client *clients;
    size_t     n_clients, cap_clients;
};

/* ---------- helpers ---------- */
static s5_client* find_client(s5_ctx *ctx, int fd) {
    for (size_t i = 0; i < ctx->n_clients; i++)
        if (ctx->clients[i].fd == fd) return &ctx->clients[i];
    return NULL;
}

static s5_client* find_client_by_peer(s5_ctx *ctx, int peer_fd) {
    for (size_t i = 0; i < ctx->n_clients; i++)
        if (ctx->clients[i].peer_fd == peer_fd) return &ctx->clients[i];
    return NULL;
}

static int push_event(s5_ctx *ctx, s5_event ev) {
    if (ctx->n_events >= ctx->cap_events) {
        size_t ncap = ctx->cap_events ? ctx->cap_events * 2 : 16;
        s5_event *ne = realloc(ctx->events, ncap * sizeof(*ne));
        if (!ne) return -1;
        ctx->events = ne;
        ctx->cap_events = ncap;
    }
    ctx->events[ctx->n_events++] = ev;
    return 0;
}

static void clear_events(s5_ctx *ctx) { ctx->n_events = 0; }

/* ---------- public ---------- */
s5_ctx* s5_ctx_new(int listen_fd) {
    s5_ctx *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    ctx->sfd  = listen_fd;
    ctx->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (ctx->epfd < 0) { free(ctx); return NULL; }

    struct epoll_event ev = { .events = EPOLLIN, .data.fd = listen_fd };
    if (epoll_ctl(ctx->epfd, EPOLL_CTL_ADD, listen_fd, &ev) < 0) {
        close(ctx->epfd); free(ctx); return NULL;
    }
    return ctx;
}

void s5_ctx_free(s5_ctx *ctx) {
    if (!ctx) return;
    for (size_t i = 0; i < ctx->n_clients; i++) {
        btcp_end_buffer(&ctx->clients[i].rx_buff);
        btcp_end_buffer(&ctx->clients[i].tx_buff);
        btcp_end_buffer(&ctx->clients[i].rem_rx_buff);
        btcp_end_buffer(&ctx->clients[i].rem_tx_buff);
        if (ctx->clients[i].fd >= 0) close(ctx->clients[i].fd);
        if (ctx->clients[i].peer_fd >= 0) close(ctx->clients[i].peer_fd);
    }
    free(ctx->clients);
    free(ctx->events);
    if (ctx->epfd >= 0) close(ctx->epfd);
    if (ctx->sfd >= 0)  close(ctx->sfd);
    free(ctx);
}

s5_client* s5_ctx_get_client(s5_ctx *ctx, int fd) {
    return ctx ? find_client(ctx, fd) : NULL;
}

static int s5_ctx_new_client(s5_ctx *ctx, s5_client c) {
    if (!ctx) return -1;
    if (ctx->n_clients >= ctx->cap_clients) {
        size_t ncap = ctx->cap_clients ? ctx->cap_clients * 2 : 16;
        s5_client *nc = realloc(ctx->clients, ncap * sizeof(*nc));
        if (!nc) return -1;
        ctx->clients = nc;
        ctx->cap_clients = ncap;
    }
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = c.fd };
    if (epoll_ctl(ctx->epfd, EPOLL_CTL_ADD, c.fd, &ev) < 0) return -1;
    ctx->clients[ctx->n_clients++] = c;

    if (btcp_init_buffer(sizeof(socks5_client_hello_t), &ctx->clients[ctx->n_clients - 1].rx_buff) < 0) {
        return -1;
    }

    return 0;
}

int s5_ctx_del_client(s5_ctx *ctx, int fd) {
    if (!ctx) return -1;
    s5_client *cli = find_client(ctx, fd);
    if (!cli) return -1;

    btcp_end_buffer(&cli->rx_buff);
    btcp_end_buffer(&cli->tx_buff);
    btcp_end_buffer(&cli->rem_rx_buff);
    btcp_end_buffer(&cli->rem_tx_buff);

    epoll_ctl(ctx->epfd, EPOLL_CTL_DEL, fd, NULL);
    if (cli->fd >= 0) close(cli->fd);

    if (cli->peer_fd >= 0) {
        epoll_ctl(ctx->epfd, EPOLL_CTL_DEL, cli->peer_fd, NULL);
        close(cli->peer_fd);
    }
    for (size_t i = 0; i < ctx->n_clients; i++) {
        if (ctx->clients[i].fd == fd) {
            ctx->clients[i] = ctx->clients[--ctx->n_clients];
            return 0;
        }
    }
    return -1;
}

int s5_ctx_tx(s5_ctx *ctx, int cfd, uint8_t *buff, size_t buff_size) {
    if (!ctx || !buff || !buff_size) return -1;
    s5_client *cli = find_client(ctx, cfd);
    if (!cli) return -1;

    if (!cli->tx_buff.buffer) {
        ssize_t wr = write(cfd, buff, buff_size);
        if (wr > 0) {
            if ((size_t)wr == buff_size) return 0;
            buff += wr;
            buff_size -= wr;
        } else if (wr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -1;
        }
    }

    if (cli->tx_buff.buffer) {
        size_t nsz = cli->tx_buff.need_to_process + buff_size;
        uint8_t *nb = realloc(cli->tx_buff.buffer, nsz);
        if (!nb) return -1;
        memcpy(nb + cli->tx_buff.need_to_process, buff, buff_size);
        cli->tx_buff.buffer = nb;
        cli->tx_buff.need_to_process = nsz;
    } else {
        if (btcp_init_buffer(buff_size, &cli->tx_buff) < 0) return -1;
        memcpy(cli->tx_buff.buffer, buff, buff_size);
    }
    struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT, .data.fd = cfd };
    epoll_ctl(ctx->epfd, EPOLL_CTL_MOD, cfd, &ev);
    return 0;
}

int s5_ctx_rem_tx(s5_ctx *ctx, int cfd, uint8_t *buff, size_t buff_size) {
    if (!ctx || !buff || !buff_size) return -1;
    s5_client *cli = find_client(ctx, cfd);
    if (!cli || cli->peer_fd < 0) return -1;

    if (!cli->rem_tx_buff.buffer) {
        ssize_t wr = write(cli->peer_fd, buff, buff_size);
        if (wr > 0) {
            if ((size_t)wr == buff_size) return 0; // Всё отправлено
            buff += wr;
            buff_size -= wr;
        } else if (wr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -1;
        }
    }

    if (cli->rem_tx_buff.buffer) {
        size_t nsz = cli->rem_tx_buff.need_to_process + buff_size;
        uint8_t *nb = realloc(cli->rem_tx_buff.buffer, nsz);
        if (!nb) return -1;
        memcpy(nb + cli->rem_tx_buff.need_to_process, buff, buff_size);
        cli->rem_tx_buff.buffer = nb;
        cli->rem_tx_buff.need_to_process = nsz;
    } else {
        if (btcp_init_buffer(buff_size, &cli->rem_tx_buff) < 0) return -1;
        memcpy(cli->rem_tx_buff.buffer, buff, buff_size);
    }
    struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT, .data.fd = cli->peer_fd };
    epoll_ctl(ctx->epfd, EPOLL_CTL_MOD, cli->peer_fd, &ev);
    return 0;
}

bool s5_ctx_poll(s5_ctx *ctx, int timeout) {
    if (!ctx) return false;
    clear_events(ctx);

    struct epoll_event ee[S5_MAX_EPOLL];
    int n = epoll_wait(ctx->epfd, ee, S5_MAX_EPOLL, timeout);
    if (n < 0 && errno == EINTR) return false;
    if (n < 0) return false;

    for (int i = 0; i < n; i++) {
        int fd = ee[i].data.fd;

        /* --- accept --- */
        if (fd == ctx->sfd) {
            while (1) {
                struct sockaddr_in a;
                int nf = btcp_accept4(fd, &a);
                if (nf < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    continue;
                }
                s5_client c = {
                    .fd = nf, .addr = a, .rx_mode = S5_RX_FIXED,
                    .peer_fd = -1, .state = S5_ST_GREETING, .pending = 0
                };
                if (s5_ctx_new_client(ctx, c) < 0) { close(nf); continue; }
                push_event(ctx, (s5_event){ .fd = nf, .type = EV_CONN, .metadata.addr = a });
            }
            continue;
        }

        s5_client *cli = find_client(ctx, fd);
        s5_client *cli_by_peer = cli ? NULL : find_client_by_peer(ctx, fd);

        if (cli_by_peer) {
            cli = cli_by_peer;
            if (ee[i].events & EPOLLOUT) {
                if (cli->state == S5_ST_CONNECTING) {
                    int so_err = 0; socklen_t so_len = sizeof(so_err);
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len);
                    if (so_err != 0) {
                        send_reply(ctx, cli->fd, SOCKS5_REP_GENERAL_FAILURE, 0, 0);
                        s5_ctx_del_client(ctx, cli->fd);
                        continue;
                    }

                    struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
                    epoll_ctl(ctx->epfd, EPOLL_CTL_MOD, fd, &ev);

                    if (btcp_init_buffer(S5_STREAM_SZ, &cli->rem_rx_buff) < 0) {
                        s5_ctx_del_client(ctx, cli->fd);
                        continue;
                    }

                    send_reply(ctx, cli->fd, SOCKS5_REP_SUCCESS,
                               cli->rem_addr.sin_addr.s_addr,
                               cli->rem_addr.sin_port);

                    cli->state = S5_ST_STREAMING;
                    push_event(ctx, (s5_event){ .fd = cli->fd, .type = EV_REM_CONN });
                    continue;
                } else {
                    int rc = btcp_write_ex(fd, &cli->rem_tx_buff);
                    if (rc < 0 || rc == 2) { s5_ctx_del_client(ctx, cli->fd); continue; }
                    if (rc == 0 && cli->rem_tx_buff.already_done == cli->rem_tx_buff.need_to_process) {
                        btcp_end_buffer(&cli->rem_tx_buff);
                        struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
                        epoll_ctl(ctx->epfd, EPOLL_CTL_MOD, fd, &ev);
                    }
                }
            }
            if (ee[i].events & EPOLLIN) {
                size_t before = cli->rem_rx_buff.already_done;
                int rc = btcp_read_ex(fd, &cli->rem_rx_buff);
                if (rc < 0) { s5_ctx_del_client(ctx, cli->fd); continue; }

                if (cli->rem_rx_buff.already_done > before) {
                    size_t sz = cli->rem_rx_buff.already_done;
                    uint8_t *copy = malloc(sz);
                    if (!copy) { s5_ctx_del_client(ctx, cli->fd); continue; }
                    memcpy(copy, cli->rem_rx_buff.buffer, sz);

                    push_event(ctx, (s5_event){
                        .fd = cli->fd, .type = EV_REM_DATA,
                        .metadata.buffer = { .buf = copy, .size = sz }
                    });
                    cli->rem_rx_buff.already_done = 0;
                }
                if (rc == 2) { // EOF
                    s5_ctx_del_client(ctx, cli->fd);
                    continue;
                }
            }
            if (ee[i].events & (EPOLLERR | EPOLLHUP)) {
                s5_ctx_del_client(ctx, cli->fd);
            }
            continue;
        }

        if (!cli) continue;

        /* --- client fd --- */
        if (ee[i].events & EPOLLIN) {
            if (cli->state == S5_ST_STREAMING) {
                uint8_t *buf = malloc(16384);
                if (!buf) { s5_ctx_del_client(ctx, fd); continue; }

                ssize_t rr = read(fd, buf, 16384);
                if (rr > 0) {
                    uint8_t *shrunk = realloc(buf, rr);
                    buf = shrunk ? shrunk : buf;

                    push_event(ctx, (s5_event){
                        .fd = fd, .type = EV_CLI_DATA,
                        .metadata.buffer = { .buf = buf, .size = rr }
                    });
                } else {
                    free(buf);
                    if (rr == 0 || (rr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        s5_ctx_del_client(ctx, fd);
                    }
                }
                continue;
            }

            size_t before = cli->rx_buff.already_done;
            int rc = btcp_read_ex(fd, &cli->rx_buff);

            if (rc < 0) { s5_ctx_del_client(ctx, fd); continue; }

            if (rc == 2) {
                if (cli->state == S5_ST_STREAMING && cli->rx_buff.already_done > before) {
                    push_event(ctx, (s5_event){
                        .fd = fd, .type = EV_CLI_DATA,
                        .metadata.buffer = { .buf = cli->rx_buff.buffer, .size = cli->rx_buff.already_done }
                    });
                }
                s5_ctx_del_client(ctx, fd);
                continue;
            }

            if (rc == 0) {
                s5_target tgt;
                s5_proto_status st = s5_ctx_process_proto(ctx, cli, cli->rx_buff.buffer, cli->rx_buff.already_done, &tgt);

                if (st == S5_PROTO_READY) {
                    push_event(ctx, (s5_event){
                        .fd = fd, .type = EV_CONNECT_REQ,
                        .metadata.target = tgt
                    });
                } else if (st == S5_PROTO_ERROR) {
                    s5_ctx_del_client(ctx, fd);
                }
            }
        }

        if (ee[i].events & EPOLLOUT) {
            int rc = btcp_write_ex(fd, &cli->tx_buff);
            if (rc < 0 || rc == 2) { s5_ctx_del_client(ctx, fd); continue; }
            if (rc == 0 && cli->tx_buff.already_done == cli->tx_buff.need_to_process) {
                btcp_end_buffer(&cli->tx_buff);
                struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
                epoll_ctl(ctx->epfd, EPOLL_CTL_MOD, fd, &ev);
            }
        }

        if (ee[i].events & (EPOLLERR | EPOLLHUP)) {
            s5_ctx_del_client(ctx, fd);
        }
    }
    return ctx->n_events > 0;
}

bool s5_ctx_pop_event(s5_ctx *ctx, s5_event *ev) {
    if (!ctx || !ev || ctx->n_events == 0) return false;
    *ev = ctx->events[0];
    ctx->n_events--;
    memmove(ctx->events, ctx->events + 1, ctx->n_events * sizeof(*ctx->events));
    return true;
}

int s5_ctx_add_peer(s5_ctx *ctx, int peer_fd) {
    if (!ctx || peer_fd < 0) return -1;
    struct epoll_event ev = { .events = EPOLLOUT, .data.fd = peer_fd };
    return epoll_ctl(ctx->epfd, EPOLL_CTL_ADD, peer_fd, &ev);
}

/* S5_API */
static void send_domain_reply(s5_ctx *ctx, int cfd, uint8_t rep, const char *dom, uint8_t domlen, in_port_t port) {
    socks5_reply_t r = {
        .version = SOCKS5_VERSION, .reply = rep,
        .reserved = 0, .addr_type = SOCKS5_ATYP_DOMAIN_NAME
    };
    uint8_t out[sizeof(r) + 1 + domlen + sizeof(port)];
    uint8_t *p = out;
    memcpy(p, &r, sizeof(r)); p += sizeof(r);
    *p++ = domlen;
    memcpy(p, dom, domlen);   p += domlen;
    memcpy(p, &port, sizeof(port)); p += sizeof(port);
    s5_ctx_tx(ctx, cfd, out, p - out);
}

void send_reply(s5_ctx *ctx, int cfd, uint8_t rep, in_addr_t ip, in_port_t port) {
    socks5_reply_t r = {
        .version = SOCKS5_VERSION, .reply = rep,
        .reserved = 0, .addr_type = SOCKS5_ATYP_IPV4
    };
    uint8_t out[sizeof(r) + sizeof(ip) + sizeof(port)];
    memcpy(out, &r, sizeof(r));
    memcpy(out + sizeof(r), &ip, sizeof(ip));
    memcpy(out + sizeof(r) + sizeof(ip), &port, sizeof(port));
    s5_ctx_tx(ctx, cfd, out, sizeof(out));
}

int start_nonblock_connect(s5_ctx *ctx, s5_client *cli, const struct sockaddr_in *target) {
    int rfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (rfd < 0) return -1;

    if (connect(rfd, (struct sockaddr*)target, sizeof(*target)) < 0) {
        if (errno != EINPROGRESS) { close(rfd); return -1; }
    }

    if (s5_ctx_add_peer(ctx, rfd) < 0) {
        close(rfd); return -1;
    }

    cli->peer_fd = rfd;
    cli->state   = S5_ST_CONNECTING;
    return 0;
}

/* ============================================================
 *  Реализация недостающей функции
 * ============================================================ */
int s5_ctx_connect_target(s5_ctx *ctx, int cfd, s5_target *tgt) {
    if (!ctx || !tgt) return -1;

    s5_client *cli = s5_ctx_get_client(ctx, cfd);
    if (!cli) return -1;

    struct sockaddr_in target_addr;
    if (s5_ctx_resolve_addr(cfd, ctx, tgt, &target_addr) < 0) {
        /* resolve уже отправил ошибку и удалил клиента */
        return -1;
    }

    if (start_nonblock_connect(ctx, cli, &target_addr) < 0) {
        send_reply(ctx, cfd, SOCKS5_REP_GENERAL_FAILURE, 0, 0);
        s5_ctx_del_client(ctx, cfd);
        return -1;
    }

    /* сохраняем адрес для формирования success-reply позже */
    cli->rem_addr = target_addr;
    return 0;
}

s5_proto_status s5_ctx_process_proto(
    s5_ctx *ctx, s5_client *cli,
    uint8_t *d, size_t n,
    s5_target *out_tgt
) {
    (void)ctx;

    switch (cli->state) {
        case S5_ST_GREETING: {
            if (n < sizeof(socks5_client_hello_t)) return S5_PROTO_ERROR;

            uint8_t nmethods = ((socks5_client_hello_t*)d)->num_methods;
            cli->pending = nmethods;
            cli->state   = S5_ST_METHODS;

            btcp_end_buffer(&cli->rx_buff);
            btcp_init_buffer(nmethods, &cli->rx_buff);

            return S5_PROTO_CONTINUE;
        }
        case S5_ST_METHODS: {
            int ok = 0;
            for (size_t i = 0; i < n; i++)
                if (d[i] == SOCKS5_AUTH_NO_AUTH) { ok = 1; break; }

            socks5_server_hello_t h = {
                .version = SOCKS5_VERSION,
                .method  = ok ? SOCKS5_AUTH_NO_AUTH : SOCKS5_AUTH_NOT_ACCEPT
            };
            s5_ctx_tx(ctx, cli->fd, (uint8_t*)&h, sizeof(h));

            if (!ok) return S5_PROTO_ERROR;

            btcp_end_buffer(&cli->rx_buff);
            btcp_init_buffer(sizeof(socks5_request_t), &cli->rx_buff);
            cli->state = S5_ST_REQ_HEAD;
            return S5_PROTO_CONTINUE;
        }
        case S5_ST_REQ_HEAD: {
            if (n < sizeof(socks5_request_t)) return S5_PROTO_ERROR;
            socks5_request_t *req = (socks5_request_t*)d;
            if (req->version != SOCKS5_VERSION || req->command != SOCKS5_CMD_CONNECT) {
                send_reply(ctx, cli->fd, SOCKS5_REP_COMMAND_NOT_SUPPORTED, 0, 0);
                return S5_PROTO_ERROR;
            }
            if (req->addr_type == SOCKS5_ATYP_IPV4) {
                cli->pending = 0;
                btcp_end_buffer(&cli->rx_buff);
                btcp_init_buffer(sizeof(in_addr_t) + sizeof(in_port_t), &cli->rx_buff);
                cli->state = S5_ST_REQ_BODY;
            } else if (req->addr_type == SOCKS5_ATYP_DOMAIN_NAME) {
                cli->pending = 0xFF;
                btcp_end_buffer(&cli->rx_buff);
                btcp_init_buffer(1, &cli->rx_buff);
                cli->state = S5_ST_REQ_BODY;
            } else {
                send_reply(ctx, cli->fd, SOCKS5_REP_ADDR_TYPE_NOT_SUPPORTED, 0, 0);
                return S5_PROTO_ERROR;
            }
            return S5_PROTO_CONTINUE;
        }
        case S5_ST_REQ_BODY: {
            if (cli->pending == 0xFF && n == 1) {
                uint8_t domlen = d[0];
                cli->pending = domlen;
                btcp_end_buffer(&cli->rx_buff);
                btcp_init_buffer(domlen + sizeof(in_port_t), &cli->rx_buff);
                return S5_PROTO_CONTINUE;
            }

            if (cli->pending == 0) { /* IPv4 */
                in_addr_t ip; in_port_t port;
                memcpy(&ip, d, sizeof(ip));
                memcpy(&port, d + sizeof(ip), sizeof(port));
                out_tgt->is_domain = false;
                out_tgt->addr.sin_family = AF_INET;
                out_tgt->addr.sin_addr.s_addr = ip;
                out_tgt->addr.sin_port = port;
            } else { /* DOMAIN */
                uint8_t domlen = cli->pending;
                memcpy(out_tgt->domain, d, domlen);
                out_tgt->domain[domlen] = '\0';
                out_tgt->domlen = domlen;
                in_port_t port;
                memcpy(&port, d + domlen, sizeof(port));
                out_tgt->port = port;
                out_tgt->is_domain = true;
            }

            btcp_end_buffer(&cli->rx_buff);
            cli->rx_mode = S5_RX_STREAMING;
            cli->state   = S5_ST_STREAMING;

            return S5_PROTO_READY;
        }
        default:
            return S5_PROTO_ERROR;
    }
}

int s5_ctx_resolve_addr(
    int fd, s5_ctx *ctx, s5_target *tgt, struct sockaddr_in *output
) {
    struct sockaddr_in target_addr = {0};
    target_addr.sin_family = AF_INET;

    if (tgt->is_domain) {
        struct hostent *he = gethostbyname(tgt->domain);
        if (!he || he->h_addrtype != AF_INET) {
            send_domain_reply(ctx, fd, SOCKS5_REP_HOST_UNREACHABLE, tgt->domain, tgt->domlen, tgt->port);
            s5_ctx_del_client(ctx, fd);
            return -1;
        }
        target_addr.sin_addr = *(struct in_addr*)he->h_addr_list[0];
        target_addr.sin_port = tgt->port;
    } else {
        target_addr = tgt->addr;
    }

    *output = target_addr;
    return 0;
}


#endif
