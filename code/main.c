#define STB_SOCKS5_PROXY_IMPLEMENTATION

#include <stdio.h>
#include "../stb_socks5.h"

int main(void) {
    int lf = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int one = 1;
    setsockopt(lf, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port   = htons(1080);
    a.sin_addr.s_addr = INADDR_ANY;

    if (0 > bind(lf, (struct sockaddr*)&a, sizeof(a))) {
        fprintf(stderr, "[main] failed to bind\n");
        return -1;
    }

    listen(lf, 256);

    s5_ctx *ctx = s5_ctx_new(lf);
    if (!ctx) return 1;

    printf("SOCKS5 Server started on :1080\n");

    while (1) {
        if (!s5_ctx_poll(ctx, 100)) continue;

        s5_event ev;
        while (s5_ctx_pop_event(ctx, &ev)) {

            switch (ev.type) {
                case EV_CONN:
                    printf("[FD %d] Client connected\n", ev.fd);
                    break;

                case EV_CONNECT_REQ:
                    s5_ctx_connect_target(ctx, ev.fd, &ev.metadata.target);
                    break;

                case EV_REM_CONN:
                    printf("[FD %d] Remote connected successfully\n", ev.fd);
                    break;

                case EV_CLI_DATA:
                    fprintf(stderr, "[DEBUG] EV_CLI_DATA: fd=%d, size=%zu\n", ev.fd, ev.metadata.buffer.size);
                    s5_ctx_rem_tx(ctx, ev.fd, ev.metadata.buffer.buf, ev.metadata.buffer.size);
                    free(ev.metadata.buffer.buf);
                    break;

                case EV_REM_DATA:
                    fprintf(stderr, "[DEBUG] EV_REM_DATA: fd=%d, size=%zu\n", ev.fd, ev.metadata.buffer.size);
                    s5_ctx_tx(ctx, ev.fd, ev.metadata.buffer.buf, ev.metadata.buffer.size);
                    free(ev.metadata.buffer.buf);
                    break;
            }
        }
    }

    s5_ctx_free(ctx);
    return 0;
}
