# XSOCKS5

Tiny STB (zero-dependencies, single header) C library for SOCKS5 proxy implementation. Features:
- Single thread, works via `epoll()`
- Has event-driven model
- You can change remote target 
- You can modify traffic from client AND from remote
- DOES NOT support IPv6
- DOES NOT support auth

## Building

Project uses `gcc`

```sh
./script/build
./bin/main
```

This launches basic SOCKS5 proxy on 0.0.0.0:1080. You can test it with:

```sh
curl --socks5 127.0.0.1:1080 ifconfig.me
```

## Example

```c
int main(){
    int lf = ...; // bind, listen TCP server socket or socketpair, whatever 
    
    s5_ctx *ctx = s5_ctx_new(lf);
    if (!ctx) return -1;
    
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
                    // you can change target
                    s5_ctx_connect_target(ctx, ev.fd, &ev.metadata.target);
                    break;
    
                case EV_REM_CONN:
                    printf("[FD %d] Remote connected successfully\n", ev.fd);
                    break;
    
                case EV_CLI_DATA:
                    // you can modify buffer
                    fprintf(stderr, "[DEBUG] EV_CLI_DATA: fd=%d, size=%zu\n", ev.fd, ev.metadata.buffer.size);
                    s5_ctx_rem_tx(ctx, ev.fd, ev.metadata.buffer.buf, ev.metadata.buffer.size);
                    free(ev.metadata.buffer.buf);
                    break;
    
                case EV_REM_DATA:
                    // you can modify buffer here too
                    fprintf(stderr, "[DEBUG] EV_REM_DATA: fd=%d, size=%zu\n", ev.fd, ev.metadata.buffer.size);
                    s5_ctx_tx(ctx, ev.fd, ev.metadata.buffer.buf, ev.metadata.buffer.size);
                    free(ev.metadata.buffer.buf);
                    break;
            }
        }
    }
}
```
