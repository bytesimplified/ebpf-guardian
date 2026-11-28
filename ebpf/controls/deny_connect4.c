#include <uapi/linux/bpf.h>

int deny_connect4(struct bpf_sock_addr *ctx) {
    // user_port is in network byte order. Return 0 to deny, 1 to permit.
    return ctx->user_port == bpf_htons(GUARDIAN_DENY_PORT) ? 0 : 1;
}
