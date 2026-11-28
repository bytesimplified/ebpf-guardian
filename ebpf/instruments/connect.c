// IPv4 and IPv6 sockaddr layouts share family and port at the start.
struct guardian_sockaddr_prefix {
    u16 family;
    u16 port;
};

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    struct guardian_sockaddr_prefix address = {};
    if (args->addrlen < sizeof(address))
        return 0;
    if (bpf_probe_read_user(&address, sizeof(address),
                            (void *)args->uservaddr) != 0)
        return 0;
    if (address.family != 2 && address.family != 10)
        return 0;
    struct event_t event = {};
    fill_event(&event, 2);
    event.family = address.family;
    event.port = bpf_ntohs(address.port);
    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
