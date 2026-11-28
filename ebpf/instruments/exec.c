TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct event_t event = {};
    fill_event(&event, 1);
    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
