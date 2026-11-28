#include <uapi/linux/ptrace.h>
#include <uapi/linux/in.h>
#include <uapi/linux/in6.h>

struct event_t {
    u32 pid;
    u32 uid;
    u32 kind;
    u16 port;
    u16 family;
    char comm[16];
};

BPF_PERF_OUTPUT(events);

static __always_inline void fill_event(struct event_t *event, u32 kind) {
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->uid = (u32)bpf_get_current_uid_gid();
    event->kind = kind;
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
}
