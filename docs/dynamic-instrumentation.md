# Dynamic instrumentation

Run an isolated, operator-controlled probe manager without restarting the observer.
Each supported probe owns an independent BCC instance and perf buffer; attach and
detach are idempotent, failed attachments are not published, and cleanup attempts
every active handle. Only the existing exec/connect templates may be loaded.

Offline demo:

```sh
printf 'status\nattach exec\nstatus\ndetach connect\nquit\n' | python3 -m guardian.dynamic --simulate
```

Live (disposable Linux VM, BCC installed):

```sh
sudo /usr/bin/python3 -m guardian.dynamic --observe --probe connect
```

Type attach exec, detach connect, status, or quit in the operator terminal.
Ctrl-C also cleans up. Live commands must originate from a tty, not a pipe.
The LLM advisor cannot issue these commands. Output is JSONL; status and
lifecycle records expose active probes. Existing static observer is unchanged.

Independent nonblocking polls are interleaved with terminal input. This is an
experimental implementation, not a lossless telemetry system. BCC/kernel
attachment and cleanup have not been verified in a Linux integration test.
