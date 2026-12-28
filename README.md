# Network Monitor

A packet sniffer for Linux written in C++17 with raw sockets. It captures live
traffic, dissects each packet layer by layer, filters packets by IP address and
can replay the ones that match.

The stack and the queues are written from scratch instead of using the standard
library, because this started as a data structures project.

## How it works

```
            queue            queue           queue
 capture  -------> dissect -------> filter -------> replay ---(3 failures)---> backup
 (raw socket)      (stack)         (src, dst)      (raw socket)                (last try)
```

- Each stage runs in its own thread and hands packets on through a thread-safe
  linked-list queue.
- The dissector pushes one entry per layer onto a stack: Ethernet, then IPv4 or
  IPv6, then TCP or UDP. Malformed headers are reported, never read past their end.
- A packet that can't be sent is tried three times, then once more by the backup
  stage before it is dropped.
- After more than 5 oversized frames (over 1500 bytes), further oversized frames
  are skipped.

## Build

Needs Linux, CMake and a C++17 compiler.

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build    # the tests need neither root nor a network
```

## Run

Raw sockets need root. Only capture on networks where you are allowed to.

```bash
sudo ./build/network_monitor eth0                       # monitor for 60 seconds
sudo ./build/network_monitor eth0 --seconds 0           # monitor until Ctrl+C
sudo ./build/network_monitor eth0 --src 192.168.1.10    # replay packets from this address
```

| Option | Meaning |
|---|---|
| `--src IP`, `--dst IP` | Only keep packets from or to this address |
| `--seconds N` | Stop after N seconds (default 60, 0 = until Ctrl+C) |
| `--no-replay` | Only monitor, never send packets |

Replay needs `--src` or `--dst`. Without a filter it would send all captured
traffic back onto the network. It is also off on loopback interfaces, where every
replayed packet would be captured and replayed again.

Example output:

```
[2026-01-10 14:30:18.123] Dissected packet ID=5 src=192.168.1.10 dst=192.168.1.1 layers=(3)
[2026-01-10 14:30:18.134] Filtered packet ID=5 src=192.168.1.10 dst=192.168.1.1 size=1514 estimated_delay_ms=1.514
[2026-01-10 14:30:18.156] Replayed packet ID=5 size=1514 delay_ms=1
```

## Limits

- Linux only, because it uses `AF_PACKET` sockets.
- IPv6 extension headers are not followed.
- Frames sent by this machine are not captured, so that replayed packets are not
  captured again.

## Layout

| Path | Contents |
|---|---|
| `src/containers.h` | Thread-safe `Stack` and `Queue` |
| `src/packet.h` | `Packet` and the layer parsers |
| `src/main.cpp` | Sockets, worker threads and command line |
| `tests/packet_tests.cpp` | Tests with hand-made frames |
