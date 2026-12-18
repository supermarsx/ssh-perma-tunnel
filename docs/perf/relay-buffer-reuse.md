# Relay buffer reuse: isolated paired run

This is a no-network CPU and copy benchmark, not an SSH throughput result.
The production buffer size remains 16 KiB.

- Baseline: `4aee80bff58d018ba98dc70842ed264d04bfd655`.
- Candidate: `67ca9c8df5f5c91a93ac69ae29a3361f5a1b12b4`.
- Both use the same limiter blob, Tokio 1.54.2 and Rust 1.100.1, with a release
  build on the same host and a current-thread runtime.
- Each copy reads and verifies 65,536 chunks (244–257 bytes), 16,449,551 bytes
  in one direction, and verifies EOF and both directional counters.
- ABBA order, four warm-ups and 24 timed samples per variant per round.
  Durations below include the synthetic reader and byte-checking writer.

| Reader path | Round | Baseline median / p95 | Candidate median / p95 |
| --- | ---: | ---: | ---: |
| Requires initialized memory | 1 | 13.155 / 13.891 ms | 2.004 / 2.214 ms |
| Requires initialized memory | 2 | 14.200 / 19.194 ms | 2.019 / 3.896 ms |
| Requires initialized memory | 3 | 13.706 / 14.283 ms | 1.985 / 2.496 ms |
| Writes directly into ReadBuf | 1 | 2.077 / 2.238 ms | 1.970 / 2.204 ms |
| Writes directly into ReadBuf | 2 | 2.097 / 2.374 ms | 1.948 / 2.181 ms |
| Writes directly into ReadBuf | 3 | 2.114 / 2.359 ms | 2.109 / 2.395 ms |

The baseline rebuilt the ReadBuf for every chunk. For a reader that asks Tokio
to initialize the writable region, this resets its knowledge of which bytes
are already initialized. The candidate retains that knowledge while clearing
only the filled part. Readers that already write into the buffer without
requiring initialization showed little change; the paired benchmark cannot
extrapolate to a particular network, protocol or reader.

[Hosted verification](https://github.com/supermarsx/ssh-perma-tunnel/actions/runs/50225862295/job/154904093392)
passed 75 benchmark and 14 bidirectional relay tests, including delivery of
uneven chunks without forwarding any bytes left over from earlier reads.
