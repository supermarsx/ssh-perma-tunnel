//! Synthetic same-process comparison. Not an SSH, socket or WAN benchmark.
use std::time::{Duration, Instant};

use spt_forward::{copy_bidirectional_throttled, TokenBucket};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};

fn bytes(mut seed: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 40) as u8
        })
        .collect()
}

async fn sample(a: &[u8], b: &[u8], capacity: usize) -> Duration {
    let (a_outer, mut a_relay) = duplex(capacity);
    let (mut b_relay, b_outer) = duplex(capacity);
    let (mut a_reader, mut a_writer) = split(a_outer);
    let (mut b_reader, mut b_writer) = split(b_outer);
    let mut at_a = vec![0; b.len()];
    let mut at_b = vec![0; a.len()];
    let start = Instant::now();
    let (stats, wa, wb, ra, rb) = tokio::join!(
        copy_bidirectional_throttled(
            &mut a_relay,
            &mut b_relay,
            TokenBucket::unlimited(),
            TokenBucket::unlimited()
        ),
        async {
            a_writer.write_all(a).await?;
            a_writer.shutdown().await
        },
        async {
            b_writer.write_all(b).await?;
            b_writer.shutdown().await
        },
        a_reader.read_exact(&mut at_a),
        b_reader.read_exact(&mut at_b),
    );
    let elapsed = start.elapsed();
    let stats = stats.unwrap();
    wa.unwrap();
    wb.unwrap();
    ra.unwrap();
    rb.unwrap();
    assert_eq!(stats.a_to_b, a.len() as u64);
    assert_eq!(stats.b_to_a, b.len() as u64);
    assert_eq!(&at_a, b);
    assert_eq!(&at_b, a);
    elapsed
}

#[tokio::test]
#[ignore = "explicit synthetic comparison, not a latency or throughput gate"]
async fn synthetic_buffer_profile() {
    let a = bytes(31, 8 * 1024 * 1024);
    let b = bytes(43, 8 * 1024 * 1024 + 19);
    for capacity in [8 * 1024, 64 * 1024, 256 * 1024] {
        let timings = tokio::time::timeout(Duration::from_secs(90), async {
            for _ in 0..4 {
                sample(&a, &b, capacity).await;
            }
            let mut timings = Vec::new();
            for _ in 0..24 {
                timings.push(sample(&a, &b, capacity).await);
            }
            timings.sort_unstable();
            timings
        })
        .await
        .expect("synthetic transfer did not finish");
        println!(
            "pipe_capacity_bytes={capacity} two_way_bytes={} samples={} p50_ms={:.3} p95_ms={:.3}",
            a.len() + b.len(),
            timings.len(),
            timings[timings.len() / 2].as_secs_f64() * 1_000.0,
            timings[22].as_secs_f64() * 1_000.0
        );
    }
}
