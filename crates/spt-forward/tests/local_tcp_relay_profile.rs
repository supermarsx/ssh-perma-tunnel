//! Owned, IPv4 localhost TCP pairs. No authentication, remote peer, or WAN.
use std::time::{Duration, Instant};

use spt_forward::{copy_bidirectional_throttled, TokenBucket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn bytes(mut seed: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 40) as u8
        })
        .collect()
}

async fn sample(a: &[u8], b: &[u8], listener: &TcpListener) -> Duration {
    let addr = listener.local_addr().unwrap();
    let (a_outer, (mut a_relay, a_peer)) =
        tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
    let (b_outer, (mut b_relay, b_peer)) =
        tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
    assert_eq!(a_outer.local_addr().unwrap(), a_peer);
    assert_eq!(b_outer.local_addr().unwrap(), b_peer);
    for stream in [&a_outer, &b_outer, &a_relay, &b_relay] {
        assert!(stream.local_addr().unwrap().ip().is_loopback());
        stream.set_nodelay(true).unwrap();
    }
    let (mut a_reader, mut a_writer) = a_outer.into_split();
    let (mut b_reader, mut b_writer) = b_outer.into_split();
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
#[ignore = "explicit localhost-only benchmark, not a CI speed assertion"]
async fn local_tcp_relay_profile() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    for size in [4 * 1024, 8 * 1024 * 1024] {
        let a = bytes(31, size);
        let b = bytes(43, size + 19);
        let timings = tokio::time::timeout(Duration::from_secs(30), async {
            for _ in 0..4 {
                sample(&a, &b, &listener).await;
            }
            let mut timings = Vec::new();
            for _ in 0..24 {
                timings.push(sample(&a, &b, &listener).await);
            }
            timings.sort_unstable();
            timings
        })
        .await
        .expect("local synthetic transfer did not finish");
        println!(
            "tcp_loopback_bytes={} samples={} p50_ms={:.3} p95_ms={:.3}",
            a.len() + b.len(),
            timings.len(),
            (timings[11].as_secs_f64() + timings[12].as_secs_f64()) * 500.0,
            timings[22].as_secs_f64() * 1_000.0
        );
    }
}

