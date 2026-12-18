//! Owned localhost TCP under fixed concurrency. No SSH or external target.
use std::sync::Arc;
use std::time::{Duration, Instant};

use spt_forward::{copy_bidirectional_throttled, TokenBucket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Barrier;
use tokio::task::JoinSet;

fn bytes(mut seed: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 40) as u8
        })
        .collect()
}

async fn sample(a: &[u8], b: &[u8], barrier: Arc<Barrier>) -> Duration {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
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
    drop(listener);
    let (mut a_reader, mut a_writer) = a_outer.into_split();
    let (mut b_reader, mut b_writer) = b_outer.into_split();
    let mut at_a = vec![0; b.len()];
    let mut at_b = vec![0; a.len()];
    barrier.wait().await;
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

type Pair = Arc<(Vec<u8>, Vec<u8>)>;

async fn batch(data: &[Pair]) -> Vec<Duration> {
    let count = data.len();
    let barrier = Arc::new(Barrier::new(count));
    let mut tasks = JoinSet::new();
    for pair in data.iter().cloned() {
        let local = Arc::clone(&barrier);
        tasks.spawn(async move { sample(&pair.0, &pair.1, local).await });
    }
    let mut times = Vec::with_capacity(count);
    while let Some(time) = tasks.join_next().await {
        times.push(time.unwrap());
    }
    assert_eq!(times.len(), count);
    times
}

fn millis(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "explicit localhost load benchmark"]
async fn local_tcp_relay_concurrency() {
    for lanes in [8, 32] {
        let fixture: Vec<Pair> = (0..lanes)
            .map(|idx| Arc::new((bytes(31 + idx, 1024 * 1024), bytes(43 + idx, 1024 * 1024 + 19))))
            .collect();
        let (mut durations, mut longest) = tokio::time::timeout(Duration::from_secs(60), async {
            for _ in 0..3 {
                batch(&fixture).await;
            }
            let mut timings = Vec::new();
            let mut slowest = Vec::new();
            for _ in 0..20 {
                let one = batch(&fixture).await;
                slowest.push(*one.iter().max().unwrap());
                timings.extend(one);
            }
            (timings, slowest)
        })
        .await
        .expect("local synthetic concurrency group did not finish");
        durations.sort_unstable();
        longest.sort_unstable();
        println!(
            "tcp_loopback_lanes={lanes} lane_samples={} lane_p50_ms={:.3} lane_p95_ms={:.3} batch_max_p95_ms={:.3}",
            durations.len(), millis(durations[durations.len() / 2]),
            millis(durations[durations.len() * 95 / 100 - 1]), millis(longest[18])
        );
    }
}

