//! Throughput driver — push N bytes through a forward, measure goodput.

use async_trait::async_trait;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::driver::{BenchContext, BenchmarkDriver, ImpactLevel};
use crate::result::{BenchResult, MetricSet};

/// Goodput driver. `iterations` is interpreted as the number of write blocks
/// to send; total bytes = `iterations * payload_size`.
#[derive(Default, Debug)]
pub struct ThroughputDriver;

#[async_trait]
impl BenchmarkDriver for ThroughputDriver {
    fn name(&self) -> &'static str {
        "throughput"
    }
    fn impact(&self) -> ImpactLevel {
        ImpactLevel::Synthetic
    }
    async fn run(&self, ctx: &BenchContext) -> BenchResult {
        let block_len = ctx.payload_size.max(1) as u64;
        let target = block_len.checked_mul(ctx.iterations);
        let started_at = spt_core::timestamp::UtcTimestamp::now().to_rfc3339();
        let start = Instant::now();
        let deadline = tokio::time::Instant::now() + ctx.max_duration;
        let mut errors = Vec::new();
        let mut written = 0u64;
        let mut read_back = 0u64;
        let mut dial_ms = None;
        let mut transfer = None;

        if let Some(total) = target {
            let conn = tokio::time::timeout_at(deadline, (ctx.connector)()).await;
            dial_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
            match conn {
                Ok(Ok(stream)) => {
                    let started = Instant::now();
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let write_fut = async {
                        let mut buf = vec![0; CHUNK];
                        while written < total {
                            let len = (total - written).min(CHUNK as u64) as usize;
                            fill_fixture(written, &mut buf[..len]);
                            let mut sent = 0;
                            while sent < len {
                                let n = writer
                                    .write(&buf[sent..len])
                                    .await
                                    .map_err(|e| format!("write: {e}"))?;
                                if n == 0 {
                                    return Err("write: stream made no progress".into());
                                }
                                sent += n;
                                written += n as u64;
                            }
                        }
                        writer
                            .shutdown()
                            .await
                            .map_err(|e| format!("shutdown: {e}"))
                    };
                    let read_fut = async {
                        let mut buf = vec![0; CHUNK];
                        let mut expected = vec![0; CHUNK];
                        let mut matches = true;
                        loop {
                            let n = reader
                                .read(&mut buf)
                                .await
                                .map_err(|e| format!("read: {e}"))?;
                            if n == 0 {
                                break;
                            }
                            if matches && (n as u64) <= total.saturating_sub(read_back) {
                                fill_fixture(read_back, &mut expected[..n]);
                                matches = buf[..n] == expected[..n];
                            } else {
                                matches = false;
                            }
                            read_back = read_back.saturating_add(n as u64);
                            if read_back > total {
                                return Err("echo: returned more than the target length".into());
                            }
                        }
                        if read_back != total {
                            return Err("echo: ended before the target length".into());
                        }
                        if !matches {
                            return Err("echo: returned data differs from the fixture".into());
                        }
                        Ok(())
                    };
                    let (w, r) = tokio::join!(
                        tokio::time::timeout_at(deadline, write_fut),
                        tokio::time::timeout_at(deadline, read_fut),
                    );
                    transfer = Some(started.elapsed());
                    for (phase, outcome) in [("write", w), ("read", r)] {
                        match outcome {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => errors.push(err),
                            Err(_) => errors.push(format!("{phase}: benchmark deadline exceeded")),
                        }
                    }
                }
                Ok(Err(e)) => errors.push(format!("connect: {e}")),
                Err(_) => errors.push("connect: benchmark deadline exceeded".into()),
            }
        } else {
            errors.push("payload size times iterations exceeds the byte counter".into());
        }

        let elapsed = start.elapsed();
        let mut extras = std::collections::BTreeMap::from([
            ("bytes_written".into(), written as f64),
            ("bytes_read".into(), read_back as f64),
        ]);
        if let Some(total) = target {
            extras.insert("bytes_target".into(), total as f64);
        }
        if let Some(ms) = dial_ms {
            extras.insert("dial_ms".into(), ms);
        }
        if let Some(duration) = transfer {
            extras.insert("transfer_ms".into(), duration.as_secs_f64() * 1000.0);
        }
        let goodput = if errors.is_empty() {
            transfer.map(|d| read_back as f64 / d.as_secs_f64().max(0.000_001))
        } else {
            None
        };
        BenchResult {
            driver: self.name().into(),
            duration_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            iterations_completed: written / block_len,
            iterations_attempted: ctx.iterations,
            payload_size: ctx.payload_size,
            errors,
            metrics: MetricSet {
                throughput_bps: goodput,
                extras,
                ..Default::default()
            },
            throttles_applied: Vec::new(),
            env: ctx.env.clone(),
            started_at,
        }
    }
}

const CHUNK: usize = 64 * 1024;

/// Generate a reproducible, non-repeating fixture by absolute byte offset.
/// Avoids compressible repeated blocks and lets arbitrary read boundaries verify
/// against exactly the same stream without keeping all transmitted bytes.
fn fill_fixture(mut offset: u64, mut out: &mut [u8]) {
    while !out.is_empty() {
        let mut z = (offset / 8 + 1).wrapping_mul(0x9E3779B97F4A7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        let bytes = (z ^ (z >> 31)).to_le_bytes();
        let skip = (offset % 8) as usize;
        let n = (8 - skip).min(out.len());
        out[..n].copy_from_slice(&bytes[skip..skip + n]);
        offset += n as u64;
        out = &mut out[n..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::{BoxedStream, Connector};
    use crate::result::BenchEnv;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn env() -> BenchEnv {
        BenchEnv {
            os: "test".into(),
            arch: "x86_64".into(),
            spt_version: "0.0.0".into(),
            ..Default::default()
        }
    }

    /// Build a `Connector` whose stream is one end of a `tokio::io::duplex`
    /// pair. The other end runs an in-process echo task that reads everything
    /// the driver writes and writes it back, then closes when EOF is observed.
    fn echo_connector(cap: usize) -> Connector {
        Box::new(move || {
            Box::pin(async move {
                let (a, mut b) = tokio::io::duplex(cap);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        match tokio::io::AsyncReadExt::read(&mut b, &mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tokio::io::AsyncWriteExt::write_all(&mut b, &buf[..n])
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = b.shutdown().await;
                });
                let boxed: BoxedStream = Box::pin(a);
                Ok(boxed)
            })
        })
    }

    /// Connector that always returns a fresh I/O error on construction.
    fn failing_connector() -> Connector {
        Box::new(|| {
            Box::pin(async move {
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "boom",
                ))
            })
        })
    }

    fn ctx(connector: Connector, iters: u64, payload: usize) -> BenchContext {
        BenchContext {
            iterations: iters,
            payload_size: payload,
            max_duration: Duration::from_secs(5),
            connector,
            allow_production_impact: false,
            env: env(),
        }
    }

    #[test]
    fn name_and_impact_constant() {
        let d = ThroughputDriver;
        assert_eq!(d.name(), "throughput");
        assert_eq!(d.impact(), ImpactLevel::Synthetic);
    }

    #[tokio::test]
    async fn echo_drives_full_roundtrip() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(echo_connector(64 * 1024), 4, 1024)).await;
        assert_eq!(r.driver, "throughput");
        assert!(r.errors.is_empty(), "errors = {:?}", r.errors);
        assert_eq!(r.iterations_attempted, 4);
        assert_eq!(r.iterations_completed, 4);
        assert_eq!(r.payload_size, 1024);
        // bytes_written ≈ 4*1024; bytes_read should equal bytes_written.
        let written = r
            .metrics
            .extras
            .get("bytes_written")
            .copied()
            .unwrap_or(0.0);
        let read_back = r.metrics.extras.get("bytes_read").copied().unwrap_or(0.0);
        assert!((written - 4096.0).abs() < f64::EPSILON);
        assert!((read_back - 4096.0).abs() < f64::EPSILON);
        // throughput_bps should be > 0.
        assert!(r.metrics.throughput_bps.unwrap_or(0.0) > 0.0);
        // started_at is a RFC3339 string.
        assert!(r.started_at.contains('T'));
    }

    #[tokio::test]
    async fn connect_error_recorded_in_errors_vec() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(failing_connector(), 2, 64)).await;
        assert_eq!(r.iterations_completed, 0);
        assert_ne!(r.errors, [] as [std::string::String; 0]);
        assert!(
            r.errors.iter().any(|s| s.starts_with("connect:")),
            "errors = {:?}",
            r.errors
        );
        // bytes_written remains 0.
        let w = r
            .metrics
            .extras
            .get("bytes_written")
            .copied()
            .unwrap_or(-1.0);
        assert!((w - 0.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn zero_iterations_yields_zero_bytes_no_error() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(echo_connector(8 * 1024), 0, 512)).await;
        assert!(r.errors.is_empty(), "errors = {:?}", r.errors);
        assert_eq!(r.iterations_completed, 0);
        let w = r
            .metrics
            .extras
            .get("bytes_written")
            .copied()
            .unwrap_or(-1.0);
        assert!((w - 0.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn payload_size_one_is_safe_block_size_floor() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(echo_connector(4096), 3, 0)).await;
        // payload_size=0 → block is at least 1 byte (via max(1)).
        // iterations_completed = bytes_written / max(1, block.len()) so ≥ 3.
        assert!(r.errors.is_empty(), "errors = {:?}", r.errors);
        assert!(r.iterations_completed >= 3);
        let w = r
            .metrics
            .extras
            .get("bytes_written")
            .copied()
            .unwrap_or(0.0);
        assert!(w >= 3.0);
    }

    #[tokio::test]
    async fn env_metadata_is_preserved_in_result() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(echo_connector(16 * 1024), 2, 256)).await;
        assert_eq!(r.env.os, "test");
        assert_eq!(r.env.arch, "x86_64");
        assert_eq!(r.env.spt_version, "0.0.0");
    }

    #[tokio::test]
    async fn bytes_target_matches_iterations_times_payload() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(echo_connector(64 * 1024), 5, 1024)).await;
        let target = r.metrics.extras.get("bytes_target").copied().unwrap_or(0.0);
        assert!((target - 5120.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn large_block_size_drives_more_bytes() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(echo_connector(256 * 1024), 2, 8 * 1024)).await;
        assert!(r.errors.is_empty(), "errors = {:?}", r.errors);
        let w = r
            .metrics
            .extras
            .get("bytes_written")
            .copied()
            .unwrap_or(0.0);
        assert!((w - (2.0 * 8.0 * 1024.0)).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn duration_ms_is_recorded_and_finite() {
        let d = ThroughputDriver;
        let r = d.run(&ctx(echo_connector(16 * 1024), 2, 512)).await;
        // duration_ms is always set (u64::MAX is the fallback).
        assert!(r.duration_ms < u64::MAX);
    }
    #[tokio::test]
    async fn truncated_echo_retains_both_partial_counters() {
        let connector: Connector = Box::new(|| {
            Box::pin(async {
                let (client, mut peer) = tokio::io::duplex(16);
                tokio::spawn(async move {
                    let mut prefix = [0; 7];
                    peer.read_exact(&mut prefix).await.unwrap();
                    peer.write_all(&prefix).await.unwrap();
                    peer.shutdown().await.unwrap();
                });
                Ok(Box::pin(client) as BoxedStream)
            })
        });
        let result = ThroughputDriver.run(&ctx(connector, 3, CHUNK)).await;
        assert!(result.errors.iter().any(|e| e.starts_with("write:")));
        assert!(result.errors.iter().any(|e| e.starts_with("echo:")));
        assert_eq!(result.metrics.extras["bytes_read"], 7.0);
        assert!(result.metrics.extras["bytes_written"] >= 7.0);
        assert!(result.metrics.extras["bytes_written"] < (3 * CHUNK) as f64);
        assert!(result.metrics.throughput_bps.is_none());
    }

    #[tokio::test]
    async fn equal_length_corruption_is_not_goodput() {
        let connector: Connector = Box::new(|| {
            Box::pin(async {
                let (client, mut peer) = tokio::io::duplex(64);
                tokio::spawn(async move {
                    let mut fixture = Vec::new();
                    peer.read_to_end(&mut fixture).await.unwrap();
                    fixture[3] ^= 1;
                    peer.write_all(&fixture).await.unwrap();
                    peer.shutdown().await.unwrap();
                });
                Ok(Box::pin(client) as BoxedStream)
            })
        });
        let result = ThroughputDriver.run(&ctx(connector, 1, 21)).await;
        assert_eq!(result.metrics.extras["bytes_written"], 21.0);
        assert_eq!(result.metrics.extras["bytes_read"], 21.0);
        assert!(result.metrics.throughput_bps.is_none());
        assert_eq!(
            result.errors,
            ["echo: returned data differs from the fixture"]
        );
    }

    #[test]
    fn fixture_matches_unaligned_chunks_and_varies_across_buffers() {
        let mut full = vec![0; CHUNK + 13];
        fill_fixture(0, &mut full);
        let mut piece = [0; 13];
        fill_fixture(CHUNK as u64, &mut piece);
        assert_eq!(full[CHUNK..], piece);
        assert_ne!(full[..13], piece);
        fill_fixture(3, &mut piece);
        assert_eq!(full[3..16], piece);
    }
}
