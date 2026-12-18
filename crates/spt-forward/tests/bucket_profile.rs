use spt_forward::TokenBucket;
use std::hint::black_box;
use std::time::Instant;

#[test]
#[ignore = "explicit synthetic constructor benchmark; no wall-time CI assertion"]
fn bucket_startup_profile() {
    const N: usize = 250_000;
    eprintln!("handle_bytes={} batch={N}", size_of::<TokenBucket>());
    for rate in [0, 400_000_000] {
        let mut builds = Vec::new();
        let mut clones = Vec::new();
        let mut acquisitions = Vec::new();
        for trial in 0..28 {
            let mut buckets = Vec::with_capacity(N);
            let start = Instant::now();
            for index in 0..N {
                buckets.push(black_box(TokenBucket::new(black_box(rate), black_box((index + 1) as u64))));
            }
            let build_time = start.elapsed().as_secs_f64() * 1_000.0;
            let mut dup = Vec::with_capacity(N);
            let start = Instant::now();
            for bucket in &buckets {
                dup.push(black_box(bucket.clone()));
            }
            let clone_time = start.elapsed().as_secs_f64() * 1_000.0;
            let start = Instant::now();
            for token in &dup {
                assert!(black_box(token).try_acquire(1).is_none());
            }
            let acquire_time = start.elapsed().as_secs_f64() * 1_000.0;
            assert_eq!(buckets.len(), N);
            assert_eq!(dup.len(), N);
            if trial >= 4 {
                builds.push(build_time);
                clones.push(clone_time);
                acquisitions.push(acquire_time);
            }
        }
        let median = |times: &mut Vec<f64>| {
            times.sort_by(f64::total_cmp);
            (times[11] + times[12]) / 2.0
        };
        println!("rate={rate} construct_p50_ms={:.3} clone_p50_ms={:.3} acquire_p50_ms={:.3}",
            median(&mut builds), median(&mut clones), median(&mut acquisitions));
    }
}

