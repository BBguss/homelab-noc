//! Prints one `Metrics` sample as JSON after 2 s.
use noc_agent::collect::MetricsSampler;

fn main() {
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64)
    };
    let mut s = MetricsSampler::new();
    s.sample(now());
    std::thread::sleep(std::time::Duration::from_secs(2));
    let m = s.sample(now());
    println!("{}", serde_json::to_string_pretty(&m).unwrap());
}
