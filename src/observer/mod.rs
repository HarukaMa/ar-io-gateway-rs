pub mod arweave_upload;
pub mod assessor;
pub mod cranker;
pub mod cranker_proto;
pub mod http;
pub mod report;
pub mod runner;
pub mod scheduler;
pub mod solana;
pub mod solana_submit;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
