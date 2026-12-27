pub mod bill;
pub mod diff;
pub mod hook;
pub mod ingest;
pub mod json;
pub mod mcp;
pub mod playbook;
pub mod redline;
pub mod rules;
pub mod selftest;
pub mod zlib;

#[cfg(test)]
mod tests {
    #[test]
    fn selftest_suite_passes() {
        let n = crate::selftest::run_selftest().expect("unclause selftest");
        assert!(n >= 22);
    }
}
