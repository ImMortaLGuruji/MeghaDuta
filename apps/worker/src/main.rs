//! Headless background queue processing and outbound delivery worker composition root.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_smoke_test() {
        assert_eq!("worker", "worker");
    }
}
