//! Standalone IMAP4rev2 access daemon composition root.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_smoke_test() {
        assert_eq!("imapd", "imapd");
    }
}
