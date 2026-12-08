pub use forge_wire::IssuerAuth;

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::IssuerAuth;

    fn digest(secret: &str) -> [u8; 32] {
        Sha256::digest(secret.as_bytes()).into()
    }

    #[test]
    fn diagnostics_do_not_expose_credentials_or_digests() -> Result<(), crate::config::ConfigError>
    {
        let secret = "diagnostic-credential-sentinel";
        let config = crate::config::BackendConfig::new(
            std::net::IpAddr::from([127, 0, 0, 1]),
            8810,
            secret,
            forge_domain::ForgeBackendId::from_uuid(uuid::Uuid::from_u128(1)),
            forge_domain::OrchestrationIssuerId::from_uuid(uuid::Uuid::from_u128(2)),
        )?;
        let diagnostic = format!("{config:?} {:?}", IssuerAuth::new(secret));
        assert!(!diagnostic.contains(secret));
        assert!(!diagnostic.contains(&format!("{:?}", digest(secret))));
        Ok(())
    }
}
