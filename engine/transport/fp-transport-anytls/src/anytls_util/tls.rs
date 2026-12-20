//! TLS utilities for certificate generation and configuration

use crate::anytls_util::{AnyTlsError, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerConfig;
use rustls::{ClientConfig, RootCertStore};
use std::path::Path;
use std::sync::Arc;

impl From<rustls::Error> for AnyTlsError {
    fn from(err: rustls::Error) -> Self {
        AnyTlsError::Tls(format!("rustls error: {}", err))
    }
}

impl From<rcgen::Error> for AnyTlsError {
    fn from(err: rcgen::Error) -> Self {
        AnyTlsError::Tls(format!("rcgen error: {}", err))
    }
}

/// Generate a self-signed certificate for testing
///
/// This generates a certificate similar to the Go version:
/// - ECDSA P-256 key (default for rcgen, better performance than RSA 2048)
/// - Valid for reasonable duration (rcgen default, typically 1 year)
/// - Server authentication usage
/// - Supports localhost and custom server names
pub fn generate_key_pair() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    generate_key_pair_with_name(None)
}

/// Generate a self-signed certificate with a specific server name
pub fn generate_key_pair_with_name(
    server_name: Option<&str>,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    // Determine server name to use
    let name = server_name.unwrap_or("localhost");

    // Use rcgen's simple API to generate self-signed certificate
    // This is the recommended approach for basic use cases
    let subject_alt_names = vec![name.to_string(), "localhost".to_string()];
    let certified_key = rcgen::generate_simple_self_signed(subject_alt_names)?;

    // Serialize to DER format
    let cert_der = certified_key.cert.der();
    let key_der = certified_key.signing_key.serialize_der();

    // Convert to rustls types
    // CertificateDer implements From<&[u8]>, but we need 'static lifetime
    // So we clone into a Vec<u8> and use it
    let cert_der_vec: Vec<u8> = cert_der.to_vec();
    let cert_der: CertificateDer<'static> = cert_der_vec.into();
    let key_der: PrivateKeyDer<'static> = PrivateKeyDer::Pkcs8(key_der.into());

    Ok((cert_der, key_der))
}

/// Return the installed process crypto provider, or fall back to the compiled classical provider.
pub fn default_crypto_provider() -> Arc<CryptoProvider> {
    if let Some(provider) = CryptoProvider::get_default() {
        return Arc::clone(provider);
    }
    // Single isolated fallback for builds that compile only the classical `ring` backend
    // prior to optional hybrid provider selection.
    #[expect(deprecated, reason = "classical ring fallback when only ring provider is compiled")]
    {
        Arc::new(rustls::crypto::ring::default_provider())
    }
}

/// Create a server TLS config with a generated certificate using the default crypto provider.
pub fn create_server_config() -> Result<Arc<ServerConfig>> {
    create_server_config_with_provider(default_crypto_provider())
}

/// Create a server TLS config with a generated certificate and an explicit crypto provider.
pub fn create_server_config_with_provider(provider: Arc<CryptoProvider>) -> Result<Arc<ServerConfig>> {
    let (cert, key) = generate_key_pair()?;

    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;

    Ok(Arc::new(config))
}

/// Create a server TLS config by loading certificate/private key from disk (PEM).
pub fn create_server_config_from_files<P: AsRef<Path>>(cert_path: P, key_path: P) -> Result<Arc<ServerConfig>> {
    create_server_config_from_files_with_provider(cert_path, key_path, default_crypto_provider())
}

/// Load PEM-encoded certificate chain and private key from disk.
pub fn load_cert_and_key_from_files<P: AsRef<Path>>(
    cert_path: P,
    key_path: P,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = CertificateDer::pem_file_iter(&cert_path)
        .map_err(|e| AnyTlsError::Tls(format!("failed to read certificate {:?}: {e}", cert_path.as_ref())))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| AnyTlsError::Tls(format!("failed to parse certificate: {e}")))?;
    if certs.is_empty() {
        return Err(AnyTlsError::Tls(format!(
            "no certificates found in {:?}",
            cert_path.as_ref()
        )));
    }

    let key = PrivateKeyDer::from_pem_file(&key_path).map_err(|e| {
        AnyTlsError::Tls(format!("failed to parse private key {:?}: {e}", key_path.as_ref()))
    })?;

    Ok((certs, key))
}

/// Create a server TLS config by loading certificate/private key from disk (PEM) with an explicit crypto provider.
pub fn create_server_config_from_files_with_provider<P: AsRef<Path>>(
    cert_path: P,
    key_path: P,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ServerConfig>> {
    let (certs, key) = load_cert_and_key_from_files(cert_path, key_path)?;

    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    Ok(Arc::new(config))
}

/// Certificate verifier that accepts all certificates (for testing/legacy self-signed only).
/// Uses the chosen [`CryptoProvider`] for handshake signature verification instead of
/// hardcoding a separate backend.
#[derive(Debug)]
pub(crate) struct InsecureVerifier {
    provider: Arc<CryptoProvider>,
}

impl InsecureVerifier {
    pub(crate) fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl rustls::client::danger::ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Accept all certificates (for testing only)
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Create a client TLS config using the default crypto provider.
///
/// When `insecure_skip_verify` is `false` (the default), certificates are validated
/// against the Mozilla root CA bundle via `webpki-roots`.
///
/// When `insecure_skip_verify` is `true`, all certificates are accepted without
/// verification — suitable only for testing with self-signed certificates.
pub fn create_client_config(insecure_skip_verify: bool) -> Result<Arc<ClientConfig>> {
    create_client_config_with_provider(insecure_skip_verify, default_crypto_provider())
}

/// Create a client TLS config with an explicit crypto provider.
pub fn create_client_config_with_provider(
    insecure_skip_verify: bool,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ClientConfig>> {
    if insecure_skip_verify {
        tracing::warn!(
            "TLS certificate verification is DISABLED (insecure_skip_verify=true). \
             Do NOT use this in production."
        );

        let root_store = RootCertStore::empty();
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        config
            .dangerous()
            .set_certificate_verifier(Arc::new(InsecureVerifier::new(provider)));

        Ok(Arc::new(config))
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(Arc::new(config))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_client_config_secure() {
        let config = create_client_config(false);
        assert!(config.is_ok());
        assert!(Arc::strong_count(&config.unwrap()) >= 1);
    }

    #[test]
    fn test_create_client_config_insecure() {
        let config = create_client_config(true);
        assert!(config.is_ok());
        assert!(Arc::strong_count(&config.unwrap()) >= 1);
    }

    #[test]
    fn test_generate_key_pair() {
        // Should now succeed
        let (cert, key) = generate_key_pair().unwrap();
        assert!(!cert.as_ref().is_empty());
        match &key {
            PrivateKeyDer::Pkcs8(data) => assert!(!data.secret_pkcs8_der().is_empty()),
            PrivateKeyDer::Pkcs1(data) => assert!(!data.secret_pkcs1_der().is_empty()),
            PrivateKeyDer::Sec1(data) => assert!(!data.secret_sec1_der().is_empty()),
            _ => panic!("Unexpected key type"),
        }
    }

    #[test]
    fn test_generate_key_pair_with_name() {
        let (cert, key) = generate_key_pair_with_name(Some("example.com")).unwrap();
        assert!(!cert.as_ref().is_empty());
        match &key {
            PrivateKeyDer::Pkcs8(data) => assert!(!data.secret_pkcs8_der().is_empty()),
            PrivateKeyDer::Pkcs1(data) => assert!(!data.secret_pkcs1_der().is_empty()),
            PrivateKeyDer::Sec1(data) => assert!(!data.secret_sec1_der().is_empty()),
            _ => panic!("Unexpected key type"),
        }
    }

    #[test]
    fn test_create_server_config() {
        let config = create_server_config().unwrap();
        assert!(Arc::strong_count(&config) >= 1);
    }

    #[test]
    fn test_explicit_provider_configs_and_verifier_schemes() {
        let provider = default_crypto_provider();
        let expected_schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        assert!(!expected_schemes.is_empty());

        let verifier = InsecureVerifier::new(Arc::clone(&provider));
        assert_eq!(
            rustls::client::danger::ServerCertVerifier::supported_verify_schemes(&verifier),
            expected_schemes
        );

        let server = create_server_config_with_provider(Arc::clone(&provider)).unwrap();
        let client_secure = create_client_config_with_provider(false, Arc::clone(&provider)).unwrap();
        let client_insecure = create_client_config_with_provider(true, provider).unwrap();
        assert!(Arc::strong_count(&server) >= 1);
        assert!(Arc::strong_count(&client_secure) >= 1);
        assert!(Arc::strong_count(&client_insecure) >= 1);
    }

    fn encode_pem(label: &str, der: &[u8]) -> String {
        const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            b64.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
            b64.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
        }
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    #[test]
    fn test_create_server_config_from_pem_files() {
        let (cert, key) = generate_key_pair().unwrap();
        let dir = std::env::temp_dir().join(format!("fp-anytls-pem-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, encode_pem("CERTIFICATE", cert.as_ref())).unwrap();
        std::fs::write(&key_path, encode_pem("PRIVATE KEY", key.secret_der())).unwrap();

        let cfg = create_server_config_from_files(&cert_path, &key_path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(cfg.is_ok(), "PEM file loading failed: {:?}", cfg.err());
    }
}
