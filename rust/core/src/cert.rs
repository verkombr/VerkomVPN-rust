//! Certificado do gateway: hash, pin e leitura sem confiar na CA
//! (port de `core.py`).

use std::io::Read;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConnection, DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

/// SHA-256 do certificado em hex (formato do openfortivpn `--trusted-cert`).
pub fn cert_sha256(der: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(der);
    let digest = h.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Erro de parsing do DER (as mensagens espelham as do Python).
#[derive(Debug)]
pub struct DerError(String);

impl DerError {
    fn new(msg: &str) -> Self {
        Self(msg.to_string())
    }
}

impl std::fmt::Display for DerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DerError {}

/// Le um TLV DER em `buf[pos]`: devolve (tag, inicio do valor, fim).
fn der_tlv(buf: &[u8], pos: usize) -> Result<(u8, usize, usize), DerError> {
    let tag = *buf.get(pos).ok_or_else(|| DerError::new("DER truncado"))?;
    let length = *buf
        .get(pos + 1)
        .ok_or_else(|| DerError::new("DER truncado"))?;
    let mut pos = pos + 2;
    let length = if length & 0x80 != 0 {
        let n = usize::from(length & 0x7f);
        if !(1..=4).contains(&n) {
            return Err(DerError::new("comprimento DER invalido"));
        }
        let bytes = buf
            .get(pos..pos + n)
            .ok_or_else(|| DerError::new("DER truncado"))?;
        let mut v = 0u64;
        for b in bytes {
            v = (v << 8) | u64::from(*b);
        }
        pos += n;
        usize::try_from(v).map_err(|_| DerError::new("DER truncado"))?
    } else {
        usize::from(length)
    };
    let end = pos
        .checked_add(length)
        .ok_or_else(|| DerError::new("DER truncado"))?;
    if end > buf.len() {
        return Err(DerError::new("DER truncado"));
    }
    Ok((tag, pos, end))
}

/// `pin-sha256` da chave publica (formato do OpenConnect `--servercert`).
pub fn cert_spki_pin(der: &[u8]) -> Result<String, DerError> {
    let (tag, pos, _end) = der_tlv(der, 0)?; // Certificate
    if tag != 0x30 {
        return Err(DerError::new("certificado invalido"));
    }
    let (tag, mut pos, tbs_end) = der_tlv(der, pos)?; // tbsCertificate
    if tag != 0x30 {
        return Err(DerError::new("certificado invalido"));
    }
    if der.get(pos) == Some(&0xa0) {
        // [0] version (opcional)
        pos = der_tlv(der, pos)?.2;
    }
    // serial, assinatura, emissor, validade, sujeito
    for _ in 0..5 {
        pos = der_tlv(der, pos)?.2;
    }
    let (tag, pos, spki_end) = der_tlv(der, pos)?; // subjectPublicKeyInfo
    if tag != 0x30 || spki_end > tbs_end {
        return Err(DerError::new("certificado invalido"));
    }
    let mut h = Sha256::new();
    h.update(&der[pos..spki_end]);
    let digest = h.finalize();
    Ok(format!(
        "pin-sha256:{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    ))
}

/// Estado do pin: `'new'` (primeiro uso), `'ok'` (igual ao fixado) ou `'changed'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinState {
    New,
    Ok,
    Changed,
}

impl PinState {
    pub fn as_str(self) -> &'static str {
        match self {
            PinState::New => "new",
            PinState::Ok => "ok",
            PinState::Changed => "changed",
        }
    }
}

/// Conferencia do pin registrado (o resultado NAO pode sobrescrever o pin:
/// a sessao so grava `sha` quando decide confiar).
pub fn check_pin(
    certs: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    cert: &str,
) -> PinState {
    match certs.get(key).and_then(serde_json::Value::as_str) {
        None => PinState::New,
        Some(old) => {
            if old == cert {
                PinState::Ok
            } else {
                PinState::Changed
            }
        }
    }
}

/// Verificador que aceita qualquer certificado so para captura-lo:
/// a confianca vem do hash fixado, nao da CA.
#[derive(Debug)]
struct CaptureVerifier(Arc<std::sync::Mutex<Option<Vec<u8>>>>);

impl ServerCertVerifier for CaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = Some(end_entity.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dhe_public_key: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dhe_public_key: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }
}

/// Provider de criptografia (ring). So "deprecado" por nao ter algoritmos
/// pos-quanticos; nao importa para capturar o certificado do gateway.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Conecta, faz o TLS e devolve o certificado do gateway (DER).
pub fn get_server_cert(host: &str, port: u32, timeout: u64) -> Result<Vec<u8>, std::io::Error> {
    use std::io;

    let port: u16 = u16::try_from(port).map_err(|_| io::Error::other("porta inválida"))?;
    let captured: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::new(std::sync::Mutex::new(None));
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .map_err(|e| io::Error::other(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaptureVerifier(captured.clone())))
        .with_no_client_auth();
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|e| io::Error::other(e.to_string()))?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| io::Error::other(e.to_string()))?;

    let mut sock = TcpStream::connect((host, port))?;
    sock.set_read_timeout(Some(Duration::from_secs(timeout)))?;
    sock.set_write_timeout(Some(Duration::from_secs(timeout)))?;
    let mut readbuf = vec![0u8; 16 * 1024];
    let mut wrote_all = false;
    while conn.is_handshaking() {
        if !wrote_all {
            match conn.write_tls(&mut sock) {
                Ok(0) => wrote_all = true,
                Ok(_) => {}
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => wrote_all = true,
                Err(e) => return Err(e),
            }
        }
        let n = match sock.read(&mut readbuf) {
            Ok(0) => return Err(io::Error::other("conexao encerrada durante o TLS")),
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) => return Err(e),
        };
        if n > 0 {
            let mut rd = &readbuf[..n];
            conn.read_tls(&mut rd)
                .map_err(|e| io::Error::other(e.to_string()))?;
            conn.process_new_packets()
                .map_err(|e| io::Error::other(e.to_string()))?;
        } else {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let cert = captured.lock().unwrap().clone();
    cert.ok_or_else(|| io::Error::other("servidor nao enviou certificado"))
}
