//! A plain client: it checks the server against the CA in the state root.
use super::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::io::{Read, Write};
use std::net::TcpStream;

pub(in super::super) struct Client {
    pub(super) address: String,
    config: Arc<rustls::ClientConfig>,
}

pub(super) type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

pub(super) fn raw_post(body: &str) -> String {
    format!(
        "POST /v1/companion HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

impl Client {
    pub(super) fn new(state: &Path, address: &str) -> Self {
        crate::install_rustls_crypto_provider();
        let ca = std::fs::read(state.join(SERVER_CA)).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&ca).unwrap())
            .unwrap();
        Self {
            address: address.into(),
            config: Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ),
        }
    }

    pub(super) fn tcp(&self) -> TcpStream {
        let socket = TcpStream::connect(&self.address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        socket
    }

    pub(super) fn tls(&self) -> Tls {
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let connection = rustls::ClientConnection::new(self.config.clone(), name).unwrap();
        rustls::StreamOwned::new(connection, self.tcp())
    }

    /// Whatever comes back until the connection ends; empty when refused.
    pub(super) fn raw(&self, request: &[u8]) -> String {
        let mut stream = self.tls();
        let mut response = Vec::new();
        if stream.write_all(request).is_ok() {
            let _ignored = stream.read_to_end(&mut response);
        }
        String::from_utf8(response).unwrap()
    }

    pub(super) fn send_and_drop(&self, message: &Value) {
        let mut stream = self.tls();
        stream
            .write_all(raw_post(&message.to_string()).as_bytes())
            .unwrap();
        stream.flush().unwrap();
    }

    pub(super) fn ok(&self, message: &Value) -> Value {
        let response = self.raw(raw_post(&message.to_string()).as_bytes());
        let (head, body) = response.split_once("\r\n\r\n").expect("a response");
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        serde_json::from_str(body).unwrap()
    }
}
