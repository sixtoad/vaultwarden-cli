//! The companion listener's real accept path, on Linux and macOS.
use super::*;
use crate::adapters::paused_client::{paused_exchange, provider, server_identity, write_private};

const CLIENT: &[u8] = include_bytes!("../../../tests/companion-tls/client.pem");
const CLIENT_KEY: &[u8] = include_bytes!("../../../tests/companion-tls/client-key.pem");
const CLIENT_CA: &[u8] = include_bytes!("../../../tests/companion-tls/ca.pem");

#[test]
fn companion_client_may_pause_in_the_middle_of_the_handshake() {
    let (_dir, root, app) = provider();
    let (certificate, key) = server_identity(&root);
    let ca = write_private(&root, "client-ca.pem", CLIENT_CA);
    let leaf = identity::fingerprint(&CertificateDer::from_pem_slice(CLIENT).unwrap());
    let store = serde_json::json!({"version":1,"identities":[{"fingerprint":leaf,"label":"Mac"}]});
    let store = write_private(&root, identity::STORE_FILE, store.to_string().as_bytes());
    let loopback = "127.0.0.1:0".parse().unwrap();
    let service = Companion::bind(loopback, &certificate, &key, &ca, &store).unwrap();
    let address = service.listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let stop = stop.clone();
        std::thread::spawn(move || service.serve(app, stop))
    };
    let body = r#"{"version":1,"command":"session"}"#;
    let request = format!(
        "POST /v1/companion HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let reply = paused_exchange(address, Some((CLIENT, CLIENT_KEY)), &request);
    stop.store(true, Ordering::Release);
    assert_eq!(server.join().unwrap(), Ok(()));
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}
