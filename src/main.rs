use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ptr;

use boring2::asn1::{Asn1Integer, Asn1Time};
use boring2::bn::BigNum;
use boring2::hash::{Hasher, MessageDigest, hmac_sha1, hmac_sha256};
use boring2::pkey::{Id, PKey, Private};
use boring2::rand::rand_bytes;
use boring2::sign::{Signer, Verifier};
use boring2::ssl::{SslConnector, SslMethod};
use boring2::symm::{Cipher, decrypt_aead, encrypt_aead};
use boring2::x509::store::X509StoreBuilder;
use boring2::x509::{X509, X509NameBuilder};
use foreign_types::ForeignType;
use hickory_proto::op::{Message, Query, UpdateMessage};
use hickory_proto::rr::{Name, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use serde::Deserialize;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

struct NullIpDevice;

struct DummyRx;
impl RxToken for DummyRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&[])
    }
}

struct DummyTx;
impl TxToken for DummyTx {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        f(&mut buf)
    }
}

impl Device for NullIpDevice {
    type RxToken<'a> = DummyRx where Self: 'a;
    type TxToken<'a> = DummyTx where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        None
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(DummyTx)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

#[derive(Debug, Deserialize)]
struct SampleYamlConfig {
    name: String,
    port: u16,
}

fn generate_ed25519_pkey() -> PKey<Private> {
    let mut pub_raw = [0u8; 32];
    let mut priv_raw = [0u8; 64];
    unsafe {
        boring_sys2::ED25519_keypair(pub_raw.as_mut_ptr(), priv_raw.as_mut_ptr());
        let evp = boring_sys2::EVP_PKEY_new_raw_private_key(
            boring_sys2::EVP_PKEY_ED25519,
            ptr::null_mut(),
            priv_raw.as_ptr(),
            32,
        );
        assert!(!evp.is_null(), "EVP_PKEY_new_raw_private_key failed");
        PKey::from_ptr(evp)
    }
}

async fn verify_boring2_crypto_and_cert() {
    // 1. CSPRNG + Ed25519 keypair + sign/verify
    let mut random_buf = [0u8; 32];
    rand_bytes(&mut random_buf).expect("rand_bytes");

    let pkey = generate_ed25519_pkey();
    let msg = b"synthetic-verify-payload";
    let mut signer = Signer::new_without_digest(&pkey).expect("ed25519 signer");
    let sig = signer.sign_oneshot_to_vec(msg).expect("ed25519 sign");
    let mut verifier = Verifier::new_without_digest(&pkey).expect("ed25519 verifier");
    assert!(verifier.verify_oneshot(&sig, msg).expect("ed25519 verify"));
    assert_eq!(pkey.id(), Id::ED25519);

    // 2. Self-signed Ed25519 X.509 certificate (replacing rcgen)
    let mut name_builder = X509NameBuilder::new().expect("x509 name builder");
    name_builder.append_entry_by_text("CN", "verify.local").expect("CN");
    let name = name_builder.build();

    let bn = BigNum::from_u32(1).expect("bignum");
    let serial = Asn1Integer::from_bn(&bn).expect("serial");
    let not_before = Asn1Time::days_from_now(0).expect("not_before");
    let not_after = Asn1Time::days_from_now(365).expect("not_after");

    let mut cert_b2 = X509::builder().expect("x509 builder");
    cert_b2.set_version(2).expect("v3");
    cert_b2.set_serial_number(&serial).expect("serial");
    cert_b2.set_subject_name(&name).expect("subj");
    cert_b2.set_issuer_name(&name).expect("iss");
    cert_b2.set_not_before(&not_before).expect("nb");
    cert_b2.set_not_after(&not_after).expect("na");
    cert_b2.set_pubkey(&pkey).expect("pk");
    cert_b2
        .sign(&pkey, unsafe { MessageDigest::from_ptr(ptr::null()) })
        .expect("x509 ed25519 sign");
    let cert = cert_b2.build();
    let der = cert.to_der().expect("cert to_der");
    assert!(!der.is_empty());

    // 3. AEAD: AES-128-GCM, AES-256-GCM (boring2::symm) + ChaCha20-Poly1305 (boring_sys2::EVP_AEAD)
    let key16 = [0x11u8; 16];
    let key32 = [0x22u8; 32];
    let nonce = [0x33u8; 12];
    let aad = b"aad-header";
    for (cipher, key) in [
        (Cipher::aes_128_gcm(), &key16[..]),
        (Cipher::aes_256_gcm(), &key32[..]),
    ] {
        let mut tag = [0u8; 16];
        let ct = encrypt_aead(cipher, key, Some(&nonce), aad, msg, &mut tag).expect("encrypt_aead");
        let pt = decrypt_aead(cipher, key, Some(&nonce), aad, &ct, &tag).expect("decrypt_aead");
        assert_eq!(pt, msg);
    }
    unsafe {
        let ctx = boring_sys2::EVP_AEAD_CTX_new(
            boring_sys2::EVP_aead_chacha20_poly1305(),
            key32.as_ptr(),
            key32.len(),
            16,
        );
        assert!(!ctx.is_null());
        let mut sealed = vec![0u8; msg.len() + 16];
        let mut sealed_len = 0usize;
        assert_eq!(
            boring_sys2::EVP_AEAD_CTX_seal(
                ctx,
                sealed.as_mut_ptr(),
                &mut sealed_len,
                sealed.len(),
                nonce.as_ptr(),
                nonce.len(),
                msg.as_ptr(),
                msg.len(),
                aad.as_ptr(),
                aad.len(),
            ),
            1
        );
        let mut opened = vec![0u8; msg.len()];
        let mut opened_len = 0usize;
        assert_eq!(
            boring_sys2::EVP_AEAD_CTX_open(
                ctx,
                opened.as_mut_ptr(),
                &mut opened_len,
                opened.len(),
                nonce.as_ptr(),
                nonce.len(),
                sealed.as_ptr(),
                sealed_len,
                aad.as_ptr(),
                aad.len(),
            ),
            1
        );
        assert_eq!(&opened[..opened_len], msg);
        boring_sys2::EVP_AEAD_CTX_free(ctx);
    }

    // 4. Digests (SHA1, SHA256, SHA384) & HMAC (SHA1, SHA256, SHA384)
    for md in [
        MessageDigest::sha1(),
        MessageDigest::sha256(),
        MessageDigest::sha384(),
    ] {
        let mut h = Hasher::new(md).expect("hasher");
        h.update(msg).expect("update");
        assert!(!h.finish().expect("finish").is_empty());
    }
    let _ = black_box(hmac_sha1(b"secret", msg).expect("hmac_sha1"));
    let _ = black_box(hmac_sha256(b"secret", msg).expect("hmac_sha256"));
    let mut hmac_out = [0u8; 48];
    let mut hmac_len = 0u32;
    unsafe {
        let p = boring_sys2::HMAC(
            boring_sys2::EVP_sha384(),
            b"secret".as_ptr() as *const _,
            6,
            msg.as_ptr(),
            msg.len(),
            hmac_out.as_mut_ptr(),
            &mut hmac_len,
        );
        assert!(!p.is_null() && hmac_len == 48);
    }

    // 5. HKDF (SHA1 / SHA256 / SHA384) via BoringSSL HKDF()
    let mut okm = [0u8; 32];
    for md in unsafe {
        [
            boring_sys2::EVP_sha1(),
            boring_sys2::EVP_sha256(),
            boring_sys2::EVP_sha384(),
        ]
    } {
        let ok = unsafe {
            boring_sys2::HKDF(
                okm.as_mut_ptr(),
                okm.len(),
                md,
                key32.as_ptr(),
                key32.len(),
                b"salt".as_ptr(),
                4,
                b"info".as_ptr(),
                4,
            )
        };
        assert_eq!(ok, 1);
    }

    // 6. webpki-root-certs into boring2 X509StoreBuilder + SslConnector
    let mut store_builder = X509StoreBuilder::new().expect("X509StoreBuilder");
    let mut loaded = 0usize;
    for der_cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let root = X509::from_der(der_cert).expect("X509::from_der");
        store_builder.add_cert(root).expect("add_cert");
        loaded += 1;
    }
    let store = store_builder.build();
    let mut ssl_builder = SslConnector::builder(SslMethod::tls()).expect("SslConnector");
    ssl_builder.set_cert_store(store);
    let connector = ssl_builder.build();
    let cfg = connector.configure().expect("configure");
    if black_box(false) {
        let s = tokio::net::TcpStream::connect("127.0.0.1:0").await.unwrap();
        let _ = black_box(tokio_boring2::connect(cfg, "verify.invalid", s).await);
    }
    log::info!(
        "boring2 ok: loaded {} root certs (webpki-roots anchors={})",
        loaded,
        webpki_roots::TLS_SERVER_ROOTS.len()
    );
}

#[cfg(feature = "http-client")]
fn verify_wreq() {
    let store = wreq::CertStore::from_der_certs(webpki_root_certs::TLS_SERVER_ROOT_CERTS)
        .expect("wreq CertStore::from_der_certs");
    let client = wreq::Client::builder()
        .cert_store(store)
        .build()
        .expect("wreq Client::build");
    let _ = black_box(client);
    log::info!("wreq ok");
}

#[cfg(feature = "quic")]
fn verify_quiche() {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("quiche Config");
    config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .expect("set_application_protos");
    config.set_cc_algorithm(quiche::CongestionControlAlgorithm::CongestionWindowUnchecked);
    config.set_unchecked_congestion_window(64 * 1024 * 1024);

    let scid = quiche::ConnectionId::from_ref(&[0x01; quiche::MAX_CONN_ID_LEN]);
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10000);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10443);
    let mut conn =
        quiche::connect(Some("verify.invalid"), &scid, local, peer, &mut config).expect("connect");

    let mut out = [0u8; 1350];
    let (written, send_info) = conn.send(&mut out).expect("quiche initial send");
    assert!(written > 0);
    let _ = black_box((send_info.at, conn.path_stats().count()));

    let h3_cfg = quiche::h3::Config::new().expect("h3 config");
    let h3_hdr = quiche::h3::Header::new(b":method", b"GET");
    let h3_res = quiche::h3::Connection::with_transport(&mut conn, &h3_cfg);
    assert!(h3_res.is_err()); // Expected before handshake completes
    let _ = black_box(h3_hdr);
    log::info!("quiche + quiche::h3 ok (initial packet {} bytes)", written);
}

fn verify_smoltcp() {
    let mut dev = NullIpDevice;
    let now = SmolInstant::from_millis(0);
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now);
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24))
            .expect("push ip cidr");
    });

    let mut sockets = SocketSet::new(vec![]);
    let tcp_rx = tcp::SocketBuffer::new(vec![0u8; 4096]);
    let tcp_tx = tcp::SocketBuffer::new(vec![0u8; 4096]);
    let _tcp_h = sockets.add(tcp::Socket::new(tcp_rx, tcp_tx));

    let udp_rx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]);
    let udp_tx = udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]);
    let _udp_h = sockets.add(udp::Socket::new(udp_rx, udp_tx));

    let icmp_rx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 1024]);
    let icmp_tx = icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; 4], vec![0u8; 1024]);
    let _icmp_h = sockets.add(icmp::Socket::new(icmp_rx, icmp_tx));

    let _poll = iface.poll(now, &mut dev, &mut sockets);
    let delay = iface.poll_delay(now, &sockets);
    let _ = black_box(delay);
    log::info!("smoltcp ok (poll_delay={:?})", delay);
}

fn verify_hickory_and_misc() {
    // hickory-proto DNS encode/decode
    let mut msg = Message::query();
    msg.metadata.id = 0x1234;
    msg.add_query(Query::query(
        Name::from_ascii("example.com.").expect("dns name"),
        RecordType::HTTPS,
    ));
    let raw = msg.to_bytes().expect("dns to_bytes");
    let decoded = Message::from_bytes(&raw).expect("dns from_bytes");
    assert_eq!(decoded.id(), 0x1234);

    // blake3
    let hash = blake3::hash(b"synthetic-blake3");
    let _ = black_box(hash.as_bytes());

    // if-addrs
    let ifaces = if_addrs::get_if_addrs().unwrap_or_default();

    // yaml-rust2 & serde_yaml_ng
    let docs = yaml_rust2::YamlLoader::load_from_str("name: node\nport: 443\n").expect("yaml-rust2");
    let parsed: SampleYamlConfig =
        serde_yaml_ng::from_str("name: node\nport: 443\n").expect("serde_yaml_ng");
    assert_eq!(parsed.port, 443);
    let _ = black_box((docs.len(), ifaces.len()));

    log::info!("hickory-proto + misc ok (dns {} bytes)", raw.len());
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    verify_boring2_crypto_and_cert().await;
    #[cfg(feature = "http-client")]
    verify_wreq();
    #[cfg(feature = "quic")]
    verify_quiche();
    verify_smoltcp();
    verify_hickory_and_misc();
}
