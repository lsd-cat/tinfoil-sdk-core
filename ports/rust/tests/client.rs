// The protocol rules (framing, nonces, classification, discovery, request
// validation) are the core's and are pinned by the conformance fixtures; the
// tests here cover what is reqwest- or tokio-specific: the request body as a
// stream, cancellation by dropping the future, caller-supplied clients that
// follow redirects, and the token lifecycle through the API.
use bytes::Bytes;
use futures_core::Stream;
use futures_util::{stream, StreamExt};
use hpke::{
    aead::AesGcm256,
    kdf::HkdfSha256,
    kem::{Kem as _, X25519HkdfSha256},
    setup_receiver, Deserializable as _, OpModeR, Serializable as _,
};
use rand::{rngs::StdRng, SeedableRng as _};
use reqwest::{header::CONTENT_TYPE, StatusCode};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tinfoil_ehbp::{Body, Client, Code, Error, KeySource, HPKE_REQUEST_INFO, KEYS_MEDIA_TYPE};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

type TestPrivateKey = <X25519HkdfSha256 as hpke::kem::Kem>::PrivateKey;

/// A client over reqwest's default client, which follows redirects.
async fn client_at(addr: impl std::fmt::Display, public_key: [u8; 32]) -> Client {
    Client::new(
        format!("http://{addr}/"),
        KeySource::PublicKey(public_key),
        Some(reqwest::Client::new()),
    )
    .await
    .unwrap()
}

fn keypair() -> ([u8; 32], TestPrivateKey) {
    let (private_key, public_key) = X25519HkdfSha256::gen_keypair(&mut StdRng::from_os_rng());
    (public_key.to_bytes().into(), private_key)
}

/// Serves `raw` verbatim once the encrypted request body has arrived, then
/// closes the connection.
async fn client_with_raw_response(raw: Vec<u8>) -> Client {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buf = [0u8; 1024];
        while !bytes.windows(5).any(|window| window == b"0\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        socket.write_all(&raw).await.unwrap();
    });
    client_at(addr, [7u8; 32]).await
}

#[tokio::test]
async fn send_failure_clears_session_recovery_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let client = client_at(addr, [7u8; 32]).await;

    let result = client
        .request("POST", "/secure", &[], Some("secret".into()))
        .await;

    assert!(matches!(result, Err(Error::Http(_))));
    assert!(client.session_recovery_token().is_none());
}

#[tokio::test]
async fn transport_refuses_an_answer_reached_through_a_followed_redirect() {
    // The first connection is redirected; the second, the bodyless
    // follow-up, is answered in plaintext.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for reply in [
            "HTTP/1.1 303 See Other\r\nLocation: /followed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nforged",
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                seen.extend_from_slice(&buf[..n]);
            }
            socket.write_all(reply.as_bytes()).await.unwrap();
        }
    });

    let client = client_at(addr, [7u8; 32]).await;
    let err = client
        .request("POST", "/secure", &[], Some("secret".into()))
        .await
        .err()
        .unwrap();
    assert!(matches!(err, Error::Coded(Code::UnexpectedRedirect, _)));
    assert!(client.session_recovery_token().is_none());
}

/// The 50 000-deep problem body of the conformance suite on a 2 MiB
/// thread, as a tokio worker has: the core's JSON parser must not recurse.
#[test]
fn deep_problem_body_passes_through_on_a_worker_sized_stack() {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let body = [b"{\"type\":".to_vec(), vec![b'['; 50_000]].concat();
                    let header = format!(
                        "HTTP/1.1 422 Unprocessable Content\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                    );
                    let client = client_with_raw_response([header.as_bytes(), &body[..]].concat()).await;
                    let response = client.request("POST", "/secure", &[], Some("secret".into())).await.unwrap();
                    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
                    let mut got = Vec::new();
                    for chunk in response.collect::<Vec<_>>().await {
                        got.extend_from_slice(&chunk.unwrap());
                    }
                    assert_eq!(got, body);
                })
        })
        .unwrap()
        .join()
        .unwrap();
}

#[tokio::test]
async fn unencrypted_http_errors_pass_through_as_a_stream() {
    let body = b"upstream unavailable";
    let header = format!(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nX-Upstream: proxy\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len(),
    );
    let client = client_with_raw_response([header.as_bytes(), body].concat()).await;

    let response = client
        .request("POST", "/secure", &[], Some("secret".into()))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(response.headers()[CONTENT_TYPE], "text/plain");
    assert_eq!(response.headers()["x-upstream"], "proxy");
    assert!(client.session_recovery_token().is_none());
    let chunks: Vec<_> = response.collect().await;
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].as_ref().unwrap(), &body[..]);
}

#[tokio::test]
async fn request_stream_errors_fail_the_request_and_clear_the_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        while socket.read(&mut buffer).await.unwrap_or_default() != 0 {}
    });

    let client = client_at(addr, [7u8; 32]).await;
    let body = stream::iter([
        Ok::<Bytes, std::io::Error>(Bytes::from_static(b"first")),
        Err(std::io::Error::other("request stream failed")),
    ]);
    let sent = client
        .request("POST", "/secure", &[], Some(Body::stream(body).into()))
        .await;
    assert!(sent.is_err());
    assert!(client.session_recovery_token().is_none());
}

#[tokio::test]
async fn cancelling_a_request_clears_session_recovery_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let request_received = Arc::new(tokio::sync::Notify::new());
    let request_received_by_server = Arc::clone(&request_received);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 1024];
        let _ = socket.read(&mut buffer).await.unwrap();
        request_received_by_server.notify_one();
        std::future::pending::<()>().await;
    });

    let client = client_at(addr, [7u8; 32]).await;
    let client_for_request = client.clone();
    let request_task = tokio::spawn(async move {
        client_for_request
            .request("POST", "/secure", &[], Some("secret".into()))
            .await
    });

    request_received.notified().await;
    assert!(client.session_recovery_token().is_some());
    request_task.abort();
    let _ = request_task.await;

    assert!(client.session_recovery_token().is_none());
    server.abort();
}

#[tokio::test]
async fn discovery_rejects_followed_redirects_from_caller_clients() {
    // 302 at the keys path, valid config at /elsewhere; a redirect-following
    // client reaches the config, which the core still refuses.
    let config = tinfoil_ehbp::core::marshal_config(&[7u8; 32]).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let config = config.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let reply = if buf[..n].starts_with(b"GET /elsewhere ") {
                        [
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n",
                                KEYS_MEDIA_TYPE,
                                config.len()
                            )
                            .into_bytes(),
                            config.clone(),
                        ]
                        .concat()
                    } else {
                        b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n"
                            .to_vec()
                    };
                    socket.write_all(&reply).await.unwrap();
                }
            });
        }
    });

    let following = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .unwrap();
    let err = Client::discover(format!("http://{addr}/"), Some(following))
        .await
        .err()
        .unwrap();
    assert!(
        matches!(&err, Error::Coded(Code::InvalidKeyConfig, _)),
        "{err}"
    );
}

/// Sends `source` as a streamed body to a raw TCP listener and returns the
/// captured request bytes plus the server private key.
async fn capture_body_stream<S>(source: S) -> (Vec<u8>, TestPrivateKey)
where
    S: Stream<Item = std::result::Result<Bytes, std::io::Error>> + Send + 'static,
{
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_for_task = Arc::clone(&captured);
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
            if bytes.ends_with(b"0\r\n\r\n") {
                break;
            }
            // A bodyless request has no chunked body: stop at the header end.
            if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&bytes[..pos]).to_ascii_lowercase();
                if !head.contains("transfer-encoding: chunked") && !head.contains("content-length:")
                {
                    break;
                }
            }
        }
        *captured_for_task.lock().unwrap() = bytes;
        socket
            .write_all(b"HTTP/1.1 422 Unprocessable Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });

    let (public_key, private_key) = keypair();
    let client = client_at(addr, public_key).await;
    let _ = client
        .request("POST", "/secure", &[], Some(Body::stream(source).into()))
        .await;
    let raw = captured.lock().unwrap().clone();
    (raw, private_key)
}

/// Decodes the captured request: dechunks the body and opens each frame
/// with the server's HPKE receiver context.
fn captured_frames(raw: &[u8], private_key: &TestPrivateKey) -> (String, Vec<Vec<u8>>) {
    let text = String::from_utf8_lossy(raw).to_ascii_lowercase();
    let enc_hex = text
        .lines()
        .find_map(|l| l.strip_prefix("ehbp-encapsulated-key: "))
        .unwrap()
        .trim()
        .to_string();
    let encapped_key = <X25519HkdfSha256 as hpke::kem::Kem>::EncappedKey::from_bytes(
        &hex::decode(enc_hex).unwrap(),
    )
    .unwrap();
    let mut receiver = setup_receiver::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        private_key,
        &encapped_key,
        HPKE_REQUEST_INFO,
    )
    .unwrap();

    let body_start = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let mut body = &raw[body_start..];
    let mut framed = Vec::new();
    loop {
        let line_end = body.windows(2).position(|w| w == b"\r\n").unwrap();
        let size =
            usize::from_str_radix(std::str::from_utf8(&body[..line_end]).unwrap().trim(), 16)
                .unwrap();
        body = &body[line_end + 2..];
        if size == 0 {
            break;
        }
        framed.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }

    let mut offset = 0usize;
    let mut frames = Vec::new();
    while offset < framed.len() {
        let len = u32::from_be_bytes(framed[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        frames.push(receiver.open(&framed[offset..offset + len], &[]).unwrap());
        offset += len;
    }
    (text, frames)
}

#[tokio::test]
async fn body_stream_is_encrypted_lazily_into_bounded_frames() {
    // Three source items, one of 1 MiB: the core re-frames it into 64 KiB
    // frames and pulls the source as it goes.
    let pulls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pulls_for_stream = Arc::clone(&pulls);
    let chunks = vec![
        Bytes::from_static(b"first"),
        Bytes::from(vec![0x5Au8; 1024 * 1024]),
        Bytes::from_static(b"last"),
    ];
    let expected: Vec<u8> = chunks.concat();
    let source =
        stream::iter(chunks.into_iter().map(Ok::<Bytes, std::io::Error>)).inspect(move |_| {
            pulls_for_stream.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });

    let (raw, private_key) = capture_body_stream(source).await;
    let (text, frames) = captured_frames(&raw, &private_key);
    assert!(text.contains("transfer-encoding: chunked"));
    assert!(!text.contains("content-length:"));
    assert_eq!(frames.len(), 18, "5 B, 16 x 64 KiB, 4 B");
    assert!(frames.iter().all(|f| f.len() <= 65536));
    assert_eq!(frames.concat(), expected);
    assert_eq!(pulls.load(std::sync::atomic::Ordering::SeqCst), 3);
}

#[tokio::test]
async fn empty_body_stream_is_a_bodyless_request() {
    let source = stream::iter(Vec::<std::result::Result<Bytes, std::io::Error>>::new());
    let (raw, _) = capture_body_stream(source).await;
    let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
    assert!(text.starts_with("post /secure"));
    assert!(!text.contains("ehbp-encapsulated-key:"), "{text}");
    assert!(!text.contains("transfer-encoding: chunked"), "{text}");
}

#[tokio::test]
async fn session_recovery_token_is_readable_while_request_is_in_flight() {
    // A server that reads the request, then holds its reply: the token
    // must already be published while we wait (SPEC 6).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut buf = [0u8; 4096];
        while !bytes.ends_with(b"0\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        socket
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });

    let client = client_at(addr, keypair().0).await;
    let observer = client.clone();
    let (resp, in_flight) = tokio::join!(
        client.request("POST", "/secure", &[], Some(b"hi".to_vec().into())),
        async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            observer.session_recovery_token()
        }
    );
    assert!(
        in_flight.is_some(),
        "token must be published before the response arrives"
    );
    let resp = resp.unwrap();
    assert_eq!(resp.status().as_u16(), 502);
    // A nonce-less pass-through consumes the token.
    assert!(client.session_recovery_token().is_none());
}
