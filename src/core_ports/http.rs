use dybw_core::ports::{Http, HttpRequest, HttpResponse, Method, PortError};
use std::time::Duration;
use zeroize::Zeroizing;

pub struct HttpPort {
    client: reqwest::Client,
}

impl HttpPort {
    pub fn new() -> Result<Self, PortError> {
        Self::with_limits(Duration::from_secs(30), Duration::from_secs(300))
    }

    /// `idle` bounds the wait for the response's headers and then each gap
    /// between two reads of its body, so a large `/sync` on a slow link is not
    /// cut off while it moves; `total` bounds the whole request, so a server
    /// that trickles bytes cannot hold a call forever.
    fn with_limits(idle: Duration, total: Duration) -> Result<Self, PortError> {
        let client = reqwest::Client::builder()
            .read_timeout(idle)
            .timeout(total)
            .connect_timeout(Duration::from_secs(10))
            // A redirect could carry the API key to another host.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("bwss/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| PortError(format!("http client: {e}")))?;
        Ok(HttpPort { client })
    }
}

fn net(e: reqwest::Error) -> PortError {
    PortError(format!("network: {}", e.without_url()))
}

/// `body` itself, not a copy of it: a login's holds the client secret, and is
/// wiped once the last clone reqwest keeps (for a retry on a new connection)
/// is dropped.
fn owned_body(body: Zeroizing<Vec<u8>>) -> reqwest::Body {
    bytes::Bytes::from_owner(body).into()
}

impl Http for HttpPort {
    fn refuses_redirects(&self) -> bool {
        true
    }

    async fn send(&self, req: HttpRequest) -> Result<HttpResponse, PortError> {
        let mut r = self.client.request(
            match req.method {
                Method::Get => reqwest::Method::GET,
                Method::Post => reqwest::Method::POST,
                Method::Put => reqwest::Method::PUT,
            },
            &req.url,
        );
        for (k, v) in &req.headers {
            r = r.header(k, v);
        }
        if let Some(body) = req.body {
            r = r.body(owned_body(body));
        }
        let mut res = r.send().await.map_err(net)?;
        let status = res.status();
        if status.is_redirection() {
            return Err(PortError(format!("the server answered with a redirect ({})", status.as_u16())));
        }
        let limit = req.max_body;
        let too_large = || PortError(format!("the response is larger than {limit} bytes"));
        let announced = res.content_length().map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        if announced.is_some_and(|n| n > limit) {
            return Err(too_large());
        }
        // A lying header must not make us reserve the whole cap.
        let mut body = Zeroizing::new(Vec::with_capacity(announced.unwrap_or(0).min(1024 * 1024)));
        while let Some(chunk) = res.chunk().await.map_err(net)? {
            let need = body.len().saturating_add(chunk.len());
            if need > limit {
                return Err(too_large());
            }
            if need > body.capacity() {
                // Move into a new buffer so the old one is wiped as it drops.
                let mut grown =
                    Zeroizing::new(Vec::with_capacity(body.capacity().saturating_mul(2).min(limit).max(need)));
                grown.extend_from_slice(&body);
                body = grown;
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse { status: status.as_u16(), body })
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serves `canned` to one connection; returns the base URL.
    async fn serve_once(canned: Vec<u8>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&canned).await;
            let _ = s.shutdown().await;
        });
        url
    }

    /// Answers one connection with `parts`, `gap` before each, and leaves it
    /// open while the handle lives.
    async fn serve_slowly(
        parts: Vec<&'static [u8]>,
        gap: Duration,
    ) -> (String, tokio::task::JoinHandle<tokio::net::TcpStream>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/x", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            for part in parts {
                tokio::time::sleep(gap).await;
                s.write_all(part).await.unwrap();
            }
            s
        });
        (url, server)
    }

    #[tokio::test]
    async fn a_slow_body_passes_and_a_stalled_answer_fails() {
        let idle = Duration::from_secs(1);
        let http = HttpPort::with_limits(idle, idle * 60).unwrap();
        // Two seconds in all, never one without a byte.
        let mut parts = vec![&b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"[..]];
        parts.extend([&b"x"[..]; 9]);
        let (url, _open) = serve_slowly(parts, idle / 5).await;
        assert_eq!(http.send(get(url, 9)).await.unwrap().body.as_slice(), b"xxxxxxxxx");
        // It stops in the body, or never sends the headers.
        for parts in [vec![&b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx"[..]], vec![]] {
            let (url, _open) = serve_slowly(parts, Duration::ZERO).await;
            let sent = tokio::time::timeout(idle * 20, http.send(get(url, 9))).await;
            let e = sent.expect("the port gives up on its own").err().unwrap();
            assert!(e.0.starts_with("network: "), "{e}");
        }
    }

    #[tokio::test]
    async fn a_trickling_body_ends_at_the_total_limit() {
        let (idle, total) = (Duration::from_secs(10), Duration::from_secs(1));
        let http = HttpPort::with_limits(idle, total).unwrap();
        // Four seconds of body, a byte every 100 ms: the idle limit never ends it.
        let mut parts = vec![&b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n"[..]];
        parts.extend([&b"x"[..]; 40]);
        let (url, _open) = serve_slowly(parts, total / 10).await;
        let e = http.send(get(url, 40)).await.err().unwrap();
        assert!(e.0.starts_with("network: "), "{e}");
    }

    fn get(url: String, max_body: usize) -> HttpRequest {
        HttpRequest { method: Method::Get, url, headers: vec![("X-T".into(), "1".into())], body: None, max_body }
    }

    #[test]
    fn a_request_body_is_moved_not_copied() {
        let body = Zeroizing::new(b"client_secret=s".to_vec());
        let at = body.as_ptr();
        let sent = owned_body(body);
        let sent = sent.as_bytes().unwrap();
        assert_eq!((sent.as_ptr(), sent), (at, &b"client_secret=s"[..]));
    }

    #[tokio::test]
    async fn http_refuses_a_redirect() {
        let url =
            serve_once(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n".to_vec())
                .await;
        let http = HttpPort::new().unwrap();
        assert!(http.refuses_redirects());
        let err = http.send(get(url, 1024)).await.err().unwrap();
        assert!(err.0.contains("redirect (302)"), "{err}");
    }

    #[tokio::test]
    async fn http_stops_at_max_body() {
        let http = HttpPort::new().unwrap();
        // Announced length over the cap.
        let url = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789".to_vec()).await;
        assert!(http.send(get(url, 5)).await.is_err());
        // No announced length (read until close): caught while streaming.
        let url = serve_once(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789".to_vec()).await;
        assert!(http.send(get(url, 5)).await.is_err());
        // Within the cap, with a request body and a non-GET method.
        let url = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n01234".to_vec()).await;
        let mut req = get(url, 5);
        req.method = Method::Post;
        req.body = Some(Zeroizing::new(b"b".to_vec()));
        let res = http.send(req).await.unwrap();
        assert_eq!((res.status, res.body.as_slice()), (200, &b"01234"[..]));
    }

    #[tokio::test]
    async fn http_reports_a_network_error_without_the_url() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/secret-path", l.local_addr().unwrap());
        drop(l);
        let err = HttpPort::new().unwrap().send(get(url, 5)).await.err().unwrap();
        assert!(!err.0.contains("secret-path"), "{err}");
    }

    #[tokio::test]
    async fn http_grows_the_body_across_chunks_and_puts() {
        let big = vec![b'a'; 3 * 1024 * 1024];
        let mut canned = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", big.len()).into_bytes();
        canned.extend_from_slice(&big);
        let url = serve_once(canned).await;
        let mut req = get(url, 4 * 1024 * 1024);
        req.method = Method::Put;
        assert_eq!(HttpPort::new().unwrap().send(req).await.unwrap().body.len(), big.len());
    }
}
