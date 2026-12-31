//! The website behind `sentihelx demo`: every flaw of the catalog, inside this process, so a first scan needs nothing
//! else. It listens on 127.0.0.1 only, on a free port, and is gone when the process ends.
//! `scripts/demo_target.py` gives the same results (`tests/demo.rs` compares them): CI needs a target that stays up, also
//! for binaries already published.

use reqwest::Url;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

/// Starts the site, with its flaws or with them fixed, and returns where it listens.
pub fn start(fixed: bool) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            // A visitor that breaks off is not a problem of the scan.
            std::thread::spawn(move || drop(serve(&stream, fixed)));
        }
    });
    Ok(addr)
}

fn serve(mut stream: &TcpStream, fixed: bool) -> std::io::Result<()> {
    let mut head = String::new();
    let mut lines = BufReader::new(stream.take(16 * 1024));
    while lines.read_line(&mut head)? > 2 {}
    let mut answer = String::from("HTTP/1.1 ");
    let (status, headers, body) = respond(&head, fixed);
    answer.push_str(&format!("{status} Demo\r\n"));
    for (name, value) in headers {
        answer.push_str(&format!("{name}: {value}\r\n"));
    }
    let length = body.len();
    answer.push_str(&format!(
        "Content-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    ));
    stream.write_all(answer.as_bytes())
}

type Answer = (u16, Vec<(&'static str, String)>, String);

/// `next` if it is a page of this site, else `/`. The parser decides, as the browser will: it is the one that knows that
/// `/\t/host` and `/\\host` are other sites.
fn own_page(site: &Url, next: &str) -> String {
    match site.join(next) {
        Ok(to) if next.starts_with('/') && to.origin() == site.origin() => {
            let query = to.query().map_or(String::new(), |q| format!("?{q}"));
            format!("{}{query}", to.path())
        }
        _ => "/".to_owned(),
    }
}

/// The answer to the request whose line and headers are `head`.
fn respond(head: &str, fixed: bool) -> Answer {
    let mut words = head.split(' ');
    let (method, target) = (
        words.next().unwrap_or_default(),
        words.next().unwrap_or_default(),
    );
    let header = |name: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.trim())
    };
    let page = |status, body: &str| (status, vec![], body.to_owned());
    let origin = header("Origin");
    let cors = if fixed {
        vec![(
            "Access-Control-Allow-Origin",
            "http://127.0.0.1:3000".to_owned(),
        )]
    } else if origin.is_empty() {
        vec![]
    } else {
        vec![
            ("Access-Control-Allow-Origin", origin.to_owned()),
            ("Access-Control-Allow-Credentials", "true".to_owned()),
        ]
    };
    let Ok(url) = Url::parse(&format!("http://demo{target}")) else {
        return page(400, "Bad Request");
    };
    match (method, url.path()) {
        ("OPTIONS", _) => {
            let allow = if fixed {
                "GET, HEAD, OPTIONS"
            } else {
                "GET, TRACE, PUT"
            };
            let mut headers = cors;
            headers.push(("Allow", allow.to_owned()));
            (200, headers, String::new())
        }
        ("TRACE", _) if !fixed => page(200, head),
        ("GET", "/.env") if !fixed => {
            page(200, "DB_PASSWORD=demo_secret_123\nSECRET_KEY=demo_key\n")
        }
        ("GET", "/.git/HEAD") if !fixed => page(200, "ref: refs/heads/main\n"),
        ("GET", "/admin") if fixed => page(403, "Forbidden"),
        ("GET", "/admin") => page(200, "<h1>Open Admin Panel</h1>"),
        ("GET", path) if path.starts_with("/api/resource/") => {
            // The two users of targets.example.toml, each with one resource.
            let own = match header("Authorization") {
                "Bearer demo_token_alice" => "1",
                "Bearer demo_token_bob" => "2",
                _ => return page(401, "Unauthorized"),
            };
            let asked = &path["/api/resource/".len()..];
            if fixed && asked != own {
                return page(403, "Forbidden");
            }
            page(200, &format!("{{\"resource_id\": \"{asked}\"}}"))
        }
        ("GET", path) if path.starts_with("/api/") => (200, cors, "{}".to_owned()),
        ("GET", "/login") => {
            let next = ["next", "redirect", "return_to"]
                .iter()
                .find_map(|name| url.query_pairs().find(|(n, _)| n == name))
                .map_or("/".to_owned(), |(_, value)| value.into_owned());
            let next = if fixed { own_page(&url, &next) } else { next };
            (302, vec![("Location", next)], String::new())
        }
        ("GET", "/") => {
            let headers = if fixed {
                vec![
                    ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "strict-origin-when-cross-origin"),
                    ("X-Frame-Options", "DENY"),
                    ("Set-Cookie", "session=safe_xyz; HttpOnly; Secure; SameSite=Lax"),
                    ("Set-Cookie", "theme=dark; HttpOnly; Secure"),
                ]
            } else {
                vec![
                    ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"),
                    ("Set-Cookie", "session=unsafe_123; Path=/; SameSite=None"),
                ]
            };
            let headers = headers.into_iter().map(|(n, v)| (n, v.to_owned()));
            (
                200,
                headers.collect(),
                "<!doctype html><h1>Demo</h1>".to_owned(),
            )
        }
        ("GET", _) => page(404, "Not Found"),
        _ => page(405, "Method Not Allowed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fixed_login_only_goes_to_its_own_pages() {
        let goes_to = |next: &str| {
            let mut url = Url::parse("http://demo/login").unwrap();
            url.query_pairs_mut().append_pair("next", next);
            let query = url.query().unwrap();
            let (status, headers, _) =
                respond(&format!("GET /login?{query} HTTP/1.1\r\n\r\n"), true);
            assert_eq!((status, headers[0].0), (302, "Location"));
            headers[0].1.clone()
        };
        assert_eq!(goes_to("/account?tab=1"), "/account?tab=1");
        // With a path: without one, following it by mistake would also end in "/".
        for other in [
            "https://evil.example/x",
            "http://evil.example/x",
            "//evil.example/x",
            "///evil.example/x",
            "/\\evil.example/x",
            "/\t/evil.example/x",
            "/\n/evil.example/x",
            "\\\\evil.example/x",
            "javascript:alert(1)",
            "evil.example",
            " /account",
        ] {
            assert_eq!(goes_to(other), "/", "{other:?}");
        }
    }
}
