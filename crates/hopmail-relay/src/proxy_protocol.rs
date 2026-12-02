//! PROXY protocol v1 and v2 (the `HAProxy` spec), source address only.
//!
//! Small enough to own rather than depend on. It reads exactly the header's bytes, so nothing the
//! client sends afterwards is consumed: SMTP clients wait for the greeting anyway, but a reader
//! that over-reads would be a trap for later changes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt as _};

const V2_SIG: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

/// Why a header was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProxyError {
    /// Not a PROXY header.
    #[error("missing or malformed PROXY header")]
    Malformed,
    /// I/O.
    #[error("reading PROXY header: {0}")]
    Io(String),
}

/// Reads a PROXY header. Returns the original client address, or `None` for `UNKNOWN`/`LOCAL`
/// (health checks), in which case the caller uses the peer address.
pub async fn read_header<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<IpAddr>, ProxyError> {
    let io = |e: std::io::Error| ProxyError::Io(e.to_string());
    let mut head = [0u8; 6];
    r.read_exact(&mut head).await.map_err(io)?;
    if &head == b"PROXY " {
        let mut line = head.to_vec();
        // v1: at most 107 bytes including CRLF.
        while !line.ends_with(b"\r\n") {
            if line.len() >= 107 {
                return Err(ProxyError::Malformed);
            }
            line.push(r.read_u8().await.map_err(io)?);
        }
        return parse_v1(&line);
    }
    if head != V2_SIG[..6] {
        return Err(ProxyError::Malformed);
    }
    let mut rest = [0u8; 10];
    r.read_exact(&mut rest).await.map_err(io)?;
    if rest[..6] != V2_SIG[6..] {
        return Err(ProxyError::Malformed);
    }
    let (ver_cmd, fam) = (rest[6], rest[7]);
    let len = usize::from(u16::from_be_bytes([rest[8], rest[9]]));
    if ver_cmd >> 4 != 2 || len > 536 {
        return Err(ProxyError::Malformed);
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.map_err(io)?;
    parse_v2(ver_cmd & 0x0f, fam, &body)
}

fn parse_v1(line: &[u8]) -> Result<Option<IpAddr>, ProxyError> {
    let line = std::str::from_utf8(line)
        .map_err(|_| ProxyError::Malformed)?
        .trim_end_matches("\r\n");
    let parts: Vec<&str> = line.split(' ').collect();
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(None),
        ["PROXY", proto @ ("TCP4" | "TCP6"), src, dst, sport, dport] => {
            let ip: IpAddr = src.parse().map_err(|_| ProxyError::Malformed)?;
            let _: IpAddr = dst.parse().map_err(|_| ProxyError::Malformed)?;
            sport.parse::<u16>().map_err(|_| ProxyError::Malformed)?;
            dport.parse::<u16>().map_err(|_| ProxyError::Malformed)?;
            if (*proto == "TCP4") != ip.is_ipv4() {
                return Err(ProxyError::Malformed);
            }
            Ok(Some(ip))
        }
        _ => Err(ProxyError::Malformed),
    }
}

fn parse_v2(cmd: u8, fam: u8, body: &[u8]) -> Result<Option<IpAddr>, ProxyError> {
    match cmd {
        0 => Ok(None), // LOCAL
        1 => match fam >> 4 {
            1 if body.len() >= 12 => {
                let b: [u8; 4] = body[..4].try_into().map_err(|_| ProxyError::Malformed)?;
                Ok(Some(IpAddr::V4(Ipv4Addr::from(b))))
            }
            2 if body.len() >= 36 => {
                let b: [u8; 16] = body[..16].try_into().map_err(|_| ProxyError::Malformed)?;
                Ok(Some(IpAddr::V6(Ipv6Addr::from(b))))
            }
            0 => Ok(None), // AF_UNSPEC
            _ => Err(ProxyError::Malformed),
        },
        _ => Err(ProxyError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(bytes: &[u8]) -> (Result<Option<IpAddr>, ProxyError>, usize) {
        let mut r = bytes;
        let res = read_header(&mut r).await;
        (res, r.len())
    }

    #[tokio::test]
    async fn v1() {
        let (ip, left) = read(b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 25\r\nEHLO").await;
        assert_eq!(ip, Ok(Some("192.0.2.1".parse().unwrap())));
        assert_eq!(left, 4, "nothing after the header is consumed");
        assert_eq!(
            read(b"PROXY TCP6 2001:db8::1 2001:db8::2 1 25\r\n").await.0,
            Ok(Some("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(read(b"PROXY UNKNOWN\r\n").await.0, Ok(None));
        assert_eq!(
            read(b"PROXY TCP4 2001:db8::1 192.0.2.1 1 25\r\n").await.0,
            Err(ProxyError::Malformed)
        );
        assert_eq!(
            read(b"EHLO example.org\r\n").await.0,
            Err(ProxyError::Malformed)
        );
        let long = [b"PROXY ".as_slice(), &[b'x'; 200]].concat();
        assert_eq!(read(&long).await.0, Err(ProxyError::Malformed));
    }

    #[tokio::test]
    async fn v2() {
        let mut h = V2_SIG.to_vec();
        h.extend([
            0x21, 0x11, 0, 12, 192, 0, 2, 7, 198, 51, 100, 1, 0, 1, 0, 25,
        ]);
        h.extend(b"EHLO");
        let (ip, left) = read(&h).await;
        assert_eq!(ip, Ok(Some("192.0.2.7".parse().unwrap())));
        assert_eq!(left, 4);
        let mut local = V2_SIG.to_vec();
        local.extend([0x20, 0x00, 0, 0]);
        assert_eq!(read(&local).await.0, Ok(None));
        let mut short = V2_SIG.to_vec();
        short.extend([0x21, 0x11, 0, 4, 1, 2, 3, 4]);
        assert_eq!(read(&short).await.0, Err(ProxyError::Malformed));
    }
}
