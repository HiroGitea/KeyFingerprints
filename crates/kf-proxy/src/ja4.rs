use sha2::{Digest, Sha256};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Parsed metadata and FoxIO JA4 fingerprint extracted from raw TLS ClientHello bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    pub ja4: String,
    pub sni: Option<String>,
    pub tls_version: &'static str,
    pub alpn: Option<String>,
}

/// RFC 8701 GREASE values have the form `0x?a?a` where both bytes are identical.
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn tls_version_code(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    }
}

fn alpn_two_chars(alpn: Option<&str>) -> String {
    let Some(s) = alpn.filter(|s| !s.is_empty()) else {
        return "00".to_string();
    };
    let bytes = s.as_bytes();
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", first as char, last as char)
    } else {
        // FoxIO JA4 spec: non-alphanumeric ALPN uses hex of first and last nibbles.
        let h1 = format!("{first:02x}");
        let h2 = format!("{last:02x}");
        format!(
            "{}{}",
            h1.chars().next().unwrap_or('0'),
            h2.chars().last().unwrap_or('0')
        )
    }
}

fn sha256_trunc12(input: &str) -> String {
    if input.is_empty() {
        return "000000000000".to_string();
    }
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)[..12].to_string()
}

/// Parse a raw TLS record containing a ClientHello handshake and compute the FoxIO JA4 fingerprint.
///
/// Format: `<proto><ver><sni><cipher_cnt><ext_cnt><alpn>_<sha256_12(sorted_ciphers)>_<sha256_12(sorted_exts_and_sigalgs)>`
pub fn parse_client_hello_ja4(record: &[u8]) -> Option<ClientHelloInfo> {
    // TLS record header: [content_type(1)=0x16, version(2), record_len(2)]
    if record.len() < 5 || record[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + rec_len || rec_len < 4 {
        return None;
    }

    let hs = &record[5..5 + rec_len];
    // Handshake header: [msg_type(1)=0x01 ClientHello, length(3)]
    if hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        return None;
    }

    let body = &hs[4..4 + hs_len];
    // legacy_version(2) + random(32)
    if body.len() < 35 {
        return None;
    }
    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut pos = 34;

    // session_id
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;

    // cipher_suites
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len > body.len() || !cs_len.is_multiple_of(2) {
        return None;
    }

    let mut ciphers: Vec<u16> = Vec::with_capacity(cs_len / 2);
    for &chunk in body[pos..pos + cs_len].as_chunks::<2>().0 {
        let cs = u16::from_be_bytes(chunk);
        if !is_grease(cs) {
            ciphers.push(cs);
        }
    }
    pos += cs_len;

    // compression_methods
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;

    // extensions (optional)
    let mut sni: Option<String> = None;
    let mut alpn: Option<String> = None;
    let mut highest_version = legacy_version;
    let mut ext_count: usize = 0;
    let mut hash_exts: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();

    if pos + 2 <= body.len() {
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let exts_end = (pos + exts_len).min(body.len());

        while pos + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + ext_len > exts_end {
                break;
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            if is_grease(ext_type) {
                continue;
            }
            ext_count += 1;

            // Per FoxIO JA4 spec: exclude SNI (0x0000) and ALPN (0x0010) from JA4_c hash list,
            // though both are counted in ext_count.
            if ext_type != 0x0000 && ext_type != 0x0010 {
                hash_exts.push(ext_type);
            }

            match ext_type {
                // SNI (server_name)
                0x0000 if ext_data.len() >= 5 => {
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let mut p = 2;
                    let end = (2 + list_len).min(ext_data.len());
                    while p + 3 <= end {
                        let name_type = ext_data[p];
                        let name_len = u16::from_be_bytes([ext_data[p + 1], ext_data[p + 2]]) as usize;
                        p += 3;
                        if p + name_len <= end && name_type == 0 {
                            if let Ok(host) = std::str::from_utf8(&ext_data[p..p + name_len]) {
                                sni = Some(host.to_string());
                            }
                            break;
                        }
                        p += name_len;
                    }
                }
                // signature_algorithms (preserved in original order per JA4 spec)
                0x000d if ext_data.len() >= 2 => {
                    let sa_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let end = (2 + sa_len).min(ext_data.len());
                    for &chunk in ext_data[2..end].as_chunks::<2>().0 {
                        let alg = u16::from_be_bytes(chunk);
                        if !is_grease(alg) {
                            sig_algs.push(alg);
                        }
                    }
                }
                // ALPN (application_layer_protocol_negotiation)
                0x0010 if ext_data.len() >= 3 => {
                    let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                    let end = (2 + list_len).min(ext_data.len());
                    if 3 <= end {
                        let proto_len = ext_data[2] as usize;
                        if 3 + proto_len <= end
                            && let Ok(proto) = std::str::from_utf8(&ext_data[3..3 + proto_len])
                        {
                            alpn = Some(proto.to_string());
                        }
                    }
                }
                // supported_versions (0x002b)
                0x002b if !ext_data.is_empty() => {
                    let v_len = ext_data[0] as usize;
                    let end = (1 + v_len).min(ext_data.len());
                    let mut best = 0u16;
                    for &chunk in ext_data[1..end].as_chunks::<2>().0 {
                        let ver = u16::from_be_bytes(chunk);
                        if !is_grease(ver) && ver > best {
                            best = ver;
                        }
                    }
                    if best != 0 {
                        highest_version = best;
                    }
                }
                _ => {}
            }
        }
    }

    let ver_str = tls_version_code(highest_version);
    let sni_char = if sni.is_some() { 'd' } else { 'i' };
    let cipher_cnt = ciphers.len().min(99);
    let ext_cnt = ext_count.min(99);
    let alpn_str = alpn_two_chars(alpn.as_deref());

    let ja4_a = format!("t{ver_str}{sni_char}{cipher_cnt:02}{ext_cnt:02}{alpn_str}");

    ciphers.sort_unstable();
    let cipher_csv: String = ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_b = sha256_trunc12(&cipher_csv);

    hash_exts.sort_unstable();
    let ext_csv: String = hash_exts
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let sig_csv: String = sig_algs
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let ja4_c_input = if sig_csv.is_empty() {
        ext_csv
    } else {
        format!("{ext_csv}_{sig_csv}")
    };
    let ja4_c = sha256_trunc12(&ja4_c_input);

    Some(ClientHelloInfo {
        ja4: format!("{ja4_a}_{ja4_b}_{ja4_c}"),
        sni,
        tls_version: ver_str,
        alpn,
    })
}

/// Read the first TLS ClientHello record into a buffer and parse JA4 without losing bytes.
pub async fn read_client_hello_prefix<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Vec<u8>, Option<ClientHelloInfo>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let mut buf = header.to_vec();

    // Only read full TLS handshake record (0x16) capped at 16 KiB.
    if header[0] == 0x16 {
        let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if rec_len <= 16_384 {
            buf.resize(5 + rec_len, 0);
            stream.read_exact(&mut buf[5..]).await?;
            let info = parse_client_hello_ja4(&buf);
            return Ok((buf, info));
        }
    }

    Ok((buf, None))
}

/// Async stream wrapper that replays buffered prefix bytes before delegating to the inner stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
