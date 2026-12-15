//! The extended CONNECT request and its response (RFC 9220), and the protocol negotiation
//! headers of draft-ietf-webtrans-http3 section 3.3 (RFC 8941 strings).

use crate::code::H3_MESSAGE_ERROR;
use crate::wire::put_varint;
use crate::{H3Error, qpack};

const OFFERED: &str = "wt-available-protocols";
const CHOSEN: &str = "wt-protocol";
const D02_HEADER: &str = "sec-webtransport-http3-draft";
/// More protocols than any client offers.
const MAX_PROTOCOLS: usize = 64;

/// An extended CONNECT request asking for a WebTransport session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Request {
    /// The `:protocol` pseudo-header.
    pub protocol: String,
    /// The `:scheme` pseudo-header.
    pub scheme: String,
    /// The `:authority` pseudo-header: host and port.
    pub authority: String,
    /// The `:path` pseudo-header.
    pub path: String,
    /// The `Origin` header, which browsers send.
    pub origin: Option<String>,
    /// What the client offers, in its order of preference.
    pub protocols: Vec<String>,
}

/// The response to a WebTransport request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Response {
    /// The HTTP status; 2xx accepts the session.
    pub status: u16,
    /// The application protocol the server chose.
    pub protocol: Option<String>,
    /// Name draft-02, which Chrome's client looks for.
    pub d02: bool,
}

fn headers_frame(out: &mut Vec<u8>, fields: &[(&str, &str)]) {
    let mut block = Vec::new();
    qpack::encode(&mut block, fields);
    put_varint(out, 0x01); // HEADERS
    put_varint(out, block.len() as u64);
    out.extend_from_slice(&block);
}

fn bad(reason: &'static str) -> H3Error {
    H3Error::new(H3_MESSAGE_ERROR, reason)
}

impl Request {
    /// Append the request as one HEADERS frame.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let offered: Vec<String> = self.protocols.iter().filter_map(|p| quote(p)).collect();
        let offered = offered.join(", ");
        let mut fields = vec![
            (":method", "CONNECT"),
            (":protocol", self.protocol.as_str()),
            (":scheme", self.scheme.as_str()),
            (":authority", self.authority.as_str()),
            (":path", self.path.as_str()),
        ];
        if let Some(origin) = &self.origin {
            fields.push(("origin", origin));
        }
        if !offered.is_empty() {
            fields.push((OFFERED, &offered));
        }
        headers_frame(out, &fields);
    }

    /// Parse the field section of a HEADERS frame.
    pub fn decode(block: &[u8]) -> Result<Self, H3Error> {
        let mut r = Request::default();
        let mut method = String::new();
        let mut offered: Option<String> = None;
        for (name, value) in qpack::decode(block)? {
            let slot = match name.as_str() {
                ":method" => &mut method,
                ":protocol" => &mut r.protocol,
                ":scheme" => &mut r.scheme,
                ":authority" => &mut r.authority,
                ":path" => &mut r.path,
                "origin" => {
                    r.origin = Some(value);
                    continue;
                }
                // Repeated list headers are one list.
                OFFERED => {
                    match &mut offered {
                        Some(all) => {
                            all.push(',');
                            all.push_str(&value);
                        }
                        None => offered = Some(value),
                    }
                    continue;
                }
                _ => continue,
            };
            if !slot.is_empty() {
                return Err(bad("repeated pseudo-header"));
            }
            *slot = value;
        }
        if method != "CONNECT" {
            return Err(bad("not a CONNECT request"));
        }
        if r.protocol.is_empty()
            || r.scheme.is_empty()
            || r.authority.is_empty()
            || r.path.is_empty()
        {
            return Err(bad("incomplete extended CONNECT"));
        }
        r.protocols = offered.and_then(|v| strings(&v)).unwrap_or_default();
        Ok(r)
    }
}

impl Response {
    /// Append the response as one HEADERS frame.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let status = self.status.to_string();
        let chosen = self.protocol.as_deref().and_then(quote);
        let mut fields = vec![(":status", status.as_str())];
        if let Some(p) = &chosen {
            fields.push((CHOSEN, p));
        }
        if self.d02 {
            fields.push((D02_HEADER, "draft02"));
        }
        headers_frame(out, &fields);
    }

    /// Parse the field section of a HEADERS frame.
    pub fn decode(block: &[u8]) -> Result<Self, H3Error> {
        let mut r = Response::default();
        for (name, value) in qpack::decode(block)? {
            match name.as_str() {
                ":status" => r.status = value.parse().map_err(|_| bad("bad :status"))?,
                // A value that is not one string is ignored (draft-17 section 3.3).
                CHOSEN => {
                    r.protocol = strings(&value)
                        .filter(|v| v.len() == 1)
                        .map(|mut v| v.remove(0))
                }
                D02_HEADER => r.d02 = true,
                _ => {}
            }
        }
        if r.status == 0 {
            return Err(bad("no :status"));
        }
        Ok(r)
    }
}

/// `s` as a structured-field string; `None` if it holds a character a string cannot.
fn quote(s: &str) -> Option<String> {
    if !s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    Some(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Read one quoted string at the start of `s`; returns it and what follows.
fn take_string(s: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = s.strip_prefix('"')?.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, &s[i + 2..])),
            '\\' => match chars.next()?.1 {
                c @ ('"' | '\\') => out.push(c),
                _ => return None,
            },
            ' '..='~' => out.push(c),
            _ => return None,
        }
    }
    None
}

/// A list of strings, parameters skipped. `None` if it is not exactly that.
fn strings(mut s: &str) -> Option<Vec<String>> {
    const WS: [char; 2] = [' ', '\t'];
    let mut out = Vec::new();
    s = s.trim_matches(WS);
    while !s.is_empty() {
        let (item, mut rest) = take_string(s)?;
        out.push(item);
        if out.len() > MAX_PROTOCOLS {
            return None;
        }
        // Parameters: ;key or ;key=value, where a value may be a string holding , or ;
        while let Some(p) = rest.strip_prefix(';') {
            let end = p.find(['=', ';', ',']).unwrap_or(p.len());
            rest = &p[end..];
            if let Some(v) = rest.strip_prefix('=') {
                rest = if v.starts_with('"') {
                    take_string(v)?.1
                } else {
                    &v[v.find([';', ',']).unwrap_or(v.len())..]
                };
            }
        }
        rest = rest.trim_start_matches(WS);
        if rest.is_empty() {
            break;
        }
        s = rest.strip_prefix(',')?.trim_start_matches(WS);
        if s.is_empty() {
            return None; // trailing comma
        }
    }
    Some(out)
}
