//! The lenient walk: RFC 8949 §3 well-formedness, depth-bounded, canonical form NOT
//! required (core 0.8.4.11 §4.2, §4.7, §4.10 (d), §4.11).
//!
//! It is the first walk of every received frame, before the strict ECF decode, and it
//! answers three questions the strict decoder cannot:
//!
//! * **framing** — is the payload one well-formed CBOR item, nothing trailing? Bytes that
//!   are not are `400 invalid_request`; bytes that are, and are not canonical, are
//!   `400 non_canonical_ecf` (§4.7: *"Decodes" is RFC 8949 §3 well-formedness*).
//! * **nesting** — does any array, map or tag head sit deeper than [`MAX_NESTING`]
//!   (§4.10 (d), the outermost item being depth 1)? Judged in the same walk, so no walk's
//!   depth is chosen by the sender.
//! * **identification** — a frame's root `type`, `uri`, `operation` and `request_id`,
//!   read from any well-formed frame in any key order (§4.2: whether a frame is the
//!   `authenticate`; §3.3: the `request_id` a refusal carries; §3.3: whether a refused
//!   frame's root reads as a response).
//!
//! Text that is not valid UTF-8 reads as "not text". Tags are walked through.

/// §4.10 (d) — the received nesting depth this peer declares.
pub const MAX_NESTING: usize = 64;

/// What the walk produced: enough structure to read four text members, nothing more.
enum Lv {
    Text(String),
    Map(Vec<(Lv, Lv)>),
    Other,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Wf {
    Ok,
    Malformed,
    Deep,
}

struct Walk<'a> {
    b: &'a [u8],
    pos: usize,
}

enum Stop {
    Malformed,
    Deep,
}

impl<'a> Walk<'a> {
    fn byte(&mut self) -> Result<u8, Stop> {
        let v = *self.b.get(self.pos).ok_or(Stop::Malformed)?;
        self.pos += 1;
        Ok(v)
    }

    fn arg(&mut self, info: u8) -> Result<u64, Stop> {
        let n = match info {
            0..=23 => return Ok(info as u64),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return Err(Stop::Malformed),
        };
        if self.pos + n > self.b.len() {
            return Err(Stop::Malformed);
        }
        let mut v = 0u64;
        for i in 0..n {
            v = (v << 8) | self.b[self.pos + i] as u64;
        }
        self.pos += n;
        Ok(v)
    }

    fn bytes(&mut self, n: u64) -> Result<&'a [u8], Stop> {
        let n = usize::try_from(n).map_err(|_| Stop::Malformed)?;
        let end = self.pos.checked_add(n).ok_or(Stop::Malformed)?;
        if end > self.b.len() {
            return Err(Stop::Malformed);
        }
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn at_break(&mut self) -> Result<bool, Stop> {
        match self.b.get(self.pos) {
            None => Err(Stop::Malformed),
            Some(0xFF) => {
                self.pos += 1;
                Ok(true)
            }
            Some(_) => Ok(false),
        }
    }

    /// One item at `depth` (the outermost is 1).
    fn item(&mut self, depth: usize) -> Result<Lv, Stop> {
        let ib = self.byte()?;
        let (major, info) = (ib >> 5, ib & 0x1F);
        if matches!(major, 4..=6) && depth > MAX_NESTING {
            return Err(Stop::Deep);
        }
        match major {
            0 | 1 => {
                self.arg(info)?;
                Ok(Lv::Other)
            }
            2 | 3 => {
                let raw: Vec<u8> = if info == 31 {
                    let mut chunks = Vec::new();
                    while !self.at_break()? {
                        // each chunk is a definite string of the same major type
                        let cb = self.byte()?;
                        if cb >> 5 != major || cb & 0x1F == 31 {
                            return Err(Stop::Malformed);
                        }
                        let n = self.arg(cb & 0x1F)?;
                        chunks.extend_from_slice(self.bytes(n)?);
                    }
                    chunks
                } else {
                    let n = self.arg(info)?;
                    self.bytes(n)?.to_vec()
                };
                if major == 2 {
                    Ok(Lv::Other)
                } else {
                    Ok(String::from_utf8(raw).map(Lv::Text).unwrap_or(Lv::Other))
                }
            }
            4 => {
                if info == 31 {
                    while !self.at_break()? {
                        self.item(depth + 1)?;
                    }
                } else {
                    let n = self.arg(info)?;
                    for _ in 0..n {
                        self.item(depth + 1)?;
                    }
                }
                Ok(Lv::Other)
            }
            5 => {
                let mut out = Vec::new();
                if info == 31 {
                    while !self.at_break()? {
                        let k = self.item(depth + 1)?;
                        let v = self.item(depth + 1)?;
                        out.push((k, v));
                    }
                } else {
                    let n = self.arg(info)?;
                    for _ in 0..n {
                        let k = self.item(depth + 1)?;
                        let v = self.item(depth + 1)?;
                        out.push((k, v));
                    }
                }
                Ok(Lv::Map(out))
            }
            6 => {
                self.arg(info)?;
                self.item(depth + 1)
            }
            _ => {
                // major 7: simple values and floats; 28–30 reserved, 31 a stray break.
                match info {
                    0..=23 => {}
                    24..=27 => {
                        self.arg(info)?;
                    }
                    _ => return Err(Stop::Malformed),
                }
                Ok(Lv::Other)
            }
        }
    }
}

fn walk(payload: &[u8]) -> Result<Lv, Stop> {
    let mut w = Walk { b: payload, pos: 0 };
    let v = w.item(1)?;
    if w.pos != payload.len() {
        return Err(Stop::Malformed);
    }
    Ok(v)
}

/// [`Wf::Ok`], [`Wf::Malformed`] (not one well-formed item) or [`Wf::Deep`] (past
/// [`MAX_NESTING`]), judged by one walk that tolerates non-canonical form.
pub fn check(payload: &[u8]) -> Wf {
    match walk(payload) {
        Ok(_) => Wf::Ok,
        Err(Stop::Malformed) => Wf::Malformed,
        Err(Stop::Deep) => Wf::Deep,
    }
}

fn get<'a>(m: &'a Lv, key: &str) -> Option<&'a Lv> {
    match m {
        Lv::Map(kvs) => kvs.iter().find_map(|(k, v)| match k {
            Lv::Text(t) if t == key => Some(v),
            _ => None,
        }),
        _ => None,
    }
}

fn text(v: Option<&Lv>) -> String {
    match v {
        Some(Lv::Text(s)) => s.clone(),
        _ => String::new(),
    }
}

/// What can be read from a well-formed frame, canonical or not; `""` for a member that
/// cannot be read or is not text.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Peek {
    pub root_type: String,
    pub uri: String,
    pub operation: String,
    pub request_id: String,
}

pub fn peek(payload: &[u8]) -> Peek {
    let Ok(v) = walk(payload) else {
        return Peek::default();
    };
    let root = get(&v, "root");
    let data = root.and_then(|r| get(r, "data"));
    Peek {
        root_type: text(root.and_then(|r| get(r, "type"))),
        uri: text(data.and_then(|d| get(d, "uri"))),
        operation: text(data.and_then(|d| get(d, "operation"))),
        request_id: text(data.and_then(|d| get(d, "request_id"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_formed_non_canonical_reads() {
        // {"root": {"data": {"uri": "x"}, "type": "t"}} with an indefinite outer map
        // and keys out of order.
        let mut b = vec![0xBF, 0x64];
        b.extend(b"root");
        b.extend([0xA2, 0x64]);
        b.extend(b"type");
        b.extend([0x61, b't', 0x64]);
        b.extend(b"data");
        b.extend([0xA1, 0x63]);
        b.extend(b"uri");
        b.extend([0x61, b'x', 0xFF]);
        assert_eq!(check(&b), Wf::Ok);
        let p = peek(&b);
        assert_eq!((p.root_type.as_str(), p.uri.as_str()), ("t", "x"));
    }

    #[test]
    fn malformed_and_deep() {
        assert_eq!(check(&[0x82, 0x01]), Wf::Malformed, "truncated array");
        assert_eq!(check(&[0x01, 0x02]), Wf::Malformed, "trailing data");
        assert_eq!(check(&[0xFC]), Wf::Malformed, "reserved additional info");
        assert_eq!(check(&[0xF7]), Wf::Ok, "undefined is well-formed (and not ECF)");
        let mut deep = vec![0x81; MAX_NESTING];
        deep.push(0x00);
        assert_eq!(check(&deep), Wf::Ok, "exactly the bound");
        let mut deeper = vec![0x81; MAX_NESTING + 1];
        deeper.push(0x00);
        assert_eq!(check(&deeper), Wf::Deep);
    }
}
