//! ESP-IDF link setup (as in esp32/rust) plus: embeds ../../vectors/role_proof.json as Rust
//! constants (OUT_DIR/vectors.rs), so the device needs no JSON parser or file system.
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

enum Json {
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => &m.iter().find(|(k, _)| k == key).unwrap_or_else(|| panic!("missing {key}")).1,
            _ => panic!("not an object"),
        }
    }
    fn num(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            _ => panic!("not a number"),
        }
    }
    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            _ => panic!("not an array"),
        }
    }
    fn bytes(&self) -> Vec<u8> {
        match self {
            Json::Str(s) => {
                assert!(s.len() % 2 == 0, "odd hex");
                (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
            }
            _ => panic!("not a string"),
        }
    }
}

/// Just enough JSON for the vector file: objects, arrays, plain strings, unsigned integers.
struct Parser<'a>(&'a [u8], usize);
impl Parser<'_> {
    fn peek(&mut self) -> u8 {
        while self.0[self.1].is_ascii_whitespace() {
            self.1 += 1;
        }
        self.0[self.1]
    }
    fn eat(&mut self, c: u8) {
        assert_eq!(self.peek(), c, "JSON: expected '{}' at {}", c as char, self.1);
        self.1 += 1;
    }
    fn string(&mut self) -> String {
        self.eat(b'"');
        let start = self.1;
        while self.0[self.1] != b'"' {
            assert_ne!(self.0[self.1], b'\\', "escapes not expected");
            self.1 += 1;
        }
        self.1 += 1;
        String::from_utf8(self.0[start..self.1 - 1].to_vec()).unwrap()
    }
    fn list<T>(&mut self, close: u8, mut item: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let mut out = Vec::new();
        if self.peek() == close {
            self.1 += 1;
            return out;
        }
        loop {
            out.push(item(self));
            match self.peek() {
                b',' => self.1 += 1,
                c if c == close => {
                    self.1 += 1;
                    return out;
                }
                c => panic!("JSON: unexpected '{}'", c as char),
            }
        }
    }
    fn value(&mut self) -> Json {
        match self.peek() {
            b'{' => {
                self.1 += 1;
                Json::Obj(self.list(b'}', |p| {
                    let k = p.string();
                    p.eat(b':');
                    (k, p.value())
                }))
            }
            b'[' => {
                self.1 += 1;
                Json::Arr(self.list(b']', |p| p.value()))
            }
            b'"' => Json::Str(self.string()),
            b'0'..=b'9' => {
                let start = self.1;
                while self.0[self.1].is_ascii_digit() {
                    self.1 += 1;
                }
                Json::Num(std::str::from_utf8(&self.0[start..self.1]).unwrap().parse().unwrap())
            }
            c => panic!("JSON: unexpected '{}'", c as char),
        }
    }
}

fn lit(bytes: &[u8]) -> String {
    let mut s = String::from("b\"");
    for b in bytes {
        write!(s, "\\x{b:02x}").unwrap();
    }
    s.push('"');
    s
}

fn main() {
    embuild::espidf::sysenv::output();

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/role_proof.json");
    println!("cargo:rerun-if-changed={path}");
    let raw = std::fs::read(path).expect("read vectors/role_proof.json");
    let v = Parser(&raw, 0).value();
    let mut out = String::new();
    writeln!(out, "pub const JSON_SHA256: &str = \"{:x}\";", Sha256::digest(&raw)).unwrap();
    writeln!(out, "pub const H: &[u8; 32] = {};", lit(&v.get("H").bytes())).unwrap();
    writeln!(out, "pub static CASES: &[Case] = &[").unwrap();
    for c in v.get("cases").arr() {
        let roles: Vec<String> = c.get("roles").arr().iter().map(|r| r.num().to_string()).collect();
        let n = roles.len();
        let draws: Vec<u8> = c.get("draws").arr().iter().flat_map(Json::bytes).collect();
        assert_eq!(draws.len(), 64 * (1 + 2 * n));
        let negs: Vec<String> = c.get("negative").arr().iter().map(|b| lit(&b.bytes())).collect();
        let fixed = |k: &str| {
            let b = c.get(k).bytes();
            assert_eq!(b.len(), 32, "{k} length");
            lit(&b)
        };
        writeln!(
            out,
            "    Case {{ seed: {}, roles: &[{}], role: {}, blind: {}, commitment: {}, sid: {}, m1: {}, m2: {}, cred: {}, draws: {}, proof: {}, negative: &[{}] }},",
            c.get("seed").num(),
            roles.join(", "),
            c.get("role").num(),
            fixed("blind"),
            fixed("commitment"),
            fixed("sid"),
            lit(&c.get("m1").bytes()),
            lit(&c.get("m2").bytes()),
            lit(&c.get("device_cred").bytes()),
            lit(&draws),
            lit(&c.get("proof").bytes()),
            negs.join(", "),
        )
        .unwrap();
    }
    writeln!(out, "];").unwrap();
    let dst = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("vectors.rs");
    std::fs::write(dst, out).unwrap();
}
