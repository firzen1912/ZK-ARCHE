//! Known-answer test: the prover must reproduce vectors/role_proof.json byte for byte.
//!
//! Every positive case feeds its recorded 64-byte draws to `role_proof::prove` through a scripted
//! RNG and checks the proof bytes, that it verifies, and that `H`, the commitment and the session
//! id match the file. Every negative proof must be rejected. The same file is checked by the C
//! port (esp32/c/host_test) and on the ESP32-S3 (esp32/vectorcheck-*), so passing everywhere shows
//! the proof is byte-identical across architectures and implementations.
//! Public API only; the JSON is read with a small parser so no dev-dependency is needed.

use curve25519_dalek::scalar::Scalar;
use rand::{CryptoRng, RngCore};
use std::collections::BTreeMap;
use zk_ead3::role_proof::{
    commit, h_generator, prove, session_id, verify, ProofContext, RolePolicy, RoleSecret,
};

#[derive(Debug)]
enum Json {
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn parse(text: &str) -> Json {
        let mut p = Parser(text.as_bytes(), 0);
        let v = p.value();
        p.ws();
        assert_eq!(p.1, text.len(), "trailing data in JSON");
        v
    }
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m.get(key).unwrap_or_else(|| panic!("missing key {key}")),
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
    fn hex(&self) -> Vec<u8> {
        match self {
            Json::Str(s) => hex::decode(s).expect("hex string"),
            _ => panic!("not a string"),
        }
    }
    fn hex32(&self) -> [u8; 32] {
        self.hex().try_into().expect("32 bytes")
    }
}

/// Just enough JSON for the vector file: objects, arrays, plain strings, unsigned integers.
struct Parser<'a>(&'a [u8], usize);
impl Parser<'_> {
    fn ws(&mut self) {
        while self.1 < self.0.len() && self.0[self.1].is_ascii_whitespace() {
            self.1 += 1;
        }
    }
    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.0[self.1], c,
            "JSON: expected '{}' at {}",
            c as char, self.1
        );
        self.1 += 1;
    }
    fn peek(&mut self) -> u8 {
        self.ws();
        self.0[self.1]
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
                Json::Obj(
                    self.list(b'}', |p| {
                        let k = p.string();
                        p.eat(b':');
                        (k, p.value())
                    })
                    .into_iter()
                    .collect(),
                )
            }
            b'[' => {
                self.1 += 1;
                Json::Arr(self.list(b']', |p| p.value()))
            }
            b'"' => Json::Str(self.string()),
            b'0'..=b'9' => {
                let start = self.1;
                while self.1 < self.0.len() && self.0[self.1].is_ascii_digit() {
                    self.1 += 1;
                }
                Json::Num(
                    std::str::from_utf8(&self.0[start..self.1])
                        .unwrap()
                        .parse()
                        .unwrap(),
                )
            }
            c => panic!("JSON: unexpected '{}'", c as char),
        }
    }
}

/// Replays recorded draws; fails the test if the prover asks for anything else.
struct Scripted(std::vec::IntoIter<Vec<u8>>);
impl RngCore for Scripted {
    fn next_u32(&mut self) -> u32 {
        panic!("prover must draw 64-byte blocks only")
    }
    fn next_u64(&mut self) -> u64 {
        panic!("prover must draw 64-byte blocks only")
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let draw = self.0.next().expect("prover drew more than recorded");
        assert_eq!(dest.len(), draw.len(), "draw size");
        dest.copy_from_slice(&draw);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Scripted {}

fn load() -> Json {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/role_proof.json");
    Json::parse(&std::fs::read_to_string(path).expect("read vectors/role_proof.json"))
}

#[test]
fn h_generator_matches_file() {
    assert_eq!(h_generator().compress().to_bytes(), load().get("H").hex32());
}

#[test]
fn proofs_are_byte_identical_and_negatives_rejected() {
    let v = load();
    let cases = v.get("cases").arr();
    assert!(!cases.is_empty());
    let (mut positives, mut negatives) = (0usize, 0usize);
    for (i, case) in cases.iter().enumerate() {
        let roles: Vec<u64> = case.get("roles").arr().iter().map(Json::num).collect();
        let n = roles.len();
        let policy = RolePolicy::new(roles).unwrap();
        let role = case.get("role").num();
        let blind = Option::<Scalar>::from(Scalar::from_canonical_bytes(case.get("blind").hex32()))
            .expect("canonical blind");
        let commitment = commit(role, &blind);
        assert_eq!(
            commitment.compress().to_bytes(),
            case.get("commitment").hex32(),
            "case {i}: commitment"
        );
        let sid = session_id(&case.get("m1").hex(), &case.get("m2").hex());
        assert_eq!(sid, case.get("sid").hex32(), "case {i}: session id");
        let cred = case.get("device_cred").hex();
        let ctx = ProofContext {
            session_id: &sid,
            device_cred: &cred,
        };

        let draws: Vec<Vec<u8>> = case.get("draws").arr().iter().map(Json::hex).collect();
        assert_eq!(draws.len(), 1 + 2 * n, "case {i}: draw count");
        assert!(draws.iter().all(|d| d.len() == 64), "case {i}: draw size");
        let mut rng = Scripted(draws.into_iter());
        let secret = RoleSecret { role, blind };
        let proof = prove(&mut rng, &policy, &secret, &commitment, &ctx).unwrap();
        assert!(
            rng.0.next().is_none(),
            "case {i}: prover drew fewer than recorded"
        );
        assert_eq!(
            hex::encode(&proof),
            hex::encode(case.get("proof").hex()),
            "case {i}: proof bytes"
        );
        assert_eq!(
            verify(&policy, &commitment, &ctx, &proof),
            Ok(()),
            "case {i}: verify"
        );
        assert!(verify(&policy, &commitment, &ctx, &proof[..proof.len() - 1]).is_err());
        positives += 1;

        for (j, bad) in case.get("negative").arr().iter().enumerate() {
            let bad = bad.hex();
            assert_eq!(bad.len(), proof.len(), "case {i} negative {j}: length");
            assert!(
                verify(&policy, &commitment, &ctx, &bad).is_err(),
                "case {i} negative {j} accepted"
            );
            negatives += 1;
        }
    }
    println!("PASS rust vectors: {positives} byte-identical proofs verified, {negatives} negative proofs rejected");
}
