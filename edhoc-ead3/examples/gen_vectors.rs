use rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};
use zk_ead3::{role_proof::*, testkeys};

struct Recorder(StdRng, Vec<String>);
impl CryptoRng for Recorder {}
impl RngCore for Recorder {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, b: &mut [u8]) {
        self.try_fill_bytes(b).unwrap()
    }
    fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), rand::Error> {
        self.0.try_fill_bytes(b)?;
        if b.len() == 64 {
            self.1.push(hex::encode(b));
        }
        Ok(())
    }
}

fn main() {
    let h = hex::encode(h_generator().compress().as_bytes());
    let cred = testkeys::bytes(testkeys::CRED_I);
    let mut rows = Vec::new();
    for seed in [17, 42] {
        let mut rng = Recorder(StdRng::seed_from_u64(seed), vec![]);
        for n in [1, 2, 4, 8, 16] {
            let p = RolePolicy::first_n(n).unwrap();
            for &role in p.roles() {
                let (secret, c) = enroll(&mut rng, role);
                let mut m1 = [0; 37];
                let mut m2 = [0; 83];
                rng.fill_bytes(&mut m1);
                rng.fill_bytes(&mut m2);
                let sid = session_id(&m1, &m2);
                let ctx = ProofContext {
                    session_id: &sid,
                    device_cred: &cred,
                };
                rng.1.clear();
                let proof = prove(&mut rng, &p, &secret, &c, &ctx).unwrap();
                assert_eq!(rng.1.len(), 1 + 2 * n);
                verify(&p, &c, &ctx, &proof).unwrap();
                let negatives = [0, 32 * n, 64 * n - 1].map(|i| {
                    let mut bad = proof.clone();
                    bad[i] ^= 0x80;
                    assert!(verify(&p, &c, &ctx, &bad).is_err());
                    hex::encode(bad)
                });
                rows.push(format!(r#"{{"seed":{seed},"roles":{:?},"role":{role},"blind":"{}","commitment":"{}","m1":"{}","m2":"{}","sid":"{}","device_cred":"{}","draws":{:?},"proof":"{}","negative":{negatives:?}}}"#,p.roles(),hex::encode(secret.blind.as_bytes()),hex::encode(c.compress().as_bytes()),hex::encode(m1),hex::encode(m2),hex::encode(sid),hex::encode(&cred),rng.1,hex::encode(proof)));
            }
        }
    }
    std::fs::create_dir_all("vectors").unwrap();
    std::fs::write(
        "vectors/role_proof.json",
        format!("{{\"H\":\"{h}\",\"cases\":[\n{}\n]}}\n", rows.join(",\n")),
    )
    .unwrap();
}
