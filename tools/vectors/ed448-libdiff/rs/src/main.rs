use ed448_goldilocks::signature::Verifier;
fn main() {
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap()).unwrap();
    for v in doc["vectors"].as_array().unwrap() {
        let g = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
        let (pk, m, s) = (g("public_key"), g("message"), g("signature"));
        let pk: [u8; 57] = pk.try_into().unwrap();
        let r = std::panic::catch_unwind(|| {
            let Ok(k) = ed448_goldilocks::VerifyingKey::from_bytes(&pk) else { return "refuse(key)" };
            let Ok(sig) = ed448_goldilocks::Signature::try_from(&s[..]) else { return "refuse(sig)" };
            if k.verify(&m, &sig).is_ok() { "accept" } else { "refuse" }
        }).unwrap_or("panic");
        println!("{}\t{}\tgoldilocks={}", v["name"].as_str().unwrap(), v["expect"].as_str().unwrap(), r);
    }
}
