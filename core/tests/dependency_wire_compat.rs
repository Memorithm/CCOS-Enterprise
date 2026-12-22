#![cfg(feature = "license")]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

fn hex_array<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn rfc8032_test_vector_preserves_key_and_signature_wire_format() {
    // RFC 8032 section 7.1, TEST 1, public test vector only.
    let key = SigningKey::from_bytes(&hex_array(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    ));
    let public_bytes =
        hex_array("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let signature_bytes = hex_array(concat!(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ));
    let public = VerifyingKey::from_bytes(&public_bytes).unwrap();
    let signature = Signature::from_bytes(&signature_bytes);
    assert_eq!(key.verifying_key().to_bytes(), public_bytes);
    assert_eq!(key.sign(b"").to_bytes(), signature_bytes);
    public.verify(b"", &signature).unwrap();
    public.verify_strict(b"", &signature).unwrap();
    assert!(public.verify(b"changed", &signature).is_err());
    assert!(public.verify_strict(b"changed", &signature).is_err());
}
