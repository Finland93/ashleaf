//! Test vectors (rule 16).
//! - HKDF: RFC 5869, appendix A.1 and A.3.
//! - XChaCha20-Poly1305: libsodium 1.0.22 test/default/aead_xchacha20poly1305.{c,exp}.
//! - Argon2id: libsodium 1.0.22 test/default/pwhash_argon2id.{c,exp}, first vector.

use super::*;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hkdf_rfc5869_a1() {
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let salt = hex("000102030405060708090a0b0c");
    let info = hex("f0f1f2f3f4f5f6f7f8f9");
    let mut prk = [0u8; 32];
    hkdf_extract(&mut prk, &salt, &ikm).unwrap();
    assert_eq!(
        prk.to_vec(),
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let mut okm = [0u8; 42];
    hkdf_expand(&mut okm, &prk, &info).unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

#[test]
fn hkdf_rfc5869_a3_empty_salt_and_info() {
    let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let mut prk = [0u8; 32];
    hkdf_extract(&mut prk, &[], &ikm).unwrap();
    assert_eq!(
        prk.to_vec(),
        hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
    );
    let mut okm = [0u8; 42];
    hkdf_expand(&mut okm, &prk, &[]).unwrap();
    assert_eq!(
        okm.to_vec(),
        hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
    );
}

#[test]
fn hkdf_rejects_bad_lengths() {
    let mut short = [0u8; 31];
    assert_eq!(hkdf_extract(&mut short, &[], &[1]), Err(Error::Length));
    let prk = [7u8; 32];
    let mut empty: [u8; 0] = [];
    assert_eq!(hkdf_expand(&mut empty, &prk, b"x"), Err(Error::Length));
    let mut too_long = vec![0u8; 255 * 32 + 1];
    assert_eq!(hkdf_expand(&mut too_long, &prk, b"x"), Err(Error::Length));
    let mut ok = [0u8; 32];
    assert_eq!(hkdf_expand(&mut ok, &prk[..31], b"x"), Err(Error::Length));
}

const XCHACHA_KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
const XCHACHA_NONCE: &str = "070000004041424344454647 48494a4b4c4d4e4f50515253";
const XCHACHA_AD: &str = "50515253c0c1c2c3c4c5c6c7";
const XCHACHA_MSG: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const XCHACHA_CT: &str = "f8ebea4875044066fc162a0604e171feecfb3d204252485 63bcfd5a155dcc47bbda70b86e5ab9b55002bd1274c02db35321acd7af8b2e2d25015e136b7679458e9f43243bf719d639badb5feac03f80a19a96ef10cb1d15333a837b90946ba3854ee74da3f2585efc7e1e170e17e15e563e77601f4f85cafa8e5877614e143e68420";

#[test]
fn xchacha_libsodium_vector() {
    let key = hex(XCHACHA_KEY);
    let nonce = hex(XCHACHA_NONCE);
    let ad = hex(XCHACHA_AD);
    let mut out = vec![0u8; XCHACHA_MSG.len() + AEAD_OVERHEAD];
    aead_encrypt_with_nonce(&mut out, &key, &ad, XCHACHA_MSG, &nonce).unwrap();
    assert_eq!(&out[..24], nonce.as_slice());
    assert_eq!(out[24..].to_vec(), hex(XCHACHA_CT));

    let mut back = vec![0u8; XCHACHA_MSG.len()];
    aead_decrypt(&mut back, &key, &ad, &out).unwrap();
    assert_eq!(back.as_slice(), XCHACHA_MSG);
}

#[test]
fn xchacha_rejects_tampering_wrong_ad_and_wrong_key() {
    let key = [9u8; 32];
    let msg = b"12345 67890 13579";
    let mut sealed = vec![0u8; msg.len() + AEAD_OVERHEAD];
    aead_encrypt(&mut sealed, &key, b"ashleaf/v1/msg|1|2|3", msg).unwrap();
    let mut out = vec![0u8; msg.len()];

    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert_eq!(
        aead_decrypt(&mut out, &key, b"ashleaf/v1/msg|1|2|3", &flipped),
        Err(Error::Auth)
    );
    assert!(
        out.iter().all(|b| *b == 0),
        "a failed decryption must not leave data"
    );

    assert_eq!(
        aead_decrypt(&mut out, &key, b"ashleaf/v1/msg|1|2|4", &sealed),
        Err(Error::Auth)
    );
    assert_eq!(
        aead_decrypt(&mut out, &[8u8; 32], b"ashleaf/v1/msg|1|2|3", &sealed),
        Err(Error::Auth)
    );

    aead_decrypt(&mut out, &key, b"ashleaf/v1/msg|1|2|3", &sealed).unwrap();
    assert_eq!(out.as_slice(), msg);
}

#[test]
fn xchacha_random_nonce_differs() {
    let key = [1u8; 32];
    let mut a = vec![0u8; 5 + AEAD_OVERHEAD];
    let mut b = vec![0u8; 5 + AEAD_OVERHEAD];
    aead_encrypt(&mut a, &key, b"", b"12345").unwrap();
    aead_encrypt(&mut b, &key, b"", b"12345").unwrap();
    assert_ne!(a[..24], b[..24]);
    assert_ne!(a, b);
}

#[test]
fn xchacha_rejects_bad_lengths() {
    let mut out = vec![0u8; 10];
    assert_eq!(
        aead_encrypt(&mut out, &[0u8; 31], b"", b"1"),
        Err(Error::Length)
    );
    assert_eq!(
        aead_encrypt(&mut out, &[0u8; 32], b"", b"1"),
        Err(Error::Length)
    );
    let mut pt = vec![0u8; 0];
    assert_eq!(
        aead_decrypt(&mut pt, &[0u8; 32], b"", &[0u8; 39]),
        Err(Error::Length)
    );
}

#[test]
fn argon2id_libsodium_vector() {
    let passwd = hex(
        "a347ae92bce9f80f6f595a4480fc9c2fe7e7d7148d371e9487d75f5c23008ffae065577a928febd9b1973a5a95073acdbeb6a030cfc0d79caa2dc5cd011cef02c08da232d76d52dfbca38ca8dcbd665b17d1665f7cf5fe59772ec909733b24de97d6f58d220b20c60d7c07ec1fd93c52c31020300c6c1facd77937a597c7a6",
    );
    assert_eq!(passwd.len(), 127);
    let salt = hex("5541fbc995d5c197ba290346d2c559de");
    let mut out = vec![0u8; 155];
    argon2id(&mut out, &passwd, &salt, 5, 7_256_678).unwrap();
    assert_eq!(
        out,
        hex("18acec5d6507739f203d1f5d9f1d862f7c2cdac4f19d2bdff64487e60d969e3ced615337b9eec6ac4461c6ca07f0939741e57c24d0005c7ea171a0ee1e7348249d135b38f222e4dad7b9a033ed83f5ca27277393e316582033c74affe2566a2bea47f91f0fd9fe49ece7e1f79f3ad6e9b23e0277c8ecc4b313225748dd2a80f5679534a0700e246a79a49b3f74eb89ec6205fe1eeb941c73b1fcf1")
    );
}

#[test]
fn argon2id_rejects_bad_parameters() {
    let mut out = [0u8; 32];
    assert_eq!(
        argon2id(&mut out, b"1", &[0u8; 15], 3, 1 << 20),
        Err(Error::Length)
    );
    assert_eq!(
        argon2id(&mut out, b"1", &[0u8; 16], 0, 1 << 20),
        Err(Error::Length)
    );
    assert_eq!(
        argon2id(&mut out, b"1", &[0u8; 16], 3, 100),
        Err(Error::Length)
    );
    let mut short = [0u8; 15];
    assert_eq!(
        argon2id(&mut short, b"1", &[0u8; 16], 3, 1 << 20),
        Err(Error::Length)
    );
}

// --- Identity and pairing (review 02) ---
// SHA-256: FIPS 180-2 "abc". HMAC-SHA256: RFC 4231 has no 32-byte key (libsodium requires 32),
// so the vector was computed independently with .NET HMACSHA256 (key 0x00..0x1f, data "abc").
// Ed25519: RFC 8032 section 7.1, TEST 1 and TEST 2.

#[test]
fn sha256_fips_abc() {
    let mut out = [0u8; 32];
    sha256(&mut out, b"abc").unwrap();
    assert_eq!(
        out.to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    let mut short = [0u8; 31];
    assert_eq!(sha256(&mut short, b"abc"), Err(Error::Length));
}

#[test]
fn hmac_sha256_32_byte_key_vector() {
    // .NET System.Security.Cryptography.HMACSHA256, 2026-12-06.

    let key: Vec<u8> = (0u8..32).collect();
    let mut tag = [0u8; 32];
    hmac_sha256(&mut tag, &key, b"abc").unwrap();
    assert_eq!(tag.to_vec(), hex("f0133729c4163dede81e21cd47839256da58171238c8a0d874397c73b14e1e47"));
    hmac_sha256_verify(&tag, &key, b"abc").unwrap();
    assert_eq!(hmac_sha256_verify(&tag, &key, b"abd"), Err(Error::Auth));
    let mut bad = tag;
    bad[0] ^= 1;
    assert_eq!(hmac_sha256_verify(&bad, &key, b"abc"), Err(Error::Auth));
    assert_eq!(hmac_sha256(&mut tag, &key[..31], b"abc"), Err(Error::Length));
}

#[test]
fn ed25519_rfc8032_test1() {
    let seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let mut pk = [0u8; 32];
    ed25519_public(&mut pk, &seed).unwrap();
    assert_eq!(pk.to_vec(), hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
    let mut sig = [0u8; 64];
    ed25519_sign(&mut sig, &seed, &[]).unwrap();
    assert_eq!(
        sig.to_vec(),
        hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    );
    ed25519_verify(&sig, &[], &pk).unwrap();
    assert_eq!(ed25519_verify(&sig, &[0], &pk), Err(Error::Auth));
}

#[test]
fn ed25519_rfc8032_test2() {
    let seed = hex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let mut pk = [0u8; 32];
    ed25519_public(&mut pk, &seed).unwrap();
    assert_eq!(pk.to_vec(), hex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"));
    let mut sig = [0u8; 64];
    ed25519_sign(&mut sig, &seed, &[0x72]).unwrap();
    assert_eq!(
        sig.to_vec(),
        hex("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    );
    ed25519_verify(&sig, &[0x72], &pk).unwrap();
    let mut bad = sig;
    bad[63] ^= 0x40;
    assert_eq!(ed25519_verify(&bad, &[0x72], &pk), Err(Error::Auth));
    assert_eq!(ed25519_public(&mut pk, &seed[..31]), Err(Error::Length));
}

// SHA-512: FIPS 180-2 "abc" (basis of the expansion). X25519: RFC 7748 section 6.1.
// Expansion: RFC 8032 TEST 1 seed; scalar × B (libsodium noclamp) = the same public key as
// crypto_sign_seed_keypair, and clamping follows RFC 8032 5.1.5.

#[test]
fn ed25519_expand_matches_public_key_and_clamping() {
    for seed_hex in [
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    ] {
        let seed = hex(seed_hex);
        let mut ex = [0u8; 64];
        ed25519_expand(&mut ex, &seed).unwrap();
        assert_eq!(ex[0] & 7, 0);
        assert_eq!(ex[31] & 0xC0, 0x40);
        let mut pk = [0u8; 32];
        ed25519_public(&mut pk, &seed).unwrap();
        let mut q = [0u8; 32];
        #[allow(unsafe_code)]
        let r = unsafe { ffi::crypto_scalarmult_ed25519_base_noclamp(q.as_mut_ptr(), ex.as_ptr()) };
        assert_eq!(r, 0);
        assert_eq!(q, pk);
        // The second half = SHA-512(seed)[32..64] (PRF secret, not clamped).
        let mut h = [0u8; 64];
        #[allow(unsafe_code)]
        let r2 = unsafe { ffi::crypto_hash_sha512(h.as_mut_ptr(), seed.as_ptr(), 32) };
        assert_eq!(r2, 0);
        assert_eq!(ex[32..], h[32..]);
    }
    let mut ex = [0u8; 64];
    assert_eq!(ed25519_expand(&mut ex, &[0u8; 31]), Err(Error::Length));
    assert_eq!(ed25519_expand(&mut ex[..63], &[0u8; 32]), Err(Error::Length));
}

#[test]
fn sha512_fips_abc() {
    let mut h = [0u8; 64];
    #[allow(unsafe_code)]
    let r = unsafe { ffi::crypto_hash_sha512(h.as_mut_ptr(), b"abc".as_ptr(), 3) };
    assert_eq!(r, 0);
    assert_eq!(
        h.to_vec(),
        hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    );
}

#[test]
fn x25519_rfc7748_vectors() {
    let mut out = [0u8; 32];
    x25519_public(&mut out, &hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).unwrap();
    assert_eq!(out.to_vec(), hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
    x25519_public(&mut out, &hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")).unwrap();
    assert_eq!(out.to_vec(), hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
    assert_eq!(x25519_public(&mut out, &[0u8; 31]), Err(Error::Length));
}
