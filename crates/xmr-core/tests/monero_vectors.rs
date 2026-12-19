//! Byte-for-byte checks against official Monero reference data (see tests/vectors/README).

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;
use sha3::{Digest, Sha3_256};

use xmr_core::crypto::{
    check_key, check_scalar, derivation_to_scalar, derive_public_key, derive_secret_key, derive_view_tag,
    ge_fromfe_frombytes, generate_key_derivation, generate_key_image, hash_to_ec, key_image,
    secret_key_to_public_key,
};
use xmr_core::l1::{create_output, scan_output};
use xmr_core::monero::{
    base58_decode, base58_encode, decode_addr, encode_addr, hash_to_scalar, keccak256, parse_thorchain_destination,
    AddressType, MoneroAddress, MoneroKeys, Network, ParsedAddress,
};
use xmr_core::scalar::random_nonzero_scalar;
use xmr_core::Error;

const CRYPTO: &str = include_str!("vectors/crypto_tests_subset.txt");
const HASH_FAST: &str = include_str!("vectors/hash_tests_fast.txt");
const BASE58: &str = include_str!("vectors/base58_cases.txt");
const FUNCTIONAL: &str = include_str!("vectors/functional_tests_addresses.txt");

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn flag(s: &str) -> bool {
    match s {
        "true" => true,
        "false" => false,
        _ => panic!("bad bool {s}"),
    }
}

fn cases(cmd: &str) -> Vec<Vec<&'static str>> {
    CRYPTO
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|t| t.first() == Some(&cmd))
        .map(|t| t[1..].to_vec())
        .collect()
}

fn sc(s: &str) -> Scalar {
    Scalar::from_bytes_mod_order(h32(s))
}

fn enc(p: &EdwardsPoint) -> String {
    hex::encode(p.compress().as_bytes())
}

// ---------------------------------------------------------------- 1. Keccak-256

#[test]
fn keccak256_matches_cn_fast_hash_vectors() {
    let mut n = 0;
    let mut differs_from_sha3 = 0;
    for line in HASH_FAST.lines() {
        let (expected, input) = line.split_once(' ').unwrap();
        let data = if input == "x" { Vec::new() } else { hex::decode(input).unwrap() };
        let got = keccak256(&data);
        assert_eq!(hex::encode(got), expected, "input {input}");
        let sha3: [u8; 32] = Sha3_256::digest(&data).into();
        if sha3 != got {
            differs_from_sha3 += 1;
        }
        n += 1;
    }
    assert_eq!(n, 321);
    // pre-NIST padding (0x01) vs SHA3 (0x06): every vector differs, including the empty input
    assert_eq!(differs_from_sha3, n);
}

// ---------------------------------------------------------------- 4. crypto/tests.txt

#[test]
fn hash_to_scalar_vectors() {
    let v = cases("hash_to_scalar");
    assert_eq!(v.len(), 256);
    for t in v {
        // tests/io.h: "x" is the empty input
        let data = if t[0] == "x" { Vec::new() } else { hex::decode(t[0]).unwrap() };
        assert_eq!(hex::encode(hash_to_scalar(&data).as_bytes()), t[1]);
    }
}

#[test]
fn check_scalar_and_check_key_vectors() {
    let v = cases("check_scalar");
    assert_eq!(v.len(), 337);
    for t in v {
        assert_eq!(check_scalar(&h32(t[0])), flag(t[1]), "scalar {}", t[0]);
    }
    let v = cases("check_key");
    assert_eq!(v.len(), 372);
    for t in v {
        assert_eq!(check_key(&h32(t[0])), flag(t[1]), "key {}", t[0]);
    }
}

#[test]
fn secret_key_to_public_key_vectors() {
    let v = cases("secret_key_to_public_key");
    assert_eq!(v.len(), 272);
    let mut rejected = 0;
    for t in v {
        let got = secret_key_to_public_key(&h32(t[0]));
        assert_eq!(got.is_some(), flag(t[1]), "sec {}", t[0]);
        match got {
            Some(p) => assert_eq!(enc(&p), t[2]),
            None => rejected += 1,
        }
    }
    assert!(rejected > 0);
}

#[test]
fn generate_key_derivation_vectors() {
    let v = cases("generate_key_derivation");
    assert_eq!(v.len(), 272);
    for t in v {
        let got = generate_key_derivation(&h32(t[0]), &sc(t[1]));
        assert_eq!(got.is_some(), flag(t[2]), "pub {}", t[0]);
        if let Some(d) = got {
            assert_eq!(enc(&d), t[3]);
        }
    }
}

#[test]
fn derive_public_key_vectors() {
    let v = cases("derive_public_key");
    assert_eq!(v.len(), 272);
    for t in v {
        let got = derive_public_key(&h32(t[0]), t[1].parse().unwrap(), &h32(t[2]));
        assert_eq!(got.is_some(), flag(t[3]), "base {}", t[2]);
        if let Some(p) = got {
            assert_eq!(enc(&p), t[4]);
        }
    }
}

#[test]
fn derive_secret_key_vectors() {
    let v = cases("derive_secret_key");
    assert_eq!(v.len(), 256);
    for t in v {
        let got = derive_secret_key(&h32(t[0]), t[1].parse().unwrap(), &sc(t[2]));
        assert_eq!(hex::encode(got.as_bytes()), t[3]);
    }
}

#[test]
fn derive_view_tag_vectors() {
    let v = cases("derive_view_tag");
    assert_eq!(v.len(), 70);
    for t in v {
        let tag = derive_view_tag(&h32(t[0]), t[1].parse().unwrap());
        assert_eq!(hex::encode([tag]), t[2], "{} {}", t[0], t[1]);
    }
}

#[test]
fn hash_to_point_vectors() {
    // ge_fromfe_frombytes_vartime + ge_tobytes, no cofactor clearing
    let v = cases("hash_to_point");
    assert_eq!(v.len(), 371);
    for t in v {
        assert_eq!(hex::encode(ge_fromfe_frombytes(&h32(t[0]))), t[1], "h {}", t[0]);
    }
}

#[test]
fn hash_to_ec_vectors() {
    let v = cases("biased_hash_to_ec");
    assert_eq!(v.len(), 256);
    for t in v {
        assert_eq!(enc(&hash_to_ec(&h32(t[0]))), t[1], "key {}", t[0]);
    }
    // derive_key_image_generator(P, biased = true) is the same map
    let v = cases("derive_key_image_generator");
    assert_eq!(v.len(), 100);
    for t in v {
        assert!(flag(t[1]));
        assert_eq!(enc(&hash_to_ec(&h32(t[0]))), t[2], "key {}", t[0]);
    }
}

#[test]
fn generate_key_image_vectors() {
    let v = cases("generate_key_image");
    assert_eq!(v.len(), 256);
    for t in v {
        let public = h32(t[0]);
        let sec = sc(t[1]);
        assert_eq!(enc(&generate_key_image(&public, &sec)), t[2]);
        // key_image() on the point agrees whenever P decodes
        if let Some(p) = xmr_core::crypto::decode_point(&public) {
            assert_eq!(enc(&key_image(&sec, &p)), t[2]);
        }
    }
}

// ---------------------------------------------------------------- 2. Base58 (unit_tests/base58.cpp)

#[derive(Debug)]
enum Arg {
    Str(Vec<u8>),
    Bare(String),
}

impl Arg {
    fn bytes(&self) -> &[u8] {
        match self {
            Arg::Str(b) => b,
            Arg::Bare(_) => panic!("expected string literal"),
        }
    }
    fn text(&self) -> String {
        match self {
            Arg::Bare(s) => s.clone(),
            Arg::Str(b) => String::from_utf8(b.clone()).unwrap(),
        }
    }
}

/// Parses consecutive C string literals starting at `s[*i]` (a `"`), concatenating them.
fn c_strings(s: &[u8], i: &mut usize) -> Vec<u8> {
    let mut out = Vec::new();
    while *i < s.len() && s[*i] == b'"' {
        *i += 1;
        while s[*i] != b'"' {
            if s[*i] == b'\\' {
                *i += 1;
                match s[*i] {
                    b'x' => {
                        let h = core::str::from_utf8(&s[*i + 1..*i + 3]).unwrap();
                        assert!(!s[*i + 3].is_ascii_hexdigit(), "longer hex escape");
                        out.push(u8::from_str_radix(h, 16).unwrap());
                        *i += 3;
                    }
                    b'0'..=b'7' => {
                        let mut v = 0u32;
                        let mut k = 0;
                        while k < 3 && (b'0'..=b'7').contains(&s[*i]) {
                            v = v * 8 + u32::from(s[*i] - b'0');
                            *i += 1;
                            k += 1;
                        }
                        out.push(v as u8);
                    }
                    c => panic!("unsupported escape {}", c as char),
                }
            } else {
                out.push(s[*i]);
                *i += 1;
            }
        }
        *i += 1;
        while *i < s.len() && s[*i].is_ascii_whitespace() {
            *i += 1;
        }
    }
    out
}

/// All `TEST_xxx(args);` invocations as (name, args).
fn base58_invocations() -> Vec<(String, Vec<Arg>)> {
    let s = BASE58.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if !(s[i..].starts_with(b"TEST_") && (i == 0 || s[i - 1] == b'\n')) {
            i += 1;
            continue;
        }
        let open = i + s[i..].iter().position(|&c| c == b'(').unwrap();
        let name = String::from_utf8(s[i..open].to_vec()).unwrap();
        i = open + 1;
        let mut args = Vec::new();
        loop {
            while s[i] == b' ' || s[i] == b'\n' {
                i += 1;
            }
            let arg = if s[i] == b'"' {
                Arg::Str(c_strings(s, &mut i))
            } else {
                let end = i + s[i..].iter().position(|&c| c == b',' || c == b')').unwrap();
                let a = Arg::Bare(String::from_utf8(s[i..end].to_vec()).unwrap().trim().to_string());
                i = end;
                a
            };
            args.push(arg);
            match s[i] {
                b',' => i += 1,
                b')' => {
                    i += 1;
                    break;
                }
                c => panic!("unexpected {}", c as char),
            }
        }
        out.push((name, args));
    }
    out
}

fn tag(s: &str) -> u64 {
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).unwrap(),
        None => s.parse().unwrap(),
    }
}

#[test]
fn base58_official_cases() {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for (name, a) in base58_invocations() {
        *counts.entry(name.clone()).or_default() += 1;
        match name.as_str() {
            "TEST_encode_block" => {
                let (block, expected) = (a[0].bytes(), a[1].text());
                assert!((1..=8).contains(&block.len()));
                assert_eq!(base58_encode(block), expected);
                assert_eq!(base58_decode(&expected).unwrap(), block);
            }
            "TEST_decode_block_pos" | "TEST_decode_pos" => {
                assert_eq!(base58_decode(&a[0].text()).unwrap(), a[1].bytes(), "{name} {}", a[0].text());
            }
            "TEST_decode_block_neg" | "TEST_decode_neg" => {
                assert!(base58_decode(&a[0].text()).is_err(), "{name} {}", a[0].text());
            }
            "TEST_encode" => {
                let (expected, data) = (a[0].text(), a[1].bytes());
                assert_eq!(base58_encode(data), expected);
                assert_eq!(base58_decode(&expected).unwrap(), data);
            }
            "TEST_encode_decode_addr" => {
                let (addr, t, data) = (a[0].text(), tag(&a[1].text()), a[2].bytes());
                assert_eq!(encode_addr(t, data), addr);
                assert_eq!(decode_addr(&addr).unwrap(), (t, data.to_vec()));
            }
            "TEST_decode_addr_neg" => {
                assert!(decode_addr(&a[0].text()).is_err(), "{}", a[1].text());
            }
            other => panic!("unknown case {other}"),
        }
    }
    let expected = [
        ("TEST_decode_addr_neg", 17),
        ("TEST_decode_block_neg", 29),
        ("TEST_decode_block_pos", 16),
        ("TEST_decode_neg", 56),
        ("TEST_decode_pos", 17),
        ("TEST_encode", 17),
        ("TEST_encode_block", 29),
        ("TEST_encode_decode_addr", 21),
    ];
    assert_eq!(counts.into_iter().collect::<Vec<_>>(), expected.map(|(n, c)| (n.to_string(), c)).to_vec());
}

#[test]
fn base58_test_keys_address() {
    let s = BASE58.as_bytes();
    let at = BASE58.find("test_serialized_keys = MAKE_STR(").unwrap() + "test_serialized_keys = MAKE_STR(".len();
    let mut i = at + s[at..].iter().position(|&c| c == b'"').unwrap();
    let keys = c_strings(s, &mut i);
    assert_eq!(keys.len(), 64);
    let addr_line = BASE58.lines().find(|l| l.contains("test_keys_addr_str =")).unwrap();
    let addr = addr_line.split('"').nth(1).unwrap();

    let a = MoneroAddress::from_base58(addr).unwrap();
    assert_eq!(a.network, Network::Mainnet);
    assert_eq!(&a.spend_pub[..], &keys[..32]);
    assert_eq!(&a.view_pub[..], &keys[32..]);
    assert_eq!(a.to_base58(), addr);
    assert_eq!(addr.len(), 95);

    // the upstream negative cases built from the same keys
    let mut bad = addr.as_bytes().to_vec();
    bad[0] = b'0';
    assert!(MoneroAddress::from_base58(core::str::from_utf8(&bad).unwrap()).is_err());
    assert_eq!(MoneroAddress::from_base58(&encode_addr(0, &keys)), Err(Error::UnsupportedAddress(0)));
    assert_eq!(MoneroAddress::from_base58(&encode_addr(18, &keys[1..])), Err(Error::InvalidAddressLength));
    let mut k = keys.clone();
    k[0] = 0;
    assert!(MoneroAddress::from_base58(&encode_addr(18, &k)).is_err());
    let mut k = keys.clone();
    k[63] = 1;
    assert!(MoneroAddress::from_base58(&encode_addr(18, &k)).is_err());
}

// ---------------------------------------------------------------- functional_tests addresses

fn quoted(line: &str) -> Vec<&str> {
    line.split('\'').skip(1).step_by(2).collect()
}

fn section(name: &'static str) -> impl Iterator<Item = &'static str> {
    FUNCTIONAL
        .lines()
        .skip_while(move |l| !(l.starts_with('#') && l.contains(name)))
        .skip(1)
        .take_while(|l| !l.starts_with('#'))
}

struct WalletKeys {
    spend: [u8; 32],
    view: [u8; 32],
    spend_pub: [u8; 32],
    view_pub: [u8; 32],
}

fn wallet_keys() -> WalletKeys {
    let mut last = "";
    let mut m = std::collections::HashMap::new();
    for l in section("(check_keys)") {
        if l.contains("query_key(") {
            last = quoted(l)[0];
        } else if l.contains("assert res.key ==") && last != "mnemonic" {
            m.insert(last, h32(quoted(l)[0]));
        }
    }
    WalletKeys { spend: m["spend_key"], view: m["view_key"], spend_pub: m["public_spend_key"], view_pub: m["public_view_key"] }
}

/// (network, kind, address) from validate_address.py
fn good_addresses() -> Vec<(&'static str, &'static str, &'static str)> {
    section("(check_good_addresses)")
        .filter(|l| l.trim_start().starts_with("[ '"))
        .map(|l| {
            let q = quoted(l);
            (q[0], q[1], q[2])
        })
        .collect()
}

const WALLET_ADDRESS_ROW: usize = 0;

#[test]
fn spend_key_to_view_key_and_address() {
    let w = wallet_keys();
    // electrum-style wallet: spend = sc_reduce32(seed), view = H_s(spend)
    let keys = MoneroKeys::from_seed(&w.spend);
    assert_eq!(keys.spend.to_bytes(), w.spend);
    assert_eq!(keys.view.to_bytes(), w.view);
    assert_eq!(hash_to_scalar(&w.spend).to_bytes(), w.view);
    assert_eq!(keys.spend_pub().compress().to_bytes(), w.spend_pub);
    assert_eq!(keys.view_pub().compress().to_bytes(), w.view_pub);
    let (net, kind, addr) = good_addresses()[WALLET_ADDRESS_ROW];
    assert_eq!((net, kind), ("mainnet", ""));
    assert_eq!(keys.address(Network::Mainnet).to_base58(), addr);
    assert_eq!(addr.len(), 95);
    assert_eq!(parse_thorchain_destination(addr).unwrap(), keys.address(Network::Mainnet));
}

#[test]
fn official_addresses_classify_and_roundtrip() {
    let all = good_addresses();
    assert_eq!(all.len(), 13);
    for (net, kind, addr) in all {
        let a = ParsedAddress::from_base58(addr).unwrap_or_else(|e| panic!("{addr}: {e}"));
        let want_net = match net {
            "mainnet" => Network::Mainnet,
            "testnet" => Network::Testnet,
            "stagenet" => Network::Stagenet,
            _ => unreachable!(),
        };
        let (want_kind, want_len) = match kind {
            "" => (AddressType::Standard, 95),
            "i" => (AddressType::Integrated, 106),
            "s" => (AddressType::Subaddress, 95),
            _ => unreachable!(),
        };
        assert_eq!((a.network, a.kind), (want_net, want_kind), "{addr}");
        assert_eq!(addr.len(), want_len);
        assert_eq!(a.payment_id.is_some(), want_kind == AddressType::Integrated);
        assert_eq!(a.to_base58(), addr);

        let thor = parse_thorchain_destination(addr);
        match (want_kind, want_net) {
            (AddressType::Integrated, _) => assert_eq!(thor, Err(Error::IntegratedAddressNotAllowed), "{addr}"),
            (AddressType::Subaddress, _) => assert_eq!(thor, Err(Error::SubaddressNotAllowed), "{addr}"),
            (AddressType::Standard, Network::Testnet) => assert_eq!(thor, Err(Error::TestnetAddressNotAllowed)),
            (AddressType::Standard, _) => {
                let m = thor.unwrap();
                assert_eq!(m.network, want_net);
                assert_eq!(m.to_base58(), addr);
                assert_eq!(MoneroAddress::from_base58(addr).unwrap(), m);
            }
        }
        // the standard-only decoder refuses non-standard types
        if want_kind != AddressType::Standard {
            assert_eq!(MoneroAddress::from_base58(addr), Err(Error::UnsupportedAddress(a.prefix())));
        }
    }
}

#[test]
fn prefixes_match_cryptonote_config() {
    // src/cryptonote_config.h, as observed through the official addresses above
    for (addr, prefix) in good_addresses().iter().map(|(_, _, a)| (*a, decode_addr(a).unwrap().0)) {
        let p = ParsedAddress::from_base58(addr).unwrap();
        assert_eq!(p.prefix(), prefix);
    }
    let seen: std::collections::BTreeSet<u64> = good_addresses().iter().map(|(_, _, a)| decode_addr(a).unwrap().0).collect();
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![18, 19, 24, 25, 36, 42, 53, 54, 63]);
}

#[test]
fn subaddresses_from_wallet_test_are_rejected() {
    let subs: Vec<&str> = section("(create_subaddresses)").filter(|l| l.contains("res.address ==")).map(|l| quoted(l)[0]).collect();
    assert_eq!(subs.len(), 2);
    for s in subs {
        let a = ParsedAddress::from_base58(s).unwrap();
        assert_eq!((a.network, a.kind), (Network::Mainnet, AddressType::Subaddress));
        assert_eq!(parse_thorchain_destination(s), Err(Error::SubaddressNotAllowed));
    }
}

#[test]
fn integrated_addresses_embed_standard_keys_and_payment_id() {
    struct Case {
        integrated: &'static str,
        standard: &'static str,
        payment_id: &'static str,
    }
    let mut cases: Vec<Case> = Vec::new();
    for l in section("(check)") {
        if l.contains("assert res.integrated_address ==") {
            cases.push(Case { integrated: quoted(l)[0], standard: "", payment_id: "" });
        } else if l.contains("assert res.standard_address ==") {
            cases.last_mut().unwrap().standard = quoted(l)[0];
        } else if l.contains("assert res.payment_id ==") {
            cases.last_mut().unwrap().payment_id = quoted(l)[0];
        }
    }
    assert_eq!(cases.len(), 2);
    for c in cases {
        let i = ParsedAddress::from_base58(c.integrated).unwrap();
        let s = MoneroAddress::from_base58(c.standard).unwrap();
        assert_eq!(i.kind, AddressType::Integrated);
        assert_eq!(c.integrated.len(), 106);
        assert_eq!((i.spend_pub, i.view_pub), (s.spend_pub, s.view_pub));
        assert_eq!(hex::encode(i.payment_id.unwrap()), c.payment_id);
        // rebuilding from the standard address + payment id reproduces the official string
        let rebuilt = ParsedAddress { kind: AddressType::Integrated, payment_id: i.payment_id, ..ParsedAddress::from_base58(c.standard).unwrap() };
        assert_eq!(rebuilt.to_base58(), c.integrated);
        assert_eq!(parse_thorchain_destination(c.integrated), Err(Error::IntegratedAddressNotAllowed));
        assert!(parse_thorchain_destination(c.standard).is_ok());
    }
}

#[test]
fn thorchain_destination_rejects_malformed() {
    let (_, _, addr) = good_addresses()[WALLET_ADDRESS_ROW];
    assert!(parse_thorchain_destination(&addr[..94]).is_err());
    assert!(parse_thorchain_destination(&format!(" {addr}")).is_err());
    let mut s = addr.as_bytes().to_vec();
    s[50] = if s[50] == b'a' { b'b' } else { b'a' };
    assert!(parse_thorchain_destination(core::str::from_utf8(&s).unwrap()).is_err());
    assert!(parse_thorchain_destination("").is_err());
}

// ---------------------------------------------------------------- swap recovery

#[test]
fn swap_recovery_matches_monero_derivations() {
    // Two key shares and a shared view key, as in the swap; the lock output is a real
    // CryptoNote output to (P = s_a*G + s_b*G, V = v*G).
    let s_a = random_nonzero_scalar(&mut OsRng);
    let s_b = random_nonzero_scalar(&mut OsRng);
    let v = random_nonzero_scalar(&mut OsRng);
    let p_swap = EdwardsPoint::mul_base(&s_a) + EdwardsPoint::mul_base(&s_b);
    let r = random_nonzero_scalar(&mut OsRng);
    let i = 3u64;
    let out = create_output(&r, &p_swap, &EdwardsPoint::mul_base(&v), i, 1_234_567, 10);

    // receiver side with Monero's primitives
    let d = generate_key_derivation(&out.tx_pubkey, &v).unwrap().compress().to_bytes();
    assert_eq!(out.view_tag, Some(derive_view_tag(&d, i)));
    let p_out = derive_public_key(&d, i, p_swap.compress().as_bytes()).unwrap();
    assert_eq!(p_out.compress().to_bytes(), out.one_time_key);

    // x = (H_s(8 v R || i) + s_a + s_b) mod l
    let x = derivation_to_scalar(&d, i) + *s_a + *s_b;
    assert_eq!(x, derive_secret_key(&d, i, &(*s_a + *s_b)));
    assert_eq!(EdwardsPoint::mul_base(&x), p_out);
    let scanned = scan_output(&v, &p_swap, &out).unwrap();
    assert_eq!(*scanned.one_time_spend_key(&(*s_a + *s_b)).unwrap(), x);

    // I = x * H_p(P) == generate_key_image(P, x)
    let ki = key_image(&x, &p_out);
    assert_eq!(ki, generate_key_image(&out.one_time_key, &x));
    assert_eq!(ki, x * hash_to_ec(&out.one_time_key));
    assert!(ki.is_torsion_free());
}

#[test]
fn swap_recovery_on_official_derive_secret_key_vectors() {
    // Split each official base secret into two shares; recombining must give the official x,
    // and its key image must agree between key_image() and generate_key_image().
    for t in cases("derive_secret_key").into_iter().take(32) {
        let (d, i, base) = (h32(t[0]), t[1].parse::<u64>().unwrap(), sc(t[2]));
        let s_a = random_nonzero_scalar(&mut OsRng);
        let s_b = base - *s_a;
        let x = derivation_to_scalar(&d, i) + *s_a + s_b;
        assert_eq!(hex::encode(x.as_bytes()), t[3]);
        let p = EdwardsPoint::mul_base(&x);
        assert_eq!(derive_public_key(&d, i, EdwardsPoint::mul_base(&base).compress().as_bytes()).unwrap(), p);
        assert_eq!(key_image(&x, &p), generate_key_image(p.compress().as_bytes(), &x));
    }
}
