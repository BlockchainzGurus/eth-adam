mod ed25519;

use crate::ed25519::{compress, ed25519_verify};
use bignum::{BigNum, ED25519_Fq as Fq};
use edwards_bignum::{ed25519::Ed25519, ScalarField};
use rules::{Att, commit_hex, payload, source_hex, unix};

pub struct Sig {
    rx: [u8; 32],
    ry: [u8; 32],
    s: Field,
}

pub struct Key {
    x: [u8; 32],
    y: [u8; 32],
}

fn pt(x: [u8; 32], y: [u8; 32]) -> Ed25519 {
    let (x, y) = (Fq::from_be_bytes(x), Fq::from_be_bytes(y));
    x.validate_in_field();
    y.validate_in_field();
    Ed25519::from((x, y))
}

fn join(h: [Field; 2]) -> [u8; 32] {
    let a: [u8; 16] = h[0].to_be_bytes();
    let b: [u8; 16] = h[1].to_be_bytes();
    let mut o = [0; 32];
    for i in 0..16 {
        o[i] = a[i];
        o[16 + i] = b[i];
    }
    o
}

// 18 valori pubblici nell'ordine esatto della specifica (§4.2):
//   0     : chain_id
//   1..2  : cert (due meta' da 128 bit)
//   3..4  : sbom (due meta' da 128 bit)
//   5     : commit (singolo campo da 20 byte)
//   6..7  : source (due meta' da 128 bit)
//   8..15 : keys (SAST, DAST, LLM, SBOM: due meta' da 128 bit ciascuna)
//   16    : oldest (u64 secondi Unix)
//   17    : newest (u64 secondi Unix)
fn main(
    chain_id: pub Field,
    cert: pub [Field; 2],
    sbom: pub [Field; 2],
    commit: pub Field,
    source: pub [Field; 2],
    keys: pub [[Field; 2]; 4],
    oldest: pub u64,
    newest: pub u64,
    job: [u8; 64],
    job_len: u32,
    key_points: [Key; 4],
    atts: [Att; 4],
    sigs: [Sig; 4],
) {
    chain_id.assert_max_bit_size::<64>();
    commit.assert_max_bit_size::<160>();
    for i in 0..2 {
        cert[i].assert_max_bit_size::<128>();
        sbom[i].assert_max_bit_size::<128>();
        source[i].assert_max_bit_size::<128>();
    }
    for i in 0..4 {
        keys[i][0].assert_max_bit_size::<128>();
        keys[i][1].assert_max_bit_size::<128>();
    }
    let c = commit_hex(commit);
    let s = source_hex(source);
    let msgs = [
        payload("SAST".as_bytes(), job, job_len, c, s, atts[0]),
        payload("DAST".as_bytes(), job, job_len, c, s, atts[1]),
        payload("LLM".as_bytes(), job, job_len, c, s, atts[2]),
        payload("SBOM".as_bytes(), job, job_len, c, s, atts[3]),
    ];
    // Il report firmato da sbom-gen e' la SBOM ancorata nel registro.
    assert(atts[3].report == source_hex(sbom));
    for i in 0..4 {
        let key = pt(key_points[i].x, key_points[i].y);
        assert(compress(key) == join(keys[i]));
        let t = unix(atts[i].issued, atts[i].issued_len);
        assert((oldest <= t) & (t <= newest));
        assert(ed25519_verify(
            key,
            ScalarField::<64>::from(sigs[i].s),
            pt(sigs[i].rx, sigs[i].ry),
            msgs[i],
        ));
    }
}
