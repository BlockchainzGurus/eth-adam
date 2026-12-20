// Regole del notary (verifier.rs: check_bundle/check_attestation) espresse come circuito.
pub global MAX: u32 = 406;

pub struct Att {
    pub ruleset: [u8; 64],
    pub report: [u8; 64],
    pub engine: [u8; 64],
    pub engine_len: u32,
    pub issued: [u8; 30],
    pub issued_len: u32,
}

// Nessun carattere di controllo: i campi firmati sono separati da '\n'.
fn text<let N: u32>(s: [u8; N], len: u32) -> BoundedVec<u8, N> {
    assert(len <= N);
    assert(len != 0);
    for i in 0..N {
        if i < len {
            assert(s[i] >= 0x20);
            assert(s[i] != 0x7f);
        }
    }
    BoundedVec::from_parts(s, len)
}

fn is_hex(c: u8) -> bool {
    ((c >= 48) & (c <= 57)) | ((c >= 97) & (c <= 102))
}

fn to_hex<let N: u32, let M: u32>(b: [u8; N]) -> [u8; M] {
    assert(M == 2 * N);
    let mut o = [0; M];
    for i in 0..N {
        let h = b[i] >> 4;
        let l = b[i] & 15;
        o[2 * i] = if h < 10 { 48 + h } else { 87 + h };
        o[2 * i + 1] = if l < 10 { 48 + l } else { 87 + l };
    }
    o
}

pub fn source_hex(s: [Field; 2]) -> [u8; 64] {
    let a: [u8; 32] = to_hex(s[0].to_be_bytes::<16>());
    let b: [u8; 32] = to_hex(s[1].to_be_bytes::<16>());
    let mut o = [0; 64];
    for i in 0..32 {
        o[i] = a[i];
        o[32 + i] = b[i];
    }
    o
}

pub fn commit_hex(c: Field) -> [u8; 40] {
    to_hex(c.to_be_bytes::<20>())
}

// Il verdetto e' fissato a PASS: una firma su un altro verdetto non corrisponde mai.
pub fn payload<let K: u32>(
    kind: [u8; K],
    job: [u8; 64],
    job_len: u32,
    commit: [u8; 40],
    source: [u8; 64],
    a: Att,
) -> BoundedVec<u8, MAX> {
    for i in 0..64 {
        assert(is_hex(a.ruleset[i]));
        assert(is_hex(a.report[i]));
    }
    let mut p: BoundedVec<u8, MAX> = BoundedVec::new();
    p.extend_from_bounded_vec(text(job, job_len));
    p.push(10);
    p.extend_from_array(kind);
    p.push(10);
    p.extend_from_bounded_vec(text(a.engine, a.engine_len));
    p.push(10);
    p.extend_from_array(a.ruleset);
    p.push(10);
    p.extend_from_array(commit);
    p.push(10);
    p.extend_from_array(source);
    p.push(10);
    p.extend_from_array("PASS".as_bytes());
    p.push(10);
    p.extend_from_array(a.report);
    p.push(10);
    p.extend_from_bounded_vec(text(a.issued, a.issued_len));
    p
}

fn num<let N: u32>(s: [u8; 30], at: u32) -> u64 {
    let mut v: u64 = 0;
    for i in 0..N {
        let c = s[at + i];
        assert((c >= 48) & (c <= 57));
        v = v * 10 + (c - 48) as u64;
    }
    v
}

/// `YYYY-MM-DDTHH:MM:SS[.frazione]Z` in secondi Unix (frazione troncata).
pub fn unix(s: [u8; 30], len: u32) -> u64 {
    assert((len == 20) | ((len >= 22) & (len <= 30)));
    assert((s[4] == 45) & (s[7] == 45) & (s[10] == 84) & (s[13] == 58) & (s[16] == 58));
    assert(s[len - 1] == 90);
    if len != 20 {
        assert(s[19] == 46);
        for i in 20..30 {
            if i < len - 1 {
                assert((s[i] >= 48) & (s[i] <= 57));
            }
        }
    }
    let y = num::<4>(s, 0);
    let m = num::<2>(s, 5);
    let d = num::<2>(s, 8);
    let h = num::<2>(s, 11);
    let mi = num::<2>(s, 14);
    let sec = num::<2>(s, 17);
    assert((y >= 1970) & (m >= 1) & (m <= 12) & (h < 24) & (mi < 60) & (sec < 60));
    let leap = (y % 4 == 0) & ((y % 100 != 0) | (y % 400 == 0));
    let days: [u64; 12] = [31, 28 + leap as u64, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    assert((d >= 1) & (d <= days[(m - 1) as u32]));
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy / 400;
    let yoe = yy - era * 400;
    let mp = (m + 9) % 12;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + d - 1;
    (era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + sec
}

#[test]
fn date_ok_1970_epoch() {
    let s = [
        49, 57, 55, 48, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 0);
}

#[test]
fn date_ok_2000_leap() {
    let s = [
        50, 48, 48, 48, 45, 48, 50, 45, 50, 57, 84, 50, 51, 58, 53, 57, 58, 53, 57, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 951868799);
}

#[test]
fn date_ok_2026_frac9() {
    let s = [
        50, 48, 50, 54, 45, 49, 50, 45, 50, 48, 84, 49, 48, 58, 48, 48, 58, 48, 48, 46, 49, 50, 51,
        52, 53, 54, 55, 56, 57, 90,
    ];
    assert_eq(unix(s, 30), 1797760800);
}

#[test]
fn date_ok_2026_frac1() {
    let s = [
        50, 48, 50, 54, 45, 49, 50, 45, 50, 48, 84, 49, 48, 58, 48, 49, 58, 48, 48, 46, 53, 90, 0,
        0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 22), 1797760860);
}

#[test]
fn date_ok_2026_end() {
    let s = [
        50, 48, 50, 54, 45, 49, 50, 45, 51, 49, 84, 50, 51, 58, 53, 57, 58, 53, 57, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 1798761599);
}

#[test]
fn date_ok_2027_start() {
    let s = [
        50, 48, 50, 55, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 1798761600);
}

#[test]
fn date_ok_2028_leap() {
    let s = [
        50, 48, 50, 56, 45, 48, 50, 45, 50, 57, 84, 49, 50, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 1835438400);
}

#[test]
fn date_ok_2028_mar1() {
    let s = [
        50, 48, 50, 56, 45, 48, 51, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 1835481600);
}

#[test]
fn date_ok_2100_feb28() {
    let s = [
        50, 49, 48, 48, 45, 48, 50, 45, 50, 56, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 4107456000);
}

#[test]
fn date_ok_2100_mar1() {
    let s = [
        50, 49, 48, 48, 45, 48, 51, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 4107542400);
}

#[test]
fn date_ok_2400_leap() {
    let s = [
        50, 52, 48, 48, 45, 48, 50, 45, 50, 57, 84, 48, 49, 58, 48, 50, 58, 48, 51, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    assert_eq(unix(s, 20), 13574566923);
}

#[test(should_fail)]
fn date_bad_2026_feb29() {
    let s = [
        50, 48, 50, 54, 45, 48, 50, 45, 50, 57, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_2100_feb29() {
    let s = [
        50, 49, 48, 48, 45, 48, 50, 45, 50, 57, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_month_13() {
    let s = [
        50, 48, 50, 54, 45, 49, 51, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_month_00() {
    let s = [
        50, 48, 50, 54, 45, 48, 48, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_apr_31() {
    let s = [
        50, 48, 50, 54, 45, 48, 52, 45, 51, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_day_00() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 48, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_hour_24() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 84, 50, 52, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_min_60() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 54, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_sec_60() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 54, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_space_sep() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 32, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_plus_instead_of_z() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 43, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_missing_z() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 19);
}

#[test(should_fail)]
fn date_bad_empty_fraction() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 46, 90, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 21);
}

#[test(should_fail)]
fn date_bad_non_numeric_fraction() {
    let s = [
        50, 48, 50, 54, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 46, 49, 120, 51,
        90, 0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 24);
}

#[test(should_fail)]
fn date_bad_year_1969() {
    let s = [
        49, 57, 54, 57, 45, 49, 50, 45, 51, 49, 84, 50, 51, 58, 53, 57, 58, 53, 57, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}

#[test(should_fail)]
fn date_bad_year_non_numeric() {
    let s = [
        50, 48, 97, 54, 45, 48, 49, 45, 48, 49, 84, 48, 48, 58, 48, 48, 58, 48, 48, 90, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let _ = unix(s, 20);
}
