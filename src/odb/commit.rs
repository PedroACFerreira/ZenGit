//! Raw commit header/ident/timestamp parser, `HexOid`, `format_raw_commit_pretty` renderer,
//! and 64-hop cycle-checked annotated tag peeling.

use std::{io::Write as _, path::Path};

use flate2::FlushDecompress;

use super::{
    GitOdb, MAX_OBJECT_BYTES, ObjKind, Oid20, ReadObjOutcome, TLS_CACHE, format_hex_oid, hex_val,
    loose_obj_path, parse_hex_oid, read_up_to,
};

/// Stack-allocated 40-character lowercase ASCII hex OID (`Deref<Target = str>` + `AsRef<OsStr>`).
#[derive(Clone, Copy)]
pub struct HexOid([u8; 40]);

impl HexOid {
    #[inline]
    pub fn as_str(&self) -> &str {
        unsafe { std::str::from_utf8_unchecked(&self.0) }
    }
}

impl std::ops::Deref for HexOid {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for HexOid {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for HexOid {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<std::ffi::OsStr> for HexOid {
    #[inline]
    fn as_ref(&self) -> &std::ffi::OsStr {
        std::ffi::OsStr::new(self.as_str())
    }
}

impl std::fmt::Display for HexOid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[inline]
pub fn hex_oid(oid: &Oid20) -> HexOid {
    HexOid(format_hex_oid(oid))
}

#[inline]
pub fn sha1_bytes(data: &[u8]) -> Oid20 {
    super::sha1_digest(data)
}

pub fn serialize_oids_hex_lines(oids: &[Oid20]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(oids.len() * 41);
    for oid in oids {
        payload.extend_from_slice(&format_hex_oid(oid));
        payload.push(b'\n');
    }
    payload
}

pub fn parse_oid_lines_strict(bytes: &[u8]) -> Option<Vec<Oid20>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let body = bytes.strip_suffix(b"\n")?;
    let mut out = Vec::with_capacity(bytes.len() / 41);
    for line in body.split(|&b| b == b'\n') {
        out.push(parse_hex_oid(line.strip_suffix(b"\r").unwrap_or(line))?);
    }
    Some(out)
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub tree: Oid20,
    pub first_parent: Option<Oid20>,
}

#[derive(Clone, Debug)]
pub struct FullCommitMeta {
    pub tree: Oid20,
    pub p0: Option<Oid20>,
    pub p1: Option<Oid20>,
    pub extra_parents: bool,
    pub commit_time: u64,
}

pub enum CommitMetaText {
    Ok { text: Vec<u8>, custom_encoding: bool },
    Saturated,
    Missing,
}

#[inline]
/// Tag target plus the kind its `type` header promises. Stock `git` dies when the two disagree,
/// so callers must not peel through such a tag.
fn parse_tag_target(body: &[u8]) -> Option<(Oid20, ObjKind)> {
    let rest = body.strip_prefix(b"object ")?;
    let oid = parse_hex_oid(rest.get(..40)?)?;
    let ty = rest[40..].strip_prefix(b"\ntype ")?;
    let kind = match &ty[..ty.iter().position(|&b| b == b'\n')?] {
        b"commit" => ObjKind::Commit,
        b"tree" => ObjKind::Tree,
        b"blob" => ObjKind::Blob,
        b"tag" => ObjKind::Tag,
        _ => return None,
    };
    Some((oid, kind))
}

type StrictIdent<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8]);

fn split_strict_ident(raw: &[u8]) -> Option<StrictIdent<'_>> {
    let lt = raw.iter().position(|&b| b == b'<')?;
    if lt == 0 || raw[lt - 1] != b' ' {
        return None;
    }
    let name = &raw[..lt - 1];
    if name.last().is_some_and(u8::is_ascii_whitespace)
        || name.contains(&b'<')
        || name.contains(&b'>')
    {
        return None;
    }
    let gt_rel = raw[lt + 1..].iter().position(|&b| b == b'>')?;
    let email = &raw[lt + 1..lt + 1 + gt_rel];
    if email.contains(&b'<') {
        return None;
    }
    let rest = raw.get(lt + 1 + gt_rel + 1..)?.strip_prefix(b" ")?;
    let sp = rest.iter().position(|&b| b == b' ')?;
    let (ts, tz) = (&rest[..sp], &rest[sp + 1..]);
    if ts.is_empty()
        || ts.len() > 12
        || !ts.iter().all(u8::is_ascii_digit)
        || (ts.len() > 1 && ts[0] == b'0')
        || tz.len() != 5
        || !matches!(tz[0], b'+' | b'-')
        || !tz[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    Some((name, email, ts, tz))
}

/// Date styles Git renders from the commit alone, without the clock or the local time zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitDateMode {
    Normal,
    Short,
    Iso,
    IsoStrict,
    Rfc2822,
    Unix,
    Raw,
}

impl CommitDateMode {
    /// Parses a `--date=<mode>` value (case-sensitive, as in Git); other modes are `None`.
    pub fn from_cli(spec: &[u8]) -> Option<Self> {
        Some(match spec {
            b"default" => Self::Normal,
            b"short" => Self::Short,
            b"iso" | b"iso8601" => Self::Iso,
            b"iso-strict" | b"iso8601-strict" => Self::IsoStrict,
            b"rfc" | b"rfc2822" => Self::Rfc2822,
            b"unix" => Self::Unix,
            b"raw" => Self::Raw,
            _ => return None,
        })
    }
}

/// Appends a strict ident `<unix_ts> <[+-]HHMM>` timestamp the way Git's C-locale `show_date` does.
/// Every mode prints a `-0000` offset as `+0000` (`Z` in strict ISO). `None` outside 1970..=9999.
fn push_git_date(out: &mut Vec<u8>, ts: &[u8], tz: &[u8], mode: CommitDateMode) -> Option<()> {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let sign_ch = if tz[0] == b'-' && tz != b"-0000" { '-' } else { '+' };
    match mode {
        CommitDateMode::Unix => {
            out.extend_from_slice(ts);
            return Some(());
        }
        CommitDateMode::Raw => {
            out.extend_from_slice(ts);
            out.extend_from_slice(&[b' ', sign_ch as u8]);
            out.extend_from_slice(&tz[1..]);
            return Some(());
        }
        _ => {}
    }
    let ts_secs: i64 = std::str::from_utf8(ts).ok()?.parse().ok()?;
    let sign: i64 = if tz[0] == b'-' { -1 } else { 1 };
    let tz_hh = i64::from((tz[1] - b'0') * 10 + (tz[2] - b'0'));
    let tz_mm = i64::from((tz[3] - b'0') * 10 + (tz[4] - b'0'));
    if tz_hh > 23 || tz_mm > 59 {
        return None;
    }
    let tz_offset_secs = sign * (tz_hh * 3600 + tz_mm * 60);
    let local_secs = ts_secs.checked_add(tz_offset_secs)?;
    // 1970-01-01T00:00:00 ..= 9999-12-31T23:59:59
    if !(0..=253_402_300_799).contains(&local_secs) {
        return None;
    }
    let days = local_secs / 86_400;
    let rem = local_secs % 86_400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    // Howard Hinnant's `civil_from_days` algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    // 1970-01-01 was a Thursday.
    let wday = WEEKDAYS[((days + 4) % 7) as usize];
    let mon = MONTHS[(month - 1) as usize];
    match mode {
        CommitDateMode::Normal if tz == b"-0001" => return None,
        CommitDateMode::Normal => write!(
            out,
            "{wday} {mon} {day} {hour:02}:{min:02}:{sec:02} {year} {sign_ch}{tz_hh:02}{tz_mm:02}"
        ),
        CommitDateMode::Rfc2822 => write!(
            out,
            "{wday}, {day} {mon} {year} {hour:02}:{min:02}:{sec:02} {sign_ch}{tz_hh:02}{tz_mm:02}"
        ),
        CommitDateMode::Iso => write!(
            out,
            "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} {sign_ch}{tz_hh:02}{tz_mm:02}"
        ),
        CommitDateMode::IsoStrict if tz_offset_secs == 0 => {
            write!(out, "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
        }
        CommitDateMode::IsoStrict => write!(
            out,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}{sign_ch}{tz_hh:02}:{tz_mm:02}"
        ),
        CommitDateMode::Short => write!(out, "{year:04}-{month:02}-{day:02}"),
        CommitDateMode::Unix | CommitDateMode::Raw => return None,
    }
    .ok()
}

fn parse_commit_msg_parts(msg: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if msg.contains(&b'\r') || msg.starts_with(b"\n") {
        return None;
    }
    if msg.is_empty() {
        return Some((b"", b"", b""));
    }
    if !msg.ends_with(b"\n") {
        return None;
    }
    let nl0 = msg.iter().position(|&b| b == b'\n')?;
    let s = &msg[..nl0];
    if s.ends_with(b" ") || s.ends_with(b"\t") {
        return None;
    }
    if nl0 + 1 == msg.len() {
        Some((s, b"", msg))
    } else if msg.get(nl0 + 1) == Some(&b'\n') && msg.get(nl0 + 2) != Some(&b'\n') {
        let body = &msg[nl0 + 2..];
        if body
            .split(|&b| b == b'\n')
            .next()
            .is_some_and(|l| !l.is_empty() && l.trim_ascii().is_empty())
        {
            return None;
        }
        Some((s, body, msg))
    } else {
        None
    }
}

#[inline]
fn parse_lower_hex40(s: &[u8]) -> Option<[u8; 40]> {
    (s.len() == 40 && s.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        .then(|| s.try_into().ok())?
}

/// Renders one commit through a `--format` pattern, or `None` when stock Git must do it. `date_mode`
/// is the style of `%ad`/`%cd`; `None` defers on those two placeholders only.
#[allow(clippy::too_many_arguments)]
pub fn format_raw_commit_pretty(
    odb: &GitOdb,
    commit_oid: &Oid20,
    raw: &[u8],
    pattern: &[u8],
    use_terminator: bool,
    allow_parents: bool,
    allow_ident_names: bool,
    abbrev_min: Option<usize>,
    date_mode: Option<CommitDateMode>,
) -> Option<Vec<u8>> {
    if pattern.is_empty() {
        return Some(Vec::new());
    }
    if raw.contains(&0) || std::str::from_utf8(raw).is_err() {
        return None;
    }
    let sep = raw.windows(2).position(|w| w == b"\n\n")?;
    let (hdr, msg) = (&raw[..sep], &raw[sep + 2..]);

    let mut tree_hex: Option<[u8; 40]> = None;
    let mut parents_hex: Vec<[u8; 40]> = Vec::new();
    let (mut author_parts, mut committer_parts) = (None, None);
    let (mut in_skip_multiline, mut encoding) = (false, None::<&[u8]>);
    for line in hdr.split(|&b| b == b'\n') {
        if in_skip_multiline {
            if line.starts_with(b" ") {
                continue;
            }
            in_skip_multiline = false;
        }
        if let Some(t) = line.strip_prefix(b"tree ") {
            if tree_hex.is_some() {
                return None;
            }
            tree_hex = Some(parse_lower_hex40(t)?);
        } else if let Some(p) = line.strip_prefix(b"parent ") {
            parents_hex.push(parse_lower_hex40(p)?);
        } else if let Some(a) = line.strip_prefix(b"author ") {
            if author_parts.is_some() {
                return None;
            }
            author_parts = Some(split_strict_ident(a)?);
        } else if let Some(c) = line.strip_prefix(b"committer ") {
            if committer_parts.is_some() {
                return None;
            }
            committer_parts = Some(split_strict_ident(c)?);
        } else if let Some(enc) = line.strip_prefix(b"encoding ") {
            if !enc.trim_ascii().eq_ignore_ascii_case(b"utf-8") || encoding.replace(enc).is_some() {
                return None;
            }
        } else if line.starts_with(b"gpgsig ")
            || line.starts_with(b"gpgsig-sha256 ")
            || line.starts_with(b"mergetag ")
        {
            in_skip_multiline = true;
        } else {
            return None;
        }
    }
    let tree_hex = tree_hex?;
    let (an, ae, at, atz) = author_parts?;
    let (cn, ce, ct, ctz) = committer_parts?;
    let mut msg_parts: Option<(&[u8], &[u8], &[u8])> = None;

    let mut out = Vec::with_capacity(pattern.len().saturating_add(64));
    let mut i = 0usize;
    while i < pattern.len() {
        if pattern[i] != b'%' {
            out.push(pattern[i]);
            i += 1;
            continue;
        }
        match *pattern.get(i + 1)? {
            b'%' => out.push(b'%'),
            b'n' => out.push(b'\n'),
            b'H' => out.extend_from_slice(&format_hex_oid(commit_oid)),
            b'h' => out.extend_from_slice(odb.abbreviate_oid(commit_oid, abbrev_min)?.as_bytes()),
            b'T' => out.extend_from_slice(&tree_hex),
            b't' => {
                let toid = parse_hex_oid(&tree_hex)?;
                out.extend_from_slice(odb.abbreviate_oid(&toid, abbrev_min)?.as_bytes());
            }
            b'e' => out.extend_from_slice(encoding.unwrap_or_default()),
            b'P' => {
                if !allow_parents {
                    return None;
                }
                for (pi, ph) in parents_hex.iter().enumerate() {
                    if pi > 0 {
                        out.push(b' ');
                    }
                    out.extend_from_slice(ph);
                }
            }
            b'p' => {
                if !allow_parents {
                    return None;
                }
                for (pi, ph) in parents_hex.iter().enumerate() {
                    if pi > 0 {
                        out.push(b' ');
                    }
                    let poid = parse_hex_oid(ph)?;
                    out.extend_from_slice(odb.abbreviate_oid(&poid, abbrev_min)?.as_bytes());
                }
            }
            code @ (b's' | b'b' | b'B') => {
                let (s, b, rb) = match msg_parts {
                    Some(p) => p,
                    None => *msg_parts.insert(parse_commit_msg_parts(msg)?),
                };
                out.extend_from_slice(match code {
                    b's' => s,
                    b'b' => b,
                    _ => rb,
                });
            }
            who @ (b'a' | b'c') => {
                let (n, e, t, tz) = if who == b'a' { (an, ae, at, atz) } else { (cn, ce, ct, ctz) };
                let mode = match *pattern.get(i + 2)? {
                    b'n' | b'e' if !allow_ident_names => return None,
                    field @ (b'n' | b'e') => {
                        out.extend_from_slice(if field == b'n' { n } else { e });
                        i += 3;
                        continue;
                    }
                    b'd' => date_mode?,
                    b'D' => CommitDateMode::Rfc2822,
                    b's' => CommitDateMode::Short,
                    b'i' => CommitDateMode::Iso,
                    b'I' => CommitDateMode::IsoStrict,
                    b't' => CommitDateMode::Unix,
                    _ => return None,
                };
                push_git_date(&mut out, t, tz, mode)?;
                i += 3;
                continue;
            }
            b'x' => {
                let (h1, h2) = (*pattern.get(i + 2)?, *pattern.get(i + 3)?);
                out.push((hex_val(h1)? << 4) | hex_val(h2)?);
                i += 4;
                continue;
            }
            _ => return None,
        }
        i += 2;
    }
    if use_terminator {
        out.push(b'\n');
    }
    Some(out)
}

impl GitOdb {
    /// Computes Git's default auto-abbreviation length from packed + midx object count:
    /// `max(7, ceil(bit_len(count) / 2))` (matching Git `object-name.c:find_unique_abbrev_r`).
    pub fn default_abbrev_len(&self) -> usize {
        let count: u64 = self
            .midxes
            .iter()
            .map(|m| m.num_objects as u64)
            .fold(0u64, u64::saturating_add)
            .saturating_add(
                self.fallback_packs
                    .iter()
                    .map(|&i| self.packs[i].num_objects as u64)
                    .fold(0u64, u64::saturating_add),
            );
        if count == 0 {
            return 7;
        }
        let bit_len = (64 - count.leading_zeros()) as usize;
        bit_len.div_ceil(2).clamp(7, 40)
    }

    /// Returns the shortest unique lowercase hex prefix of `oid` of length `>= start`
    /// (using Git's auto-abbrev formula when `min_len` is `None`, or clamped `4..=40` when `Some`).
    pub fn abbreviate_oid(&self, oid: &Oid20, min_len: Option<usize>) -> Option<String> {
        let start = match min_len {
            Some(n) => n.clamp(4, 40),
            None => self.default_abbrev_len(),
        };
        let hex = format_hex_oid(oid);
        let len = if start >= 40 {
            self.object_exists_fast(oid).then_some(40)?
        } else {
            self.min_unique_abbrev_len(oid, start)?
        };
        Some(unsafe { std::str::from_utf8_unchecked(&hex[..len]) }.to_string())
    }
    pub fn read_commit(&self, oid: &Oid20) -> Option<ParsedCommit> {
        let meta = self.read_commit_meta_only(oid)?;
        Some(ParsedCommit { tree: meta.tree, first_parent: meta.p0 })
    }

    /// Resolves only the root `tree` OID of `oid` in ~40ns via `commit-graph` `CDAT` when covered,
    /// falling back to commit object inflation otherwise.
    pub fn read_tree_oid_fast(&self, oid: &Oid20) -> Option<Oid20> {
        for cg in &self.commit_graphs {
            if let Some((meta, _)) = cg.lookup_full(oid) {
                return Some(meta.tree);
            }
        }
        Some(self.read_commit(oid)?.tree)
    }

    /// Peels annotated tag objects (packed or loose) up to 64 hops and extracts the root `tree` OID.
    pub fn peel_to_tree_oid(&self, start_oid: &Oid20) -> Option<Oid20> {
        let (mut cur, mut tag_hops, mut declared) = (*start_oid, 0usize, None);
        loop {
            for cg in &self.commit_graphs {
                if let Some((meta, _)) = cg.lookup_full(&cur) {
                    return declared.is_none_or(|k| k == ObjKind::Commit).then_some(meta.tree);
                }
            }
            let (kind, buf) = self.read_object(&cur)?;
            if declared.is_some_and(|k| k != kind) {
                return None;
            }
            match kind {
                ObjKind::Commit => return Some(parse_commit_full(&buf)?.tree),
                ObjKind::Tree => return Some(cur),
                ObjKind::Tag if tag_hops < 64 => {
                    tag_hops += 1;
                    let (next, next_kind) = parse_tag_target(&buf)?;
                    (cur, declared) = (next, Some(next_kind));
                }
                _ => return None,
            }
        }
    }

    /// Peels annotated tag objects (packed or loose) with a 64-hop exact cycle guard.
    pub fn peel_any_tag(&self, start_oid: &Oid20) -> Option<Oid20> {
        let (mut cur, mut declared) = (*start_oid, None);
        let mut seen: Vec<Oid20> = Vec::with_capacity(8);
        for _ in 0..64usize {
            for cg in &self.commit_graphs {
                if cg.lookup_full(&cur).is_some() {
                    return declared.is_none_or(|k| k == ObjKind::Commit).then_some(cur);
                }
            }
            let (kind, buf) = self.read_object(&cur)?;
            if declared.is_some_and(|k| k != kind) {
                return None;
            }
            if kind != ObjKind::Tag {
                return Some(cur);
            }
            if seen.contains(&cur) {
                return None;
            }
            seen.push(cur);
            let (next, next_kind) = parse_tag_target(&buf)?;
            (cur, declared) = (next, Some(next_kind));
        }
        None
    }

    /// Extracts `author`, `committer`, and commit message body (separated by NUL so 3-grams never
    /// bleed across fields) for `DOM_META_G3` indexing, flagging non-UTF-8 `encoding` headers.
    pub fn read_commit_meta_text(&self, oid: &Oid20) -> CommitMetaText {
        let buf = match self.read_object_bounded(oid, MAX_OBJECT_BYTES) {
            ReadObjOutcome::Data(ObjKind::Commit, b) => b,
            ReadObjOutcome::Data(_, _) | ReadObjOutcome::Missing => return CommitMetaText::Missing,
            ReadObjOutcome::Oversize => return CommitMetaText::Saturated,
        };
        if buf.len() > 256 * 1024 {
            return CommitMetaText::Saturated;
        }
        let mut out = Vec::with_capacity(buf.len());
        let (mut custom_encoding, mut pos) = (false, 0usize);
        while pos < buf.len() {
            let nl = buf[pos..].iter().position(|&c| c == b'\n').map_or(buf.len(), |d| pos + d);
            let line = &buf[pos..nl];
            pos = (nl + 1).min(buf.len());
            if line.is_empty() {
                break;
            }
            if line.starts_with(b" ") {
                continue;
            }
            if let Some(rest) =
                line.strip_prefix(b"author ").or_else(|| line.strip_prefix(b"committer "))
            {
                out.extend_from_slice(rest);
                out.push(0);
            } else if let Some(enc) = line.strip_prefix(b"encoding ") {
                let e = enc.trim_ascii();
                if !e.is_empty()
                    && !["utf-8", "utf8", "us-ascii", "ascii"]
                        .iter()
                        .any(|k| e.eq_ignore_ascii_case(k.as_bytes()))
                {
                    custom_encoding = true;
                }
            }
        }
        if pos < buf.len() {
            out.extend_from_slice(&buf[pos..]);
        }
        CommitMetaText::Ok { text: out, custom_encoding }
    }

    /// Resolves `(tree, all_parents)` from raw commit object headers (used for `>= 3`-parent octopus merges).
    pub fn read_all_parents_and_tree(&self, oid: &Oid20) -> Option<(Oid20, Vec<Oid20>)> {
        let is_shallow = self.is_shallow_boundary(oid);
        let (kind, buf) = self.read_object(oid)?;
        if kind != ObjKind::Commit {
            return None;
        }
        let (mut tree, mut parents) = (None, Vec::with_capacity(4));
        for line in buf.split(|&b| b == b'\n') {
            if line.is_empty() {
                break;
            }
            if let Some(hex) = line.strip_prefix(b"tree ") {
                tree = parse_hex_oid(hex);
            } else if !is_shallow && let Some(hex) = line.strip_prefix(b"parent ") {
                parents.push(parse_hex_oid(hex)?);
            }
        }
        Some((tree?, parents))
    }

    /// Resolves commit DAG parent + timestamp metadata without requiring tree objects to exist.
    pub fn read_commit_meta_only(&self, oid: &Oid20) -> Option<FullCommitMeta> {
        let is_shallow = self.is_shallow_boundary(oid);
        for cg in &self.commit_graphs {
            if let Some((mut meta, _)) = cg.lookup_full(oid) {
                if is_shallow {
                    (meta.p0, meta.p1, meta.extra_parents) = (None, None, false);
                }
                return Some(meta);
            }
        }
        let (kind, buf) = self.read_object(oid)?;
        let mut meta = (kind == ObjKind::Commit).then(|| parse_commit_full(&buf))??;
        if is_shallow {
            (meta.p0, meta.p1, meta.extra_parents) = (None, None, false);
        }
        Some(meta)
    }

    /// Resolves full parent & committer-timestamp metadata plus `first_parent_tree` in ~40ns via
    /// `commit-graph` when covered, falling back to ODB inflation for uncovered commits.
    pub fn read_commit_full(&self, oid: &Oid20) -> Option<(FullCommitMeta, Option<Oid20>)> {
        let is_shallow = self.is_shallow_boundary(oid);
        for cg in &self.commit_graphs {
            if let Some((mut meta, p0_t)) = cg.lookup_full(oid) {
                if is_shallow {
                    (meta.p0, meta.p1, meta.extra_parents) = (None, None, false);
                    return Some((meta, None));
                }
                return Some((meta, p0_t));
            }
        }
        let (kind, buf) = self.read_object(oid)?;
        let mut meta = (kind == ObjKind::Commit).then(|| parse_commit_full(&buf))??;
        if is_shallow {
            (meta.p0, meta.p1, meta.extra_parents) = (None, None, false);
            return Some((meta, None));
        }
        let p0_tree = match meta.p0 {
            Some(p0) => Some(self.read_commit(&p0)?.tree),
            None => None,
        };
        Some((meta, p0_tree))
    }
}

pub fn peel_loose_tag_oid(common_git_dir: &Path, start_oid: &Oid20) -> Oid20 {
    peel_tag_oid_with_odb(common_git_dir, start_oid, &mut None)
}

/// Best-effort tag peeling. A tag whose `type` header contradicts its target is returned unpeeled,
/// so callers' own commit lookups fail and defer to stock `git`'s error.
pub fn peel_tag_oid_with_odb(
    common_git_dir: &Path,
    start_oid: &Oid20,
    odb_slot: &mut Option<Option<GitOdb>>,
) -> Oid20 {
    let (mut cur, mut declared) = (*start_oid, None);
    let obj_root = common_git_dir.join("objects");
    for _ in 0..8 {
        let Ok(mut f) = crate::sys::open_nonblocking_ro(&loose_obj_path(&obj_root, &cur)) else {
            let odb_opt = odb_slot.get_or_insert_with(|| GitOdb::open_fast(common_git_dir));
            if let Some(odb) = odb_opt.as_ref() {
                if let Some(want) = declared
                    && odb.read_object_header_info(&cur).is_some_and(|(k, _)| k != want)
                {
                    return *start_oid;
                }
                if let Some(peeled) = odb.peel_any_tag(&cur) {
                    return peeled;
                }
            }
            break;
        };
        let mut raw = [0u8; 512];
        let Some(n_in) = read_up_to(&mut f, &mut raw).filter(|&n| n > 0) else { break };
        let mut buf = [0u8; 128];
        let got = TLS_CACHE.with(|c| {
            let mut tc = c.borrow_mut();
            tc.decomp.reset(true);
            let _ = tc.decomp.decompress(&raw[..n_in], &mut buf, FlushDecompress::None);
            (tc.decomp.total_out() as usize).min(buf.len())
        });
        let Some(nul) = buf[..got].iter().position(|&b| b == 0) else { break };
        let kind = super::parse_loose_header_nul(&buf[..nul]).map(|(k, _)| k);
        if declared.is_some() && kind.is_some() && kind != declared {
            return *start_oid;
        }
        if kind != Some(ObjKind::Tag) {
            break;
        }
        let Some((next_oid, next_kind)) = parse_tag_target(&buf[nul + 1..got]) else { break };
        (cur, declared) = (next_oid, Some(next_kind));
    }
    cur
}

fn parse_commit_full(buf: &[u8]) -> Option<FullCommitMeta> {
    let (mut tree, mut p0, mut p1, mut parents, mut commit_time) = (None, None, None, 0usize, 0u64);
    for line in buf.split(|&b| b == b'\n') {
        if line.is_empty() {
            break;
        }
        if let Some(hex) = line.strip_prefix(b"tree ") {
            tree = parse_hex_oid(hex);
        } else if let Some(hex) = line.strip_prefix(b"parent ")
            && let Some(p) = parse_hex_oid(hex)
        {
            if parents == 0 {
                p0 = Some(p);
            } else if parents == 1 {
                p1 = Some(p);
            }
            parents += 1;
        } else if let Some(rest) = line.strip_prefix(b"committer ")
            && let Some(gt) = rest.iter().rposition(|&b| b == b'>')
        {
            let ts_part = rest[gt + 1..].trim_ascii().split(|&b| b == b' ').next().unwrap_or(b"");
            commit_time = parse_git_timestamp_strtoumax(ts_part);
        }
    }
    Some(FullCommitMeta { tree: tree?, p0, p1, extra_parents: parents > 2, commit_time })
}

/// Matches Git's `parse_timestamp` (`strtoumax` base-10): unsigned saturation to `u64::MAX` on
/// overflow, and two's-complement wrapping negation (`0u64.wrapping_sub(mag)`) on leading `'-'`.
fn parse_git_timestamp_strtoumax(ts_part: &[u8]) -> u64 {
    let s = ts_part.trim_ascii();
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        Some(_) => (false, s),
        None => return 0,
    };
    let (mut acc, mut any, mut overflow) = (0u64, false, false);
    for &b in digits.iter().take_while(|b| b.is_ascii_digit()) {
        any = true;
        match acc.checked_mul(10).and_then(|v| v.checked_add((b - b'0') as u64)) {
            Some(v) => acc = v,
            None => overflow = true,
        }
    }
    if !any {
        0
    } else if overflow {
        u64::MAX
    } else if neg {
        0u64.wrapping_sub(acc)
    } else {
        acc
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expected strings were printed by stock Git 2.56.
    #[test]
    fn git_dates_match_stock_output() {
        use CommitDateMode::*;
        let render = |ts: &str, tz: &str, mode| {
            let mut out = Vec::new();
            push_git_date(&mut out, ts.as_bytes(), tz.as_bytes(), mode)
                .map(|()| String::from_utf8(out).unwrap())
        };
        for (ts, tz, mode, want) in [
            ("1112911993", "+0200", Normal, "Fri Apr 8 00:13:13 2005 +0200"),
            ("1112911993", "+0200", Rfc2822, "Fri, 8 Apr 2005 00:13:13 +0200"),
            ("1112911993", "+0200", Short, "2005-04-08"),
            ("1112911993", "+0200", Raw, "1112911993 +0200"),
            ("1112911993", "-0000", Normal, "Thu Apr 7 22:13:13 2005 +0000"),
            ("1112911993", "-0000", Raw, "1112911993 +0000"),
            ("1112911993", "-0000", IsoStrict, "2005-04-07T22:13:13Z"),
            ("1113811993", "-0330", Normal, "Mon Apr 18 04:43:13 2005 -0330"),
            ("1113811993", "-0330", IsoStrict, "2005-04-18T04:43:13-03:30"),
            ("86400", "-0030", Iso, "1970-01-01 23:30:00 -0030"),
            ("0", "+0000", Rfc2822, "Thu, 1 Jan 1970 00:00:00 +0000"),
            ("0", "-0500", Raw, "0 -0500"),
            ("253402300799", "+0000", Normal, "Fri Dec 31 23:59:59 9999 +0000"),
        ] {
            assert_eq!(render(ts, tz, mode).as_deref(), Some(want), "{ts} {tz} {mode:?}");
        }
        assert_eq!(render("0", "-0500", Short), None);
        assert_eq!(render("253402300800", "+0000", Short), None);
    }
}
