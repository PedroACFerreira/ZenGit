//! Soundness-first POSIX ERE/BRE syntax and state-budget validator (`libc::regcomp` on Unix,
//! pure-Rust conservative ASCII POSIX validator on Windows) for zero-hit and pre-filter gates.

fn skip_posix_bracket_expr(pat: &[u8], start: usize) -> Option<usize> {
    let mut i = start + usize::from(pat.get(start) == Some(&b'^'));
    let mut saw_any = pat.get(i) == Some(&b']');
    i += usize::from(saw_any);
    while i < pat.len() {
        let b = pat[i];
        if b == b']' {
            return saw_any.then_some(i + 1);
        }
        if b == b'['
            && let Some(&kind @ (b':' | b'.' | b'=')) = pat.get(i + 1)
        {
            let rem = &pat[i + 2..];
            let end = rem.windows(2).position(|w| w == [kind, b']'])?;
            if rem[..end].contains(&b']') {
                return None;
            }
            saw_any = true;
            i += end + 4;
        } else {
            saw_any = true;
            i += 1;
        }
    }
    None
}

fn parse_brace_upper_bound(rest: &[u8], bre: bool) -> Option<(u64, usize)> {
    let take_digits = |s: &[u8]| -> Option<(u64, usize)> {
        let len = s.iter().take_while(|b| b.is_ascii_digit()).count();
        match len {
            0 => None,
            1..=4 => Some((std::str::from_utf8(&s[..len]).ok()?.parse().ok()?, len)),
            _ => Some((u64::MAX, len)),
        }
    };
    let close_len = |s: &[u8]| -> Option<usize> {
        if bre { s.starts_with(b"\\}").then_some(2) } else { s.starts_with(b"}").then_some(1) }
    };
    if let Some(after_comma) = rest.strip_prefix(b",") {
        let (n, n2) = take_digits(after_comma)?;
        return Some((n, 1 + n2 + close_len(&after_comma[n2..])?));
    }
    let (m, n1) = take_digits(rest)?;
    let after_m = &rest[n1..];
    if let Some(cl) = close_len(after_m) {
        return Some((m, n1 + cl));
    }
    let after_comma = after_m.strip_prefix(b",")?;
    if let Some(cl) = close_len(after_comma) {
        return Some((m.saturating_add(1), n1 + 1 + cl));
    }
    let (n, n2) = take_digits(after_comma)?;
    Some((m.max(n), n1 + 1 + n2 + close_len(&after_comma[n2..])?))
}

fn regex_exceeds_brace_budget(pat: &[u8], extended: bool) -> bool {
    let cap: u64 =
        if pat.iter().any(|b| matches!(b, b'*' | b'+' | b'?' | b'{')) { 1_024 } else { 16_384 };
    let mut stack: Vec<u64> = Vec::new();
    let (mut cur_states, mut last_atom_states, mut eps_ops, mut i) = (0u64, 1u64, 0usize, 0usize);
    while i < pat.len() {
        let b = pat[i];
        if b == b'[' {
            let Some(next) = skip_posix_bracket_expr(pat, i + 1) else { return true };
            (cur_states, last_atom_states, i) = (cur_states.saturating_add(1), 1, next);
        } else {
            let (op, mut step) = match b {
                b'*' => (b'?', 1),
                b'^' | b'$' => (b'^', 1),
                b'\\' => {
                    let Some(&esc) = pat.get(i + 1) else { return true };
                    let m = if !extended && matches!(esc, b'(' | b')' | b'{' | b'+' | b'?' | b'|') {
                        esc
                    } else if matches!(esc, b'b' | b'B' | b'<' | b'>' | b'`' | b'\'') {
                        b'^'
                    } else {
                        0
                    };
                    (m, 2)
                }
                _ if extended && matches!(b, b'(' | b')' | b'{' | b'+' | b'?' | b'|') => (b, 1),
                _ => (0, 1),
            };
            match op {
                b'(' => {
                    eps_ops += 1;
                    stack.push(cur_states);
                    (cur_states, last_atom_states) = (0, 1);
                }
                b')' => {
                    eps_ops += 1;
                    let grp = cur_states.max(1);
                    cur_states = stack.pop().unwrap_or(0).saturating_add(grp).saturating_add(1);
                    last_atom_states = grp;
                }
                b'{' => {
                    if let Some((ub, adv)) = parse_brace_upper_bound(&pat[i + step..], !extended) {
                        if ub > 256 {
                            return true;
                        }
                        eps_ops += 1;
                        let added = last_atom_states.saturating_mul(ub.max(1));
                        cur_states = cur_states.saturating_add(added);
                        last_atom_states = added;
                        step += adv;
                    } else {
                        (cur_states, last_atom_states) = (cur_states.saturating_add(1), 1);
                    }
                }
                b'+' => {
                    eps_ops += 1;
                    cur_states = cur_states.saturating_add(last_atom_states);
                    last_atom_states = last_atom_states.saturating_mul(2);
                }
                b'?' => {
                    eps_ops += 1;
                    cur_states = cur_states.saturating_add(1);
                }
                b'|' | b'^' => {
                    eps_ops += 1;
                    (cur_states, last_atom_states) = (cur_states.saturating_add(1), 1);
                }
                _ => (cur_states, last_atom_states) = (cur_states.saturating_add(1), 1),
            }
            i += step;
        }
        if cur_states > cap || eps_ops > 256 {
            return true;
        }
    }
    false
}

#[cfg(any(
    all(unix, not(any(target_env = "gnu", target_os = "solaris", target_os = "illumos"))),
    test
))]
fn non_gnu_regex_may_diverge(pat: &[u8], ere: bool, ignore_case: bool) -> bool {
    let starts_dup = |r: &[u8]| match r {
        [b'*', ..] => true,
        [b'+' | b'?' | b'{', ..] => ere,
        [b'\\', b'{' | b'+' | b'?', ..] => !ere,
        _ => false,
    };
    let (mut i, mut at_expr_start) = (0usize, true);
    while i < pat.len() {
        if pat[i] == b'[' {
            let Some(next) = parse_ascii_bracket_expr(pat, i + 1, ignore_case) else {
                return true;
            };
            (at_expr_start, i) = (false, next);
            continue;
        }
        let end = (i + if pat[i] == b'\\' { 2 } else { 1 }).min(pat.len());
        let tok = &pat[i..end];
        if matches!(tok, [b'\\', b'1'..=b'9']) {
            return true;
        }
        if (ere && tok == b"{") || (!ere && tok == b"\\{") {
            if at_expr_start || pat.get(end) == Some(&b',') {
                return true;
            }
            let Some((_, adv)) = parse_brace_upper_bound(&pat[end..], !ere) else { return true };
            if starts_dup(&pat[end + adv..]) {
                return true;
            }
            (at_expr_start, i) = (false, end + adv);
            continue;
        }
        let zw_or_bq = match tok {
            [b'^'] | [b'$'] | [b'\\', b'b' | b'B' | b'<' | b'>' | b'`' | b'\''] => true,
            [b'*'] | [b'\\', b'+' | b'?'] => !ere,
            _ => false,
        };
        if zw_or_bq && starts_dup(&pat[end..]) {
            return true;
        }
        at_expr_start =
            if ere { matches!(tok, [b'('] | [b'|']) } else { matches!(tok, [b'\\', b'(' | b'|']) };
        i = end;
    }
    false
}

#[inline]
pub(crate) fn is_valid_posix_ere(pat: &[u8], ignore_case: bool) -> bool {
    is_valid_posix_regex(pat, true, ignore_case)
}

#[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
pub(crate) fn is_valid_posix_regex(pat: &[u8], extended: bool, ignore_case: bool) -> bool {
    if pat.is_empty()
        || pat.len() > 8192
        || pat.contains(&0)
        || !pat.is_ascii()
        || pat.iter().filter(|&&b| b == b'(').count() > 64
        || regex_exceeds_brace_budget(pat, extended)
    {
        return false;
    }
    #[cfg(not(target_env = "gnu"))]
    if non_gnu_regex_may_diverge(pat, extended, ignore_case) {
        return false;
    }
    let Ok(cstr) = std::ffi::CString::new(pat) else { return false };
    unsafe {
        let mut preg: libc::regex_t = std::mem::zeroed();
        let flags = libc::REG_NOSUB
            | if extended { libc::REG_EXTENDED } else { 0 }
            | if ignore_case { libc::REG_ICASE } else { 0 };
        if libc::regcomp(&mut preg, cstr.as_ptr(), flags) == 0 {
            libc::regfree(&mut preg);
            true
        } else {
            false
        }
    }
}

#[cfg(any(not(unix), target_os = "solaris", target_os = "illumos", test))]
fn parse_ascii_brace_quantifier(rest: &[u8], bre: bool) -> Option<usize> {
    let parse_num = |s: &[u8]| -> Option<(u32, usize)> {
        let len = s.iter().take_while(|b| b.is_ascii_digit()).count();
        if len == 0 || len > 3 || (len > 1 && s[0] == b'0') {
            return None;
        }
        let v: u32 = std::str::from_utf8(&s[..len]).ok()?.parse().ok()?;
        (v <= 255).then_some((v, len))
    };
    let close_len = |s: &[u8]| -> Option<usize> {
        if bre { s.starts_with(b"\\}").then_some(2) } else { s.starts_with(b"}").then_some(1) }
    };
    let (m, n1) = parse_num(rest)?;
    let after_m = &rest[n1..];
    if let Some(cl) = close_len(after_m) {
        return Some(n1 + cl);
    }
    let after_comma = after_m.strip_prefix(b",")?;
    if let Some(cl) = close_len(after_comma) {
        return Some(n1 + 1 + cl);
    }
    let (n, n2) = parse_num(after_comma)?;
    (m <= n).then_some(n1 + 1 + n2 + close_len(&after_comma[n2..])?)
}

#[cfg(any(not(unix), all(unix, not(target_env = "gnu")), test))]
fn parse_ascii_bracket_expr(pat: &[u8], start: usize, ignore_case: bool) -> Option<usize> {
    const POSIX_CLASSES: &[&[u8]] = &[
        b"alnum", b"alpha", b"blank", b"cntrl", b"digit", b"graph", b"lower", b"print", b"punct",
        b"space", b"upper", b"xdigit",
    ];
    let mut i = start + usize::from(pat.get(start) == Some(&b'^'));
    let (mut saw_any, mut prev_single) = (false, None);
    if pat.get(i) == Some(&b']') {
        (saw_any, prev_single, i) = (true, Some(b']'), i + 1);
    }
    while i < pat.len() {
        let b = pat[i];
        if !b.is_ascii() || b == b'\\' {
            return None;
        }
        if b == b']' {
            return saw_any.then_some(i + 1);
        }
        if b == b'[' && matches!(pat.get(i + 1), Some(b':' | b'.' | b'=')) {
            if pat.get(i + 1) != Some(&b':') {
                return None;
            }
            let rem = &pat[i + 2..];
            let end = rem.windows(2).position(|w| w == b":]")?;
            if !POSIX_CLASSES.contains(&&rem[..end]) {
                return None;
            }
            (saw_any, prev_single, i) = (true, None, i + end + 4);
            continue;
        }
        if b == b'-' && pat.get(i + 1) != Some(&b']') {
            if !saw_any && pat.get(i + 1) != Some(&b'-') {
                (saw_any, prev_single, i) = (true, None, i + 1);
                continue;
            }
            let (lo, &hi) = (prev_single?, pat.get(i + 1)?);
            if !hi.is_ascii()
                || hi == b']'
                || hi == b'\\'
                || (hi == b'[' && matches!(pat.get(i + 2), Some(b':' | b'.' | b'=')))
                || lo > hi
            {
                return None;
            }
            if ignore_case
                && !((lo.is_ascii_lowercase() && hi.is_ascii_lowercase())
                    || (lo.is_ascii_uppercase() && hi.is_ascii_uppercase())
                    || (lo.is_ascii_digit() && hi.is_ascii_digit()))
            {
                return None;
            }
            (saw_any, prev_single, i) = (true, None, i + 2);
            continue;
        }
        (saw_any, prev_single, i) = (true, Some(b), i + 1);
    }
    None
}

/// Conservative pure-Rust ASCII POSIX ERE/BRE syntax validator for targets without `libc::regcomp`
/// (Windows, Solaris, illumos), delegating any non-ASCII or syntactically invalid/ambiguous pattern straight to stock `git`.
#[cfg(any(not(unix), target_os = "solaris", target_os = "illumos", test))]
fn validate_ascii_posix_regex_portable(pat: &[u8], extended: bool, ignore_case: bool) -> bool {
    if pat.is_empty()
        || pat.len() > 8192
        || pat.contains(&0)
        || !pat.is_ascii()
        || pat.iter().filter(|&&b| b == b'(').count() > 64
        || regex_exceeds_brace_budget(pat, extended)
    {
        return false;
    }
    let mut group_stack: Vec<bool> = Vec::new();
    let (mut branch_nonempty, mut can_quantify, mut i) = (false, false, 0usize);
    while i < pat.len() {
        let b = pat[i];
        if b == b'[' {
            let Some(next) = parse_ascii_bracket_expr(pat, i + 1, ignore_case) else {
                return false;
            };
            (branch_nonempty, can_quantify, i) = (true, true, next);
        } else if b == b'*' {
            if !can_quantify {
                return false;
            }
            (can_quantify, i) = (false, i + 1);
        } else if b == b'^' || b == b'$' {
            (branch_nonempty, can_quantify, i) = (true, false, i + 1);
        } else if (extended && matches!(b, b'(' | b')' | b'|' | b'+' | b'?' | b'{' | b'}'))
            || (!extended
                && b == b'\\'
                && matches!(pat.get(i + 1), Some(b'(' | b')' | b'|' | b'+' | b'?' | b'{' | b'}')))
        {
            let (op, mut step) = if extended { (b, 1) } else { (pat[i + 1], 2) };
            match op {
                b'(' if group_stack.len() < 64 => {
                    group_stack.push(branch_nonempty);
                    (branch_nonempty, can_quantify) = (false, false);
                }
                b')' if branch_nonempty && group_stack.pop().is_some() => {
                    (branch_nonempty, can_quantify) = (true, true);
                }
                b'|' if branch_nonempty => (branch_nonempty, can_quantify) = (false, false),
                b'+' | b'?' if can_quantify => can_quantify = false,
                b'{' if can_quantify => {
                    let Some(adv) = parse_ascii_brace_quantifier(&pat[i + step..], !extended)
                    else {
                        return false;
                    };
                    can_quantify = false;
                    step += adv;
                }
                _ => return false,
            }
            i += step;
        } else if b == b'\\' {
            let Some(&esc) = pat.get(i + 1) else { return false };
            let cq = match esc {
                b'b' | b'B' | b'<' | b'>' | b'`' | b'\'' => false,
                b'w' | b'W' => true,
                _ if !esc.is_ascii_alphanumeric() => true,
                _ => return false,
            };
            (branch_nonempty, can_quantify, i) = (true, cq, i + 2);
        } else {
            (branch_nonempty, can_quantify, i) = (true, true, i + 1);
        }
    }
    group_stack.is_empty() && branch_nonempty
}

#[cfg(any(not(unix), target_os = "solaris", target_os = "illumos"))]
#[inline]
pub(crate) fn is_valid_posix_regex(pat: &[u8], extended: bool, ignore_case: bool) -> bool {
    validate_ascii_posix_regex_portable(pat, extended, ignore_case)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_windows_posix_regex_validator_matches_regcomp_soundness() {
        let must_accept_ere: &[&[u8]] = &[
            b"alpha_xplat_[a-z]+",
            b"\\bsandbox_runner\\b",
            b"never_exists_[0-9]+_zz99",
            b"^(fn|pub fn) [A-Za-z_][A-Za-z0-9_]{2,32}\\(",
            b"[[:alnum:]_]+@[[:alpha:]]+\\.[a-z]{2,}",
            b"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            b"[-a-z0-9_]+",
            b"[]a-z]+",
            b"[$*]+",
            b"println[!]\\(",
        ];
        for &pat in must_accept_ere {
            assert!(validate_ascii_posix_regex_portable(pat, true, false), "{pat:?}");
            #[cfg(unix)]
            assert!(is_valid_posix_ere(pat, false));
        }

        for &pat in &[
            &b"tok_alpha_[0-9][0-9]*"[..],
            b"^\\(fix\\)\\{1,2\\}: [a-z][a-z]*$",
            b"\\<word_boundary\\>",
            b"foo\\|bar\\+",
        ] {
            assert!(validate_ascii_posix_regex_portable(pat, false, false), "{pat:?}");
            #[cfg(unix)]
            assert!(is_valid_posix_regex(pat, false, false));
        }

        let long_pat = vec![b'a'; 8193];
        let mut reject_ere: Vec<&[u8]> = vec![b"", long_pat.as_slice(), "café".as_bytes()];
        reject_ere.extend(
            b"[unclosed\n[]\n[^]\n[z-a]\n[[:bogus:]]\n*leading\n+leading\n?leading\na++\na+?\n()\n(|foo)\n(foo|)\n|foo\nfoo|\nfoo||bar\n(unclosed\nunopened)\ntrailing\\\na{5,2}\na{999}\n((a{255}){255}){255}\na{1,2\na}\n\\1\n^*\n$+\nfoo\\`*\nfoo\\'+"
                .split(|&b| b == b'\n'),
        );
        for &pat in &reject_ere {
            assert!(!validate_ascii_posix_regex_portable(pat, true, false), "{pat:?}");
        }

        let mut reject_bre: Vec<&[u8]> = vec![b"", long_pat.as_slice(), "café".as_bytes()];
        reject_bre.extend(
            b"[unclosed\n[]\n[z-a]\n*leading\n\\+leading\n\\?leading\n\\|leading\ntrailing\\|\nfoo\\|\\|bar\nfoo\\+*\nfoo\\+\\{2\\}\nfoo\\`\\{2\\}\n^\\{1\\}foo\nfoo\\{1\\}*\n\\(\\(\\(a\\{255\\}\\)\\{255\\}\\)\\{255\\}\\)\n\\(unclosed\n\\(\\)\na\\{5,2\\}\ntrailing\\\n\\1"
                .split(|&b| b == b'\n'),
        );
        for &pat in &reject_bre {
            assert!(!validate_ascii_posix_regex_portable(pat, false, false), "{pat:?}");
        }

        for pat in b"zzz_never$*\nzzz_never^*\nzzz_never\\`*\nzzz_never\\'+\nzzz_never\\b*\nzzz_never\\<+\nzzz_never\\1\nzzz_never[a-b-c]\nzzz_never[[:alpha:]-z]\nzzz_never[+-[:digit:]]\nzzz_never[a-z--@]\nzzz_never[[=a=]-z]\nzzz_never[[:<:]]\nfoo[!]^*bar[x]\n[!]zzz_never$*[0-9]\n{foo}abc"
            .split(|&b| b == b'\n')
        {
            assert!(non_gnu_regex_may_diverge(pat, true, false), "{pat:?}");
        }
        for pat in b"zzz_never\\+*\nzzz_never\\+\\{2\\}\nzzz_never\\`\\{2\\}\n^\\{1\\}zzz_never\nzzz_never\\{1\\}*\nzzz_never\\{1\\}\\{1\\}\nzzz_never[a-b-c]\n\\(a\\1\\)\n\\1\\(a\\)"
            .split(|&b| b == b'\n')
        {
            assert!(non_gnu_regex_may_diverge(pat, false, false), "{pat:?}");
        }
        assert!(non_gnu_regex_may_diverge(b"zzz_never[_-z]", true, true));
        for pat in
            b"zzz_never[_-z]\nzzz_never[$*]+\nzzz_never\\s+\nprintln[!]\\(".split(|&b| b == b'\n')
        {
            assert!(!non_gnu_regex_may_diverge(pat, true, false), "{pat:?}");
        }

        let nested_plus =
            [b"zzz_", &b"(".repeat(8)[..], &b"^".repeat(60)[..], &b")+".repeat(8)[..]].concat();
        let many_anchors = [b"zzz_", &b"^".repeat(512)[..]].concat();
        let stacked_open = [b"a", &b"{1,}".repeat(24)[..]].concat();
        let many_q = [b"a", &b"?".repeat(300)[..]].concat();
        let many_star = [b"a", &b"*".repeat(300)[..]].concat();
        let many_bre_q = [b"a", &b"\\?".repeat(300)[..]].concat();
        let deep_parens = [&b"(".repeat(200)[..], b"a", &b")".repeat(200)[..]].concat();
        for &(ext, pat) in &[
            (true, &b"((a{255}){255}){255}"[..]),
            (true, &b"[!]((a{255}){255}){255}[b]"[..]),
            (true, &b"((a{,255}){,255}){,255}"[..]),
            (true, &b"a{,32767}"[..]),
            (true, &b"((a?){64}){250}"[..]),
            (true, &b"a++++++++++++++++++++++++"[..]),
            (true, &nested_plus),
            (true, &many_anchors),
            (true, &stacked_open),
            (true, &many_q),
            (false, &many_star),
            (false, &many_bre_q),
            (true, &deep_parens),
        ] {
            assert!(regex_exceeds_brace_budget(pat, ext), "{pat:?}");
        }
        for pat in b"println[!]\\(\na{,3}\n[a-z]{2,}\na{255,}\n[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            .split(|&b| b == b'\n')
        {
            assert!(!regex_exceeds_brace_budget(pat, true), "{pat:?}");
        }

        #[cfg(unix)]
        for &pat in reject_ere.iter().chain(&reject_bre) {
            for ext in [true, false] {
                for ic in [false, true] {
                    if validate_ascii_posix_regex_portable(pat, ext, ic) {
                        assert!(is_valid_posix_regex(pat, ext, ic), "{pat:?}");
                    }
                }
            }
        }
    }
}
