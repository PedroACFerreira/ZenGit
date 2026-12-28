//! Soundness-first POSIX ERE/BRE syntax and state-budget validator (`libc::regcomp` on Unix,
//! pure-Rust conservative ASCII POSIX validator on Windows) for zero-hit and pre-filter gates.

fn skip_posix_bracket_expr(pat: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if pat.get(i) == Some(&b'^') {
        i += 1;
    }
    let mut saw_any = false;
    if pat.get(i) == Some(&b']') {
        saw_any = true;
        i += 1;
    }
    while i < pat.len() {
        let b = pat[i];
        if b == b']' {
            return saw_any.then_some(i + 1);
        }
        if b == b'['
            && let Some(&kind @ (b':' | b'.' | b'=')) = pat.get(i + 1)
        {
            let close = [kind, b']'];
            let rem = &pat[i + 2..];
            let end = rem.windows(2).position(|w| w == close)?;
            if rem[..end].contains(&b']') {
                return None;
            }
            saw_any = true;
            i += 2 + end + 2;
            continue;
        }
        saw_any = true;
        i += 1;
    }
    None
}

fn parse_brace_upper_bound(rest: &[u8], bre: bool) -> Option<(u64, usize)> {
    let take_digits = |s: &[u8]| -> Option<(u64, usize)> {
        let len = s.iter().take_while(|b| b.is_ascii_digit()).count();
        if len == 0 {
            return None;
        }
        if len > 4 {
            return Some((u64::MAX, len));
        }
        let v: u64 = std::str::from_utf8(&s[..len]).ok()?.parse().ok()?;
        Some((v, len))
    };
    let close_len = |s: &[u8]| -> Option<usize> {
        if bre {
            s.starts_with(b"\\}").then_some(2)
        } else {
            s.starts_with(b"}").then_some(1)
        }
    };
    if let Some(after_comma) = rest.strip_prefix(b",") {
        let (n, n2) = take_digits(after_comma)?;
        let cl = close_len(&after_comma[n2..])?;
        return Some((n, 1 + n2 + cl));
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
    let cl = close_len(&after_comma[n2..])?;
    Some((m.max(n), n1 + 1 + n2 + cl))
}

fn regex_exceeds_brace_budget(pat: &[u8], extended: bool) -> bool {
    let cap: u64 = if pat.iter().any(|b| matches!(b, b'*' | b'+' | b'?' | b'{')) {
        1_024
    } else {
        16_384
    };
    let mut stack: Vec<u64> = Vec::new();
    let mut cur_states = 0u64;
    let mut last_atom_states = 1u64;
    let mut eps_ops = 0usize;
    let mut i = 0usize;
    while i < pat.len() {
        match pat[i] {
            b'[' => {
                let Some(next) = skip_posix_bracket_expr(pat, i + 1) else {
                    return true;
                };
                cur_states = cur_states.saturating_add(1);
                last_atom_states = 1;
                i = next;
            }
            b'\\' => {
                let Some(&esc) = pat.get(i + 1) else {
                    return true;
                };
                if !extended && esc == b'(' {
                    eps_ops += 1;
                    stack.push(cur_states);
                    cur_states = 0;
                    last_atom_states = 1;
                    i += 2;
                } else if !extended && esc == b')' {
                    eps_ops += 1;
                    let grp = cur_states.max(1);
                    cur_states = stack
                        .pop()
                        .unwrap_or(0)
                        .saturating_add(grp)
                        .saturating_add(1);
                    last_atom_states = grp;
                    i += 2;
                } else if !extended && esc == b'{' {
                    if let Some((ub, adv)) = parse_brace_upper_bound(&pat[i + 2..], true) {
                        if ub > 256 {
                            return true;
                        }
                        eps_ops += 1;
                        let added = last_atom_states.saturating_mul(ub.max(1));
                        cur_states = cur_states.saturating_add(added);
                        if cur_states > cap {
                            return true;
                        }
                        last_atom_states = added;
                        i += 2 + adv;
                    } else {
                        cur_states = cur_states.saturating_add(1);
                        last_atom_states = 1;
                        i += 2;
                    }
                } else if !extended && matches!(esc, b'+' | b'?') {
                    eps_ops += 1;
                    if esc == b'+' {
                        cur_states = cur_states.saturating_add(last_atom_states);
                        last_atom_states = last_atom_states.saturating_mul(2);
                    } else {
                        cur_states = cur_states.saturating_add(1);
                    }
                    i += 2;
                } else {
                    if (!extended && esc == b'|')
                        || matches!(esc, b'b' | b'B' | b'<' | b'>' | b'`' | b'\'')
                    {
                        eps_ops += 1;
                    }
                    cur_states = cur_states.saturating_add(1);
                    last_atom_states = 1;
                    i += 2;
                }
            }
            b'(' if extended => {
                eps_ops += 1;
                stack.push(cur_states);
                cur_states = 0;
                last_atom_states = 1;
                i += 1;
            }
            b')' if extended => {
                eps_ops += 1;
                let grp = cur_states.max(1);
                cur_states = stack
                    .pop()
                    .unwrap_or(0)
                    .saturating_add(grp)
                    .saturating_add(1);
                last_atom_states = grp;
                i += 1;
            }
            b'{' if extended => {
                if let Some((ub, adv)) = parse_brace_upper_bound(&pat[i + 1..], false) {
                    if ub > 256 {
                        return true;
                    }
                    eps_ops += 1;
                    let added = last_atom_states.saturating_mul(ub.max(1));
                    cur_states = cur_states.saturating_add(added);
                    if cur_states > cap {
                        return true;
                    }
                    last_atom_states = added;
                    i += 1 + adv;
                } else {
                    cur_states = cur_states.saturating_add(1);
                    last_atom_states = 1;
                    i += 1;
                }
            }
            b'+' if extended => {
                eps_ops += 1;
                cur_states = cur_states.saturating_add(last_atom_states);
                last_atom_states = last_atom_states.saturating_mul(2);
                i += 1;
            }
            b'*' | b'?' if extended => {
                eps_ops += 1;
                cur_states = cur_states.saturating_add(1);
                i += 1;
            }
            b'*' if !extended => {
                eps_ops += 1;
                cur_states = cur_states.saturating_add(1);
                i += 1;
            }
            b'^' | b'$' => {
                eps_ops += 1;
                cur_states = cur_states.saturating_add(1);
                last_atom_states = 1;
                i += 1;
            }
            b'|' if extended => {
                eps_ops += 1;
                cur_states = cur_states.saturating_add(1);
                last_atom_states = 1;
                i += 1;
            }
            _ => {
                cur_states = cur_states.saturating_add(1);
                last_atom_states = 1;
                i += 1;
            }
        }
        if cur_states > cap || eps_ops > 256 {
            return true;
        }
    }
    false
}

#[cfg(any(all(unix, not(target_env = "gnu")), test))]
fn non_gnu_regex_may_diverge(pat: &[u8], ere: bool, ignore_case: bool) -> bool {
    let starts_dup = |r: &[u8]| match r {
        [b'*', ..] => true,
        [b'+' | b'?' | b'{', ..] => ere,
        [b'\\', b'{' | b'+' | b'?', ..] => !ere,
        _ => false,
    };
    let mut i = 0usize;
    let mut at_expr_start = true;
    while i < pat.len() {
        if pat[i] == b'[' {
            let Some(next) = parse_ascii_bracket_expr(pat, i + 1, ignore_case) else {
                return true;
            };
            at_expr_start = false;
            i = next;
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
            let Some((_, adv)) = parse_brace_upper_bound(&pat[end..], !ere) else {
                return true;
            };
            let after_brace = end + adv;
            if starts_dup(&pat[after_brace..]) {
                return true;
            }
            at_expr_start = false;
            i = after_brace;
            continue;
        }
        let zero_width_or_bre_quant = match tok {
            [b'^'] | [b'$'] | [b'\\', b'b' | b'B' | b'<' | b'>' | b'`' | b'\''] => true,
            [b'*'] | [b'\\', b'+' | b'?'] => !ere,
            _ => false,
        };
        if zero_width_or_bre_quant && starts_dup(&pat[end..]) {
            return true;
        }
        at_expr_start = if ere {
            matches!(tok, [b'('] | [b'|'])
        } else {
            matches!(tok, [b'\\', b'(' | b'|'])
        };
        i = end;
    }
    false
}

#[cfg(unix)]
#[inline]
pub(crate) fn is_valid_posix_ere(pat: &[u8], ignore_case: bool) -> bool {
    is_valid_posix_regex(pat, true, ignore_case)
}

#[cfg(unix)]
pub(crate) fn is_valid_posix_regex(pat: &[u8], extended: bool, ignore_case: bool) -> bool {
    if pat.is_empty()
        || pat.len() > 8192
        || pat.contains(&0)
        || (!pat.is_ascii() && std::str::from_utf8(pat).is_err())
    {
        return false;
    }
    if pat.iter().filter(|&&b| b == b'(').count() > 64 || regex_exceeds_brace_budget(pat, extended)
    {
        return false;
    }
    #[cfg(not(target_env = "gnu"))]
    if non_gnu_regex_may_diverge(pat, extended, ignore_case) {
        return false;
    }
    let Ok(cstr) = std::ffi::CString::new(pat) else {
        return false;
    };
    unsafe {
        let mut preg: libc::regex_t = std::mem::zeroed();
        let flags = libc::REG_NOSUB
            | if extended { libc::REG_EXTENDED } else { 0 }
            | if ignore_case { libc::REG_ICASE } else { 0 };
        let rc = libc::regcomp(&mut preg, cstr.as_ptr(), flags);
        if rc == 0 {
            libc::regfree(&mut preg);
            true
        } else {
            false
        }
    }
}

#[cfg(any(not(unix), test))]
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
        if bre {
            s.starts_with(b"\\}").then_some(2)
        } else {
            s.starts_with(b"}").then_some(1)
        }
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
    if m > n {
        return None;
    }
    let cl = close_len(&after_comma[n2..])?;
    Some(n1 + 1 + n2 + cl)
}

#[cfg(any(not(unix), all(unix, not(target_env = "gnu")), test))]
fn parse_ascii_bracket_expr(pat: &[u8], start: usize, ignore_case: bool) -> Option<usize> {
    let mut i = start;
    if pat.get(i) == Some(&b'^') {
        i += 1;
    }
    let mut saw_any = false;
    let mut prev_single: Option<u8> = None;
    if pat.get(i) == Some(&b']') {
        saw_any = true;
        prev_single = Some(b']');
        i += 1;
    }
    while i < pat.len() {
        let b = pat[i];
        if !b.is_ascii() {
            return None;
        }
        if b == b']' {
            return saw_any.then_some(i + 1);
        }
        if b == b'\\' {
            return None;
        }
        if b == b'[' && matches!(pat.get(i + 1), Some(b':' | b'.' | b'=')) {
            if pat.get(i + 1) != Some(&b':') {
                return None;
            }
            let rem = &pat[i + 2..];
            let end = rem.windows(2).position(|w| w == b":]")?;
            let cls = &rem[..end];
            if !matches!(
                cls,
                b"alnum"
                    | b"alpha"
                    | b"blank"
                    | b"cntrl"
                    | b"digit"
                    | b"graph"
                    | b"lower"
                    | b"print"
                    | b"punct"
                    | b"space"
                    | b"upper"
                    | b"xdigit"
            ) {
                return None;
            }
            saw_any = true;
            prev_single = None;
            i += 2 + end + 2;
            continue;
        }
        if b == b'-' && pat.get(i + 1) != Some(&b']') {
            if !saw_any && pat.get(i + 1) != Some(&b'-') {
                saw_any = true;
                prev_single = None;
                i += 1;
                continue;
            }
            let lo = prev_single?;
            let &hi = pat.get(i + 1)?;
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
            saw_any = true;
            prev_single = None;
            i += 2;
            continue;
        }
        saw_any = true;
        prev_single = Some(b);
        i += 1;
    }
    None
}

/// Conservative pure-Rust ASCII POSIX ERE/BRE syntax validator for non-Unix targets (Windows),
/// enabling full `ZGITIDX1` regex acceleration (`log -G`, `log -S --pickaxe-regex`, `diff -G`, and
/// zero-hit fast exits) while delegating any non-ASCII or syntactically invalid/ambiguous pattern
/// straight to stock `git`.
#[cfg(any(not(unix), test))]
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
    let mut branch_nonempty = false;
    let mut can_quantify = false;
    let mut i = 0usize;
    while i < pat.len() {
        match pat[i] {
            b'[' => {
                let Some(next) = parse_ascii_bracket_expr(pat, i + 1, ignore_case) else {
                    return false;
                };
                branch_nonempty = true;
                can_quantify = true;
                i = next;
            }
            b'\\' => {
                let Some(&esc) = pat.get(i + 1) else {
                    return false;
                };
                if !extended {
                    match esc {
                        b'(' => {
                            if group_stack.len() >= 64 {
                                return false;
                            }
                            group_stack.push(branch_nonempty);
                            branch_nonempty = false;
                            can_quantify = false;
                            i += 2;
                        }
                        b')' => {
                            if !branch_nonempty || group_stack.pop().is_none() {
                                return false;
                            }
                            branch_nonempty = true;
                            can_quantify = true;
                            i += 2;
                        }
                        b'|' => {
                            if !branch_nonempty {
                                return false;
                            }
                            branch_nonempty = false;
                            can_quantify = false;
                            i += 2;
                        }
                        b'+' | b'?' => {
                            if !can_quantify {
                                return false;
                            }
                            can_quantify = false;
                            i += 2;
                        }
                        b'{' => {
                            if !can_quantify {
                                return false;
                            }
                            let Some(adv) = parse_ascii_brace_quantifier(&pat[i + 2..], true)
                            else {
                                return false;
                            };
                            can_quantify = false;
                            i += 2 + adv;
                        }
                        b'}' => return false,
                        b'b' | b'B' | b'<' | b'>' | b'`' | b'\'' => {
                            branch_nonempty = true;
                            can_quantify = false;
                            i += 2;
                        }
                        b'w' | b'W' => {
                            branch_nonempty = true;
                            can_quantify = true;
                            i += 2;
                        }
                        _ if !esc.is_ascii_alphanumeric() => {
                            branch_nonempty = true;
                            can_quantify = true;
                            i += 2;
                        }
                        _ => return false,
                    }
                } else {
                    match esc {
                        b'b' | b'B' | b'<' | b'>' | b'`' | b'\'' => {
                            branch_nonempty = true;
                            can_quantify = false;
                            i += 2;
                        }
                        b'w' | b'W' => {
                            branch_nonempty = true;
                            can_quantify = true;
                            i += 2;
                        }
                        _ if !esc.is_ascii_alphanumeric() => {
                            branch_nonempty = true;
                            can_quantify = true;
                            i += 2;
                        }
                        _ => return false,
                    }
                }
            }
            b'(' if extended => {
                if group_stack.len() >= 64 {
                    return false;
                }
                group_stack.push(branch_nonempty);
                branch_nonempty = false;
                can_quantify = false;
                i += 1;
            }
            b')' if extended => {
                if !branch_nonempty || group_stack.pop().is_none() {
                    return false;
                }
                branch_nonempty = true;
                can_quantify = true;
                i += 1;
            }
            b'|' if extended => {
                if !branch_nonempty {
                    return false;
                }
                branch_nonempty = false;
                can_quantify = false;
                i += 1;
            }
            b'*' => {
                if !can_quantify {
                    return false;
                }
                can_quantify = false;
                i += 1;
            }
            b'+' | b'?' if extended => {
                if !can_quantify {
                    return false;
                }
                can_quantify = false;
                i += 1;
            }
            b'{' if extended => {
                if !can_quantify {
                    return false;
                }
                let Some(adv) = parse_ascii_brace_quantifier(&pat[i + 1..], false) else {
                    return false;
                };
                can_quantify = false;
                i += 1 + adv;
            }
            b'}' if extended => return false,
            b'^' | b'$' => {
                branch_nonempty = true;
                can_quantify = false;
                i += 1;
            }
            _ => {
                branch_nonempty = true;
                can_quantify = true;
                i += 1;
            }
        }
    }
    group_stack.is_empty() && branch_nonempty
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn is_valid_posix_regex(pat: &[u8], extended: bool, ignore_case: bool) -> bool {
    validate_ascii_posix_regex_portable(pat, extended, ignore_case)
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn is_valid_posix_ere(pat: &[u8], ignore_case: bool) -> bool {
    validate_ascii_posix_regex_portable(pat, true, ignore_case)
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
        ];
        for &pat in must_accept_ere {
            assert!(
                validate_ascii_posix_regex_portable(pat, true, false),
                "expected portable ERE validator to accept {:?}",
                String::from_utf8_lossy(pat)
            );
            #[cfg(unix)]
            assert!(is_valid_posix_ere(pat, false));
        }

        let must_accept_bre: &[&[u8]] = &[
            b"tok_alpha_[0-9][0-9]*",
            b"^\\(fix\\)\\{1,2\\}: [a-z][a-z]*$",
            b"\\<word_boundary\\>",
            b"foo\\|bar\\+",
        ];
        for &pat in must_accept_bre {
            assert!(
                validate_ascii_posix_regex_portable(pat, false, false),
                "expected portable BRE validator to accept {:?}",
                String::from_utf8_lossy(pat)
            );
            #[cfg(unix)]
            assert!(is_valid_posix_regex(pat, false, false));
        }

        let long_pat = vec![b'a'; 8193];
        let must_reject_ere: &[&[u8]] = &[
            b"",
            long_pat.as_slice(),
            b"[unclosed",
            b"[]",
            b"[^]",
            b"[z-a]",
            b"[[:bogus:]]",
            b"*leading",
            b"+leading",
            b"?leading",
            b"a++",
            b"a+?",
            b"()",
            b"(|foo)",
            b"(foo|)",
            b"|foo",
            b"foo|",
            b"foo||bar",
            b"(unclosed",
            b"unopened)",
            b"trailing\\",
            b"a{5,2}",
            b"a{999}",
            b"((a{255}){255}){255}",
            b"a{1,2",
            b"a}",
            b"\\1",
            b"^*",
            b"$+",
            b"foo\\`*",
            b"foo\\'+",
            "café".as_bytes(),
        ];
        for &pat in must_reject_ere {
            assert!(
                !validate_ascii_posix_regex_portable(pat, true, false),
                "expected portable ERE validator to reject {:?}",
                String::from_utf8_lossy(pat)
            );
        }
        let must_reject_bre: &[&[u8]] = &[
            b"",
            long_pat.as_slice(),
            b"[unclosed",
            b"[]",
            b"[z-a]",
            b"*leading",
            b"\\+leading",
            b"\\?leading",
            b"\\|leading",
            b"trailing\\|",
            b"foo\\|\\|bar",
            b"foo\\+*",
            b"foo\\+\\{2\\}",
            b"foo\\`\\{2\\}",
            b"^\\{1\\}foo",
            b"foo\\{1\\}*",
            b"\\(\\(\\(a\\{255\\}\\)\\{255\\}\\)\\{255\\}\\)",
            b"\\(unclosed",
            b"\\(\\)",
            b"a\\{5,2\\}",
            b"trailing\\",
            b"\\1",
            "café".as_bytes(),
        ];
        for &pat in must_reject_bre {
            assert!(
                !validate_ascii_posix_regex_portable(pat, false, false),
                "expected portable BRE validator to reject {:?}",
                String::from_utf8_lossy(pat)
            );
        }
        for &(ere, pat) in &[
            (true, &b"zzz_never$*"[..]),
            (true, &b"zzz_never^*"[..]),
            (true, &b"zzz_never\\`*"[..]),
            (true, &b"zzz_never\\'+"[..]),
            (true, &b"zzz_never\\b*"[..]),
            (true, &b"zzz_never\\<+"[..]),
            (true, &b"zzz_never\\1"[..]),
            (true, &b"zzz_never[a-b-c]"[..]),
            (true, &b"zzz_never[[:alpha:]-z]"[..]),
            (true, &b"zzz_never[+-[:digit:]]"[..]),
            (true, &b"zzz_never[a-z--@]"[..]),
            (true, &b"zzz_never[[=a=]-z]"[..]),
            (true, &b"zzz_never[[:<:]]"[..]),
            (false, &b"zzz_never\\+*"[..]),
            (false, &b"zzz_never\\+\\{2\\}"[..]),
            (false, &b"zzz_never\\`\\{2\\}"[..]),
            (false, &b"^\\{1\\}zzz_never"[..]),
            (false, &b"zzz_never\\{1\\}*"[..]),
            (false, &b"zzz_never\\{1\\}\\{1\\}"[..]),
            (false, &b"zzz_never[a-b-c]"[..]),
        ] {
            assert!(
                non_gnu_regex_may_diverge(pat, ere, false),
                "expected non_gnu_regex_may_diverge({:?}, ere={ere}) to be true",
                String::from_utf8_lossy(pat)
            );
        }
        assert!(non_gnu_regex_may_diverge(b"zzz_never[_-z]", true, true));
        assert!(!non_gnu_regex_may_diverge(b"zzz_never[_-z]", true, false));
        assert!(!non_gnu_regex_may_diverge(b"zzz_never[$*]+", true, false));
        assert!(!non_gnu_regex_may_diverge(b"zzz_never\\s+", true, false));
        assert!(!non_gnu_regex_may_diverge(b"println[!]\\(", true, false));
        assert!(validate_ascii_posix_regex_portable(
            b"println[!]\\(",
            true,
            false
        ));
        assert!(non_gnu_regex_may_diverge(b"foo[!]^*bar[x]", true, false));
        assert!(non_gnu_regex_may_diverge(
            b"[!]zzz_never$*[0-9]",
            true,
            false
        ));
        assert!(non_gnu_regex_may_diverge(b"{foo}abc", true, false));
        assert!(non_gnu_regex_may_diverge(b"\\(a\\1\\)", false, false));
        assert!(non_gnu_regex_may_diverge(b"\\1\\(a\\)", false, false));
        assert!(regex_exceeds_brace_budget(b"((a{255}){255}){255}", true));
        assert!(regex_exceeds_brace_budget(
            b"[!]((a{255}){255}){255}[b]",
            true
        ));
        assert!(regex_exceeds_brace_budget(b"((a{,255}){,255}){,255}", true));
        assert!(regex_exceeds_brace_budget(b"a{,32767}", true));
        assert!(regex_exceeds_brace_budget(b"((a?){64}){250}", true));
        assert!(regex_exceeds_brace_budget(
            b"a++++++++++++++++++++++++",
            true
        ));
        let mut nested_plus = b"zzz_".to_vec();
        nested_plus.extend_from_slice(&b"(".repeat(8));
        nested_plus.extend_from_slice(&b"^".repeat(60));
        for _ in 0..8 {
            nested_plus.extend_from_slice(b")+");
        }
        assert!(regex_exceeds_brace_budget(&nested_plus, true));
        let mut many_anchors = b"zzz_".to_vec();
        many_anchors.extend_from_slice(&b"^".repeat(512));
        assert!(regex_exceeds_brace_budget(&many_anchors, true));
        let mut stacked_open = b"a".to_vec();
        for _ in 0..24 {
            stacked_open.extend_from_slice(b"{1,}");
        }
        assert!(regex_exceeds_brace_budget(&stacked_open, true));
        let mut many_q = b"a".to_vec();
        many_q.extend_from_slice(&b"?".repeat(300));
        assert!(regex_exceeds_brace_budget(&many_q, true));
        let mut many_star = b"a".to_vec();
        many_star.extend_from_slice(&b"*".repeat(300));
        assert!(regex_exceeds_brace_budget(&many_star, false));
        let mut many_bre_q = b"a".to_vec();
        for _ in 0..300 {
            many_bre_q.extend_from_slice(b"\\?");
        }
        assert!(regex_exceeds_brace_budget(&many_bre_q, false));
        let mut deep_parens = b"(".repeat(200);
        deep_parens.push(b'a');
        deep_parens.extend_from_slice(&b")".repeat(200));
        assert!(regex_exceeds_brace_budget(&deep_parens, true));
        assert!(!regex_exceeds_brace_budget(b"println[!]\\(", true));
        assert!(!regex_exceeds_brace_budget(b"a{,3}", true));
        assert!(!regex_exceeds_brace_budget(b"[a-z]{2,}", true));
        assert!(!regex_exceeds_brace_budget(b"a{255,}", true));
        assert!(!regex_exceeds_brace_budget(
            b"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            true
        ));
        #[cfg(unix)]
        for &pat in must_reject_ere.iter().chain(must_reject_bre.iter()) {
            for ext in [true, false] {
                for ic in [false, true] {
                    if validate_ascii_posix_regex_portable(pat, ext, ic) {
                        assert!(
                            is_valid_posix_regex(pat, ext, ic),
                            "soundness violation: portable accepted {:?} (ext={ext}, ic={ic}) but regcomp rejected!",
                            String::from_utf8_lossy(pat)
                        );
                    }
                }
            }
        }
    }
}
