//! Strict allowlist parser for `git` invocations and unified config facts.

use std::{ffi::OsString, io::IsTerminal as _, path::PathBuf};

use crate::needle::PickaxeKind;

#[derive(Clone, Debug, Default)]
pub struct ConfigFacts {
    pub passthrough_only: bool,
    pub index_off: bool,
    pub is_bare: bool,
    pub is_reftable: bool,
    pub precompose_unicode: Option<bool>,
    pub has_trace2: bool,
    pub has_textconv_driver: bool,
    pub has_astextplain_textconv: bool,
    pub config_merge_diff: bool,
    pub renames_copies: bool,
    pub worktree_config: bool,
    pub has_custom_worktree: bool,
    pub has_pager_subcmd_cfg: bool,
    pub has_unsafe_pretty: bool,
    pub has_format_pretty: bool,
    pub rename_limit: Option<Result<i64, ()>>,
    pub attributes_file: Option<PathBuf>,
    pub mailmap_file: Option<PathBuf>,
    pub grep_pattern_type: Option<u8>,
    pub grep_extended: bool,
    pub grep_icase: bool,
    pub submodule_recurse: bool,
    pub has_mailmap_cfg: bool,
    pub log_mailmap_off: bool,
    pub has_notes_cfg: bool,
    pub has_tag_sort: bool,
    pub has_branch_sort: bool,
    pub col_ui: bool,
    pub col_tag: Option<bool>,
    pub col_branch: Option<bool>,
    pub log_enc_non_utf8: Option<bool>,
    pub commit_enc_non_utf8: Option<bool>,
    pub custom_log_encoding: bool,
    pub log_show_signature: bool,
    pub color_always_mask: u8,
    pub color_set_mask: u8,
    pub repo_fmt_ver: Option<u8>,
    pub saw_v1_extension: bool,
    pub saw_include: bool,
    pub set_mask: u32,
    pub config_hash: u64,
}

pub const CFG_SET_BARE: u32 = 1 << 0;
const CFG_SET_RENAMES: u32 = 1 << 1;
const CFG_SET_GREP_EXT: u32 = 1 << 2;
const CFG_SET_GREP_ICASE: u32 = 1 << 3;
const CFG_SET_MAILMAP: u32 = 1 << 4;
const CFG_SET_TAG_SORT: u32 = 1 << 5;
const CFG_SET_COL_UI: u32 = 1 << 6;
const CFG_SET_LOG_ENC: u32 = 1 << 7;
const CFG_SET_COL_TAG: u32 = 1 << 8;
const CFG_SET_COL_BRANCH: u32 = 1 << 9;
const CFG_SET_SUBMOD_RECURSE: u32 = 1 << 10;
const CFG_SET_BRANCH_SORT: u32 = 1 << 11;
const CFG_SET_SHOW_SIG: u32 = 1 << 12;
const CFG_SET_COLOR_ALWAYS: u32 = 1 << 13;

#[inline]
pub fn mix_config_bytes(h: &mut u64, tag: &[u8], val: &[u8]) {
    let mut x = (*h).wrapping_add(0x9e37_79b9_7f4a_7c15);
    for &b in tag.iter().chain([&0xffu8]).chain(val.iter()) {
        x = (x ^ (b as u64)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    *h = x ^ (x >> 31);
}

#[inline]
fn parse_git_int_config(raw: &[u8]) -> Result<i64, ()> {
    let s = raw.trim_ascii();
    if s.is_empty() {
        return Err(());
    }
    let (digits, mult) = match s.last().copied().unwrap().to_ascii_lowercase() {
        b'k' => (&s[..s.len() - 1], 1024i64),
        b'm' => (&s[..s.len() - 1], 1024i64 * 1024),
        b'g' => (&s[..s.len() - 1], 1024i64 * 1024 * 1024),
        _ => (s, 1i64),
    };
    let (neg, digits) = if let Some(d) = digits.strip_prefix(b"-") {
        (true, d)
    } else {
        (false, digits.strip_prefix(b"+").unwrap_or(digits))
    };
    if digits.is_empty() {
        return Err(());
    }
    let u = if let Some(hex) = digits
        .strip_prefix(b"0x")
        .or_else(|| digits.strip_prefix(b"0X"))
    {
        if hex.is_empty() || !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err(());
        }
        std::str::from_utf8(hex)
            .ok()
            .and_then(|d| i64::from_str_radix(d, 16).ok())
    } else if digits.len() > 1 && digits[0] == b'0' {
        if !digits.iter().all(|&b| (b'0'..=b'7').contains(&b)) {
            return Err(());
        }
        std::str::from_utf8(digits)
            .ok()
            .and_then(|d| i64::from_str_radix(d, 8).ok())
    } else {
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(());
        }
        std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse::<i64>().ok())
    };
    let u = u.and_then(|n| n.checked_mul(mult)).ok_or(())?;
    Ok(if neg { -u } else { u })
}

#[inline]
fn parse_git_i32_config(raw: &[u8]) -> Result<i64, ()> {
    let n = parse_git_int_config(raw)?;
    i32::try_from(n).map(|v| v as i64).map_err(|_| ())
}

impl ConfigFacts {
    #[inline]
    pub fn color_always(&self) -> bool {
        self.color_always_mask != 0
    }
    pub fn effective_precompose_unicode(&self) -> bool {
        self.precompose_unicode.unwrap_or(cfg!(target_os = "macos"))
    }
    pub fn apply_entry(
        &mut self,
        section: &[u8],
        subsec: Option<&[u8]>,
        key: &[u8],
        val_raw: &[u8],
    ) {
        self.apply_entry_opt(section, subsec, key, Some(val_raw));
    }
    pub fn apply_entry_opt(
        &mut self,
        section: &[u8],
        subsec: Option<&[u8]>,
        key: &[u8],
        val_opt: Option<&[u8]>,
    ) {
        let has_subsec = subsec.is_some();
        let is_valueless = val_opt.is_none();
        let val_raw = val_opt.unwrap_or(b"true");
        mix_config_bytes(
            &mut self.config_hash,
            section,
            &[u8::from(has_subsec), u8::from(is_valueless)],
        );
        if let Some(sub) = subsec {
            mix_config_bytes(&mut self.config_hash, b"subsec", sub);
        }
        mix_config_bytes(&mut self.config_hash, key, val_raw);
        let mut val_stack = [0u8; 64];
        let val_heap: Vec<u8>;
        let val: &[u8] = if val_raw.len() <= val_stack.len() {
            for (d, &s) in val_stack.iter_mut().zip(val_raw.iter()) {
                *d = s.to_ascii_lowercase();
            }
            &val_stack[..val_raw.len()]
        } else {
            val_heap = val_raw.iter().map(u8::to_ascii_lowercase).collect();
            val_heap.as_slice()
        };
        if is_valueless {
            // `config_error_nonbool`: valueless INI / `-c` / `GIT_CONFIG_COUNT` keys fail with exit 128
            // in Git whenever the config key expects a string, path, color spec, or numeric value!
            let nonbool = matches!(
                (section, has_subsec, key),
                (
                    b"core",
                    false,
                    b"abbrev"
                        | b"editor"
                        | b"pager"
                        | b"askpass"
                        | b"excludesfile"
                        | b"attributesfile"
                        | b"hookspath"
                        | b"notesref"
                        | b"commentchar"
                        | b"commentstring"
                        | b"whitespace"
                        | b"worktree"
                        | b"checkstat"
                        | b"checkroundtripencoding"
                        | b"createobject"
                        | b"disambiguate"
                        | b"eol"
                        | b"sharedrepository"
                        | b"fsync"
                        | b"fsyncmethod"
                        | b"compression"
                        | b"loosecompression"
                        | b"packedgitlimit"
                        | b"packedgitwindowsize"
                        | b"bigfilethreshold"
                        | b"deltabasecachelimit"
                        | b"maxtreedepth"
                        | b"alternaterefscommand"
                        | b"alternaterefsprefixes"
                ) | (
                    b"diff",
                    false,
                    b"srcprefix"
                        | b"dstprefix"
                        | b"external"
                        | b"orderfile"
                        | b"algorithm"
                        | b"submodule"
                        | b"wserrorhighlight"
                        | b"colormovedws"
                        | b"dirstat"
                        | b"renamelimit"
                        | b"context"
                        | b"statgraphwidth"
                        | b"statnamewidth"
                        | b"interhunkcontext"
                        | b"ignoresubmodules"
                ) | (
                    b"diff",
                    true,
                    b"command" | b"textconv" | b"xfuncname" | b"wordregex"
                ) | (b"color", true, _)
                    | (b"column", _, _)
                    | (
                        b"user" | b"author" | b"committer",
                        false,
                        b"name" | b"email"
                    )
                    | (b"attr", false, b"tree")
                    | (b"push", false, b"default")
                    | (b"branch", false, b"autosetuprebase" | b"sort")
                    | (b"tag", false, b"sort")
                    | (b"grep", false, b"patterntype")
                    | (
                        b"log",
                        false,
                        b"date" | b"diffmerges" | b"excludedecoration" | b"initialdecorationset"
                    )
                    | (b"mailmap", false, b"file" | b"blob")
                    | (b"notes", false, b"displayref")
                    | (b"format", false, b"pretty")
                    | (b"pretty", _, _)
                    | (b"i18n", false, b"commitencoding" | b"logoutputencoding")
                    | (
                        b"commitgraph",
                        false,
                        b"generationversion" | b"changedpathsversion"
                    )
                    | (b"index", false, b"version")
                    | (b"pack", false, b"packsizelimit" | b"compression")
                    | (b"include" | b"includeif", _, b"path")
            );
            if nonbool {
                self.passthrough_only = true;
                return;
            }
        }
        match section {
            b"include" | b"includeif" => self.saw_include = true,
            b"trace2" if !val.is_empty() && !matches!(val, b"false" | b"0") => {
                self.has_trace2 = true
            }
            b"extensions" => {
                self.saw_v1_extension = true;
                if self.repo_fmt_ver == Some(0) {
                    self.passthrough_only = true;
                }
                match key {
                    b"objectformat" if val == b"sha1" => {}
                    b"refstorage" if val == b"files" => {}
                    b"refstorage" if val == b"reftable" => self.is_reftable = true,
                    b"worktreeconfig" => {
                        if !is_valid_git_bool(val) {
                            self.passthrough_only = true;
                        } else if is_truthy(val) {
                            self.worktree_config = true;
                        }
                    }
                    b"relativeworktrees" | b"preciousobjects" => {
                        if !is_valid_git_bool(val) {
                            self.passthrough_only = true;
                        }
                    }
                    b"noop" | b"noop-v1" => {}
                    _ => self.passthrough_only = true,
                }
            }
            b"remote"
                if (key == b"promisor" && is_truthy(val))
                    || (key == b"partialclonefilter" && !val.is_empty()) =>
            {
                self.passthrough_only = true;
            }
            b"core" if key == b"repositoryformatversion" => match val {
                b"0" => {
                    self.repo_fmt_ver = Some(0);
                    if self.saw_v1_extension {
                        self.passthrough_only = true;
                    }
                }
                b"1" => self.repo_fmt_ver = Some(1),
                _ => self.passthrough_only = true,
            },
            b"core" if !has_subsec && key == b"bare" => {
                if !is_valid_git_bool(val) {
                    self.passthrough_only = true;
                } else {
                    self.set_bare(is_truthy(val));
                }
            }
            b"core" if !has_subsec && key == b"precomposeunicode" => {
                if !is_valid_git_bool(val) {
                    self.passthrough_only = true;
                } else {
                    self.precompose_unicode = Some(is_truthy(val));
                }
            }
            b"core"
                if !has_subsec
                    && matches!(
                        key,
                        b"filemode"
                            | b"symlinks"
                            | b"ignorecase"
                            | b"trustctime"
                            | b"preferstat"
                            | b"prefersymlinkrefs"
                            | b"warnambiguousrefs"
                            | b"commitgraph"
                            | b"multipackindex"
                            | b"usereplacerefs"
                            | b"quotepath"
                            | b"sparsecheckout"
                            | b"sparsecheckoutcone"
                            | b"protectntfs"
                            | b"protecthfs"
                            | b"preloadindex"
                            | b"fscache"
                            | b"untrackedcache"
                            | b"splitindex"
                            | b"hidedotfiles"
                    ) =>
            {
                if !(key == b"hidedotfiles" && val == b"dotgitonly") && !is_valid_git_bool(val) {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"createobject" => {
                if !matches!(val_raw, b"link" | b"rename") {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"fsyncobjectfiles" => {
                self.passthrough_only = true;
            }
            b"core" if !has_subsec && key == b"fsyncmethod" => {
                if !matches!(val_raw, b"fsync" | b"writeout-only" | b"batch") {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"fsync" => {
                let ok = val_raw.split(|&c| c == b',').all(|part| {
                    let p = part.trim_ascii();
                    let p = p.strip_prefix(b"-").unwrap_or(p);
                    matches!(
                        p,
                        b"loose-object"
                            | b"pack"
                            | b"pack-metadata"
                            | b"commit-graph"
                            | b"index"
                            | b"objects"
                            | b"reference"
                            | b"derived-metadata"
                            | b"all"
                            | b"none"
                    )
                });
                if !ok {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"checkstat" => {
                if !matches!(val, b"default" | b"minimal") {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"safecrlf" => {
                if !is_valid_git_bool(val) && val != b"warn" {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"disambiguate" => {
                if !matches!(
                    val,
                    b"none" | b"commit" | b"committish" | b"tree" | b"treeish" | b"blob"
                ) {
                    self.passthrough_only = true;
                }
            }
            b"core"
                if !has_subsec
                    && matches!(
                        key,
                        b"packedgitlimit"
                            | b"packedgitwindowsize"
                            | b"bigfilethreshold"
                            | b"deltabasecachelimit"
                    ) =>
            {
                if !parse_git_int_config(val_raw).is_ok_and(|n| n >= 0) {
                    self.passthrough_only = true;
                }
            }
            b"feature"
                if !has_subsec
                    && matches!(key, b"experimental" | b"manyfiles")
                    && !is_valid_git_bool(val) =>
            {
                self.passthrough_only = true;
            }
            b"commitgraph" if !has_subsec => match key {
                b"generationversion" | b"changedpathsversion" => {
                    if !matches!(val_raw, b"1" | b"2") {
                        self.passthrough_only = true;
                    }
                }
                b"readchangedpaths" | b"writechangedpaths" if !is_valid_git_bool(val) => {
                    self.passthrough_only = true;
                }
                _ => {}
            },
            b"index" if !has_subsec && key == b"version" => {
                if !matches!(val, b"2" | b"3" | b"4") {
                    self.passthrough_only = true;
                }
            }
            b"user" if !has_subsec && key == b"useconfigonly" && !is_valid_git_bool(val) => {
                self.passthrough_only = true;
            }
            b"push" if !has_subsec && key == b"default" => {
                if !matches!(
                    val_raw,
                    b"nothing" | b"matching" | b"simple" | b"upstream" | b"tracking" | b"current"
                ) {
                    self.passthrough_only = true;
                }
            }
            b"branch" if !has_subsec && key == b"autosetupmerge" => {
                if !is_valid_git_bool(val) && !matches!(val_raw, b"always" | b"inherit" | b"simple")
                {
                    self.passthrough_only = true;
                }
            }
            b"branch" if !has_subsec && key == b"autosetuprebase" => {
                if !is_valid_git_bool(val)
                    && !matches!(val_raw, b"never" | b"local" | b"remote" | b"always")
                {
                    self.passthrough_only = true;
                }
            }
            b"pack" if !has_subsec && key == b"packsizelimit" => {
                if !parse_git_int_config(val_raw).is_ok_and(|n| n >= 0) {
                    self.passthrough_only = true;
                }
            }
            b"pack" if !has_subsec && key == b"compression" => {
                if !parse_git_i32_config(val_raw).is_ok_and(|n| (-1..=9).contains(&n)) {
                    self.passthrough_only = true;
                }
            }
            b"sparse"
                if !has_subsec
                    && key == b"expectfilesoutsideofpatterns"
                    && !is_valid_git_bool(val) =>
            {
                self.passthrough_only = true;
            }
            b"pager" if !has_subsec => {
                if key == b"color" {
                    if !is_valid_git_bool(val) {
                        self.passthrough_only = true;
                    }
                } else if !is_valid_git_bool(val) || is_truthy(val) {
                    self.has_pager_subcmd_cfg = true;
                }
            }
            b"advice" if !has_subsec && !is_valid_git_bool(val) => {
                self.passthrough_only = true;
            }
            b"submodule" if !has_subsec && key == b"recurse" => {
                if is_valid_git_bool(val) {
                    self.submodule_recurse = is_truthy(val);
                    self.set_mask |= CFG_SET_SUBMOD_RECURSE;
                } else {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"autocrlf" => {
                if !is_valid_git_bool(val) && val != b"input" {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"logallrefupdates" => {
                if !is_valid_git_bool(val) && val != b"always" {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && matches!(key, b"compression" | b"loosecompression") => {
                if !parse_git_i32_config(val_raw).is_ok_and(|n| (-1..=9).contains(&n)) {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && matches!(key, b"commentchar" | b"commentstring") => {
                if val_raw.is_empty()
                    || (key == b"commentchar" && val != b"auto" && val_raw.len() != 1)
                {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && matches!(key, b"excludesfile" | b"hookspath") => {
                if val_raw.starts_with(b"~") && val_raw != b"~" && !val_raw.starts_with(b"~/") {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"whitespace" => {
                let mut tab_in = false;
                let mut non_tab = false;
                for p in val
                    .split(|&c| c == b',')
                    .map(|s| s.trim_ascii())
                    .filter(|s| !s.is_empty())
                {
                    match p {
                        b"tab-in-indent" => tab_in = true,
                        b"-tab-in-indent" => tab_in = false,
                        b"indent-with-non-tab" => non_tab = true,
                        b"-indent-with-non-tab" => non_tab = false,
                        _ if p.starts_with(b"tabwidth=")
                            && !parse_git_i32_config(&p[9..])
                                .is_ok_and(|n| (1..=64).contains(&n)) =>
                        {
                            self.passthrough_only = true;
                        }
                        _ => {}
                    }
                }
                if tab_in && non_tab {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"abbrev" => {
                let ok = val == b"auto"
                    || matches!(val, b"false" | b"no" | b"off" | b"")
                    || parse_git_int_config(val_raw).is_ok_and(|n| (4..=40).contains(&n));
                if !ok {
                    self.passthrough_only = true;
                }
            }
            b"core" if !has_subsec && key == b"worktree" && !val.is_empty() => {
                self.has_custom_worktree = true;
            }
            b"core" if !has_subsec && key == b"notesref" && !val_raw.is_empty() => {
                self.has_notes_cfg = true;
            }
            b"core" if !has_subsec && key == b"maxtreedepth" => {
                self.passthrough_only = true;
            }
            b"core" if !has_subsec && key == b"attributesfile" => {
                if val_raw.is_empty() {
                    self.attributes_file = None;
                } else if val_raw.starts_with(b"~") && !val_raw.starts_with(b"~/") {
                    self.passthrough_only = true;
                } else if let Ok(s) = std::str::from_utf8(val_raw) {
                    let expanded = if let Some(rest) = s.strip_prefix("~/") {
                        crate::sys::user_home_dir()
                            .map(|h| h.join(rest))
                            .unwrap_or_else(|| PathBuf::from(s))
                    } else {
                        PathBuf::from(s)
                    };
                    self.attributes_file = Some(expanded);
                } else {
                    self.passthrough_only = true;
                }
            }
            b"color" if !has_subsec => {
                if key == b"pager" {
                    if !is_valid_git_bool(val) {
                        self.passthrough_only = true;
                    }
                } else if !is_valid_color_val(val) {
                    self.passthrough_only = true;
                } else {
                    let bit = match key {
                        b"ui" => 1u8,
                        b"diff" => 2u8,
                        b"showbranch" => 4u8,
                        _ => 0u8,
                    };
                    if bit != 0 {
                        if val == b"always" {
                            self.color_always_mask |= bit;
                        } else {
                            self.color_always_mask &= !bit;
                        }
                        self.color_set_mask |= bit;
                        self.set_mask |= CFG_SET_COLOR_ALWAYS;
                    }
                }
            }
            b"diff" if !has_subsec && key == b"color" => {
                if !is_valid_color_val(val) {
                    self.passthrough_only = true;
                } else {
                    if val == b"always" {
                        self.color_always_mask |= 2;
                    } else {
                        self.color_always_mask &= !2;
                    }
                    self.color_set_mask |= 2;
                    self.set_mask |= CFG_SET_COLOR_ALWAYS;
                }
            }
            b"color" if has_subsec => {
                if !is_valid_git_color_spec(val) {
                    self.passthrough_only = true;
                }
            }
            b"log" if key == b"follow" => {
                if !is_valid_git_bool(val) || is_truthy(val) {
                    self.passthrough_only = true;
                }
            }
            b"log" if key == b"diffmerges" => {
                if !matches!(
                    val_raw,
                    b"off"
                        | b"none"
                        | b"on"
                        | b"1"
                        | b"first-parent"
                        | b"separate"
                        | b"m"
                        | b"combined"
                        | b"c"
                        | b"dense-combined"
                        | b"cc"
                        | b"remerge"
                        | b"r"
                ) {
                    self.passthrough_only = true;
                } else if !matches!(val_raw, b"off" | b"none") {
                    self.config_merge_diff = true;
                }
            }
            b"log"
                if matches!(
                    key,
                    b"date"
                        | b"decorate"
                        | b"abbrevcommit"
                        | b"showsignature"
                        | b"mailmap"
                        | b"showroot"
                ) =>
            {
                if !has_subsec {
                    match key {
                        b"mailmap" => {
                            if is_valid_git_bool(val) {
                                self.log_mailmap_off = !is_truthy(val);
                                self.set_mask |= CFG_SET_MAILMAP;
                            } else {
                                self.passthrough_only = true;
                            }
                        }
                        b"showsignature" => {
                            if is_valid_git_bool(val) {
                                self.log_show_signature = is_truthy(val);
                                self.set_mask |= CFG_SET_SHOW_SIG;
                            } else {
                                self.passthrough_only = true;
                            }
                        }
                        b"abbrevcommit" | b"showroot" if !is_valid_git_bool(val) => {
                            self.passthrough_only = true;
                        }
                        b"decorate"
                            if !is_valid_git_bool(val)
                                && !matches!(val, b"short" | b"full" | b"auto" | b"no") =>
                        {
                            self.passthrough_only = true;
                        }
                        b"date"
                            if !matches!(
                                val_raw,
                                b"relative"
                                    | b"iso"
                                    | b"iso8601"
                                    | b"iso-local"
                                    | b"iso-strict"
                                    | b"iso8601-strict"
                                    | b"iso-strict-local"
                                    | b"rfc"
                                    | b"rfc2822"
                                    | b"rfc-local"
                                    | b"short"
                                    | b"short-local"
                                    | b"local"
                                    | b"default"
                                    | b"default-local"
                                    | b"human"
                                    | b"human-local"
                                    | b"raw"
                                    | b"raw-local"
                                    | b"unix"
                                    | b"auto:human"
                            ) && !val_raw.starts_with(b"format:")
                                && !val_raw.starts_with(b"format-local:") =>
                        {
                            self.passthrough_only = true;
                        }
                        _ => {}
                    }
                }
            }
            b"grep" if !has_subsec => match key {
                b"patterntype" => {
                    self.grep_pattern_type = match val_raw {
                        b"default" => Some(0),
                        b"basic" => Some(1),
                        b"extended" => Some(2),
                        b"fixed" => Some(3),
                        b"perl" => Some(4),
                        _ => {
                            self.passthrough_only = true;
                            None
                        }
                    };
                }
                b"extendedregexp" => {
                    if is_valid_git_bool(val) {
                        self.grep_extended = is_truthy(val);
                        self.set_mask |= CFG_SET_GREP_EXT;
                    } else {
                        self.passthrough_only = true;
                    }
                }
                b"ignorecase" => {
                    if is_valid_git_bool(val) {
                        self.grep_icase = is_truthy(val);
                        self.set_mask |= CFG_SET_GREP_ICASE;
                    } else {
                        self.passthrough_only = true;
                    }
                }
                b"column" if !is_valid_git_bool(val) => {
                    self.passthrough_only = true;
                }
                _ => {}
            },
            b"mailmap" if matches!(key, b"file" | b"blob") => {
                if key == b"file" {
                    if val_raw.is_empty() {
                        self.mailmap_file = None;
                    } else if val_raw.starts_with(b"~")
                        && val_raw != b"~"
                        && !val_raw.starts_with(b"~/")
                    {
                        self.passthrough_only = true;
                    } else {
                        self.has_mailmap_cfg = true;
                        if let Ok(s) = std::str::from_utf8(val_raw) {
                            let expanded = if s == "~" {
                                crate::sys::user_home_dir().unwrap_or_else(|| PathBuf::from(s))
                            } else if let Some(rest) = s.strip_prefix("~/") {
                                crate::sys::user_home_dir()
                                    .map(|h| h.join(rest))
                                    .unwrap_or_else(|| PathBuf::from(s))
                            } else {
                                PathBuf::from(s)
                            };
                            self.mailmap_file = Some(expanded);
                        } else {
                            self.passthrough_only = true;
                        }
                    }
                } else if !val_raw.is_empty() {
                    self.has_mailmap_cfg = true;
                }
            }
            b"notes" if matches!(key, b"displayref") && !val_raw.is_empty() => {
                self.has_notes_cfg = true;
            }
            b"tag" if !has_subsec && key == b"sort" => {
                self.has_tag_sort = !val_raw.is_empty();
                self.set_mask |= CFG_SET_TAG_SORT;
            }
            b"branch" if !has_subsec && key == b"sort" => {
                self.has_branch_sort = !val_raw.is_empty();
                self.set_mask |= CFG_SET_BRANCH_SORT;
            }
            b"column" if !has_subsec && matches!(key, b"ui" | b"tag" | b"branch") => {
                match parse_git_column_enable(val_raw) {
                    Err(()) => self.passthrough_only = true,
                    Ok(None) => {}
                    Ok(Some(active)) => match key {
                        b"ui" => {
                            self.col_ui = active;
                            self.set_mask |= CFG_SET_COL_UI;
                        }
                        b"tag" => {
                            self.col_tag = Some(active);
                            self.set_mask |= CFG_SET_COL_TAG;
                        }
                        b"branch" => {
                            self.col_branch = Some(active);
                            self.set_mask |= CFG_SET_COL_BRANCH;
                        }
                        _ => {}
                    },
                }
            }
            b"i18n" if !has_subsec && matches!(key, b"logoutputencoding" | b"commitencoding") => {
                let is_utf8 = matches!(val, b"" | b"utf-8" | b"utf8");
                if key == b"logoutputencoding" {
                    self.log_enc_non_utf8 = if val.is_empty() { None } else { Some(!is_utf8) };
                } else {
                    self.commit_enc_non_utf8 = Some(!is_utf8);
                }
                self.custom_log_encoding = self
                    .log_enc_non_utf8
                    .unwrap_or_else(|| self.commit_enc_non_utf8.unwrap_or(false));
                self.set_mask |= CFG_SET_LOG_ENC;
            }
            b"diff"
                if !has_subsec && matches!(key, b"external" | b"orderfile") && !val.is_empty() =>
            {
                self.passthrough_only = true;
            }
            b"diff" if !has_subsec && key == b"algorithm" => {
                if !matches!(
                    val,
                    b"myers" | b"default" | b"minimal" | b"patience" | b"histogram"
                ) {
                    self.passthrough_only = true;
                }
            }
            b"diff"
                if !has_subsec
                    && matches!(key, b"submodule" | b"colormoved" | b"wserrorhighlight") =>
            {
                let invalid = match key {
                    b"submodule" => !matches!(val_raw, b"short" | b"log" | b"diff"),
                    b"colormoved" => {
                        !is_valid_git_bool(val)
                            && !matches!(
                                val_raw,
                                b"no"
                                    | b"default"
                                    | b"plain"
                                    | b"blocks"
                                    | b"zebra"
                                    | b"dimmed-zebra"
                                    | b"dimmed_zebra"
                            )
                    }
                    b"wserrorhighlight" => val_raw.split(|&c| c == b',').any(|part| {
                        !part.is_empty() && {
                            let p = part.strip_prefix(b"-").unwrap_or(part);
                            p.is_empty()
                                || !matches!(
                                    p,
                                    b"context" | b"old" | b"new" | b"all" | b"default" | b"none"
                                )
                        }
                    }),
                    _ => false,
                };
                if invalid {
                    self.passthrough_only = true;
                }
            }
            b"diff"
                if !has_subsec
                    && matches!(
                        key,
                        b"noprefix"
                            | b"mnemonicprefix"
                            | b"indentheuristic"
                            | b"compactionheuristic"
                            | b"autorefreshindex"
                            | b"suppressblankempty"
                            | b"trustexitcode"
                            | b"relative"
                    ) =>
            {
                if !is_valid_git_bool(val) || (key == b"relative" && is_truthy(val)) {
                    self.passthrough_only = true;
                }
            }
            b"diff" if !has_subsec && key == b"ignoresubmodules" => {
                if val_raw != b"none" {
                    self.passthrough_only = true;
                }
            }
            b"diff" if !has_subsec && key == b"colormovedws" => {
                let mut saw_indent = false;
                let mut saw_other_ws = false;
                let ok = val_raw
                    .split(|&c| c == b',')
                    .all(|part| match part.trim_ascii() {
                        b"no" => {
                            saw_indent = false;
                            saw_other_ws = false;
                            true
                        }
                        b"allow-indentation-change" => {
                            saw_indent = true;
                            true
                        }
                        b"ignore-space-at-eol" | b"ignore-space-change" | b"ignore-all-space" => {
                            saw_other_ws = true;
                            true
                        }
                        _ => false,
                    })
                    && !(saw_indent && saw_other_ws);
                if !ok {
                    self.passthrough_only = true;
                }
            }
            b"diff" if !has_subsec && key == b"dirstat" => {
                let ok = val_raw.split(|&c| c == b',').all(|part| {
                    let p = part.trim_ascii();
                    matches!(
                        p,
                        b"changes" | b"lines" | b"files" | b"cumulative" | b"noncumulative"
                    ) || (!p.is_empty()
                        && p[0].is_ascii_digit()
                        && p.iter().all(|&b| b.is_ascii_digit() || b == b'.')
                        && p.iter().filter(|&&b| b == b'.').count() <= 1)
                });
                if !ok {
                    self.passthrough_only = true;
                }
            }
            b"diff" if !has_subsec && key == b"renames" => {
                if !is_valid_git_bool(val) && !matches!(val, b"copies" | b"copy") {
                    self.passthrough_only = true;
                } else {
                    self.renames_copies = matches!(val, b"copies" | b"copy");
                    self.set_mask |= CFG_SET_RENAMES;
                }
            }
            b"diff" if !has_subsec && key == b"renamelimit" => {
                let parsed = parse_git_i32_config(val_raw);
                if parsed.is_err() {
                    self.passthrough_only = true;
                }
                self.rename_limit = Some(parsed);
            }
            b"diff"
                if !has_subsec
                    && matches!(
                        key,
                        b"context" | b"statgraphwidth" | b"statnamewidth" | b"interhunkcontext"
                    ) =>
            {
                if !parse_git_i32_config(val_raw).is_ok_and(|n| n >= 0) {
                    self.passthrough_only = true;
                }
            }
            b"diff" if has_subsec && key == b"command" && !val.is_empty() => {
                self.passthrough_only = true;
            }
            b"diff"
                if has_subsec
                    && matches!(key, b"binary" | b"cachetextconv")
                    && !is_valid_git_bool(val) =>
            {
                self.passthrough_only = true;
            }
            b"diff" if has_subsec && key == b"textconv" => {
                if subsec == Some(b"astextplain") && val_raw == b"astextplain" {
                    self.has_astextplain_textconv = true;
                } else {
                    self.has_textconv_driver = true;
                }
            }
            b"format" if !has_subsec && key == b"pretty" => {
                self.has_format_pretty = !val.is_empty();
                let (_, walk_dep) = scan_format_placeholders(val_raw);
                if walk_dep || (!is_known_safe_pretty_name(val) && !val_raw.contains(&b'%')) {
                    self.has_unsafe_pretty = true;
                }
            }
            b"pretty" if scan_format_placeholders(val_raw).1 => {
                self.has_unsafe_pretty = true;
            }
            _ => {}
        }
    }

    pub fn apply_dotted_opt(&mut self, full_key_raw: &[u8], val_opt: Option<&[u8]>) {
        mix_config_bytes(&mut self.config_hash, full_key_raw, val_opt.unwrap_or(b""));
        let Some(first_dot) = full_key_raw.iter().position(|&b| b == b'.') else {
            self.passthrough_only = true;
            return;
        };
        let last_dot = full_key_raw.iter().rposition(|&b| b == b'.').unwrap();
        let raw_sec = &full_key_raw[..first_dot];
        let raw_key = &full_key_raw[last_dot + 1..];
        let valid_sec = !raw_sec.is_empty()
            && raw_sec
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-');
        let valid_key = !raw_key.is_empty()
            && raw_key[0].is_ascii_alphabetic()
            && raw_key
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-');
        let valid_sub = last_dot == first_dot
            || !full_key_raw[first_dot + 1..last_dot]
                .iter()
                .any(|&b| b == b'\n' || b == 0);
        if !valid_sec || !valid_key || !valid_sub {
            self.passthrough_only = true;
            return;
        }
        let sec: Vec<u8> = raw_sec.iter().map(u8::to_ascii_lowercase).collect();
        let key: Vec<u8> = raw_key.iter().map(u8::to_ascii_lowercase).collect();
        let subsec = (last_dot > first_dot).then(|| &full_key_raw[first_dot + 1..last_dot]);
        self.apply_entry_opt(&sec, subsec, &key, val_opt);
    }

    #[inline]
    pub fn effective_tag_column(&self) -> bool {
        self.col_tag.unwrap_or(self.col_ui)
    }

    #[inline]
    pub fn effective_branch_column(&self) -> bool {
        self.col_branch.unwrap_or(self.col_ui)
    }

    #[inline]
    pub fn set_bare(&mut self, bare: bool) {
        self.is_bare = bare;
        self.set_mask |= CFG_SET_BARE;
    }

    pub fn merge_from(&mut self, o: &Self) {
        self.passthrough_only |= o.passthrough_only;
        self.index_off |= o.index_off;
        if (o.set_mask & CFG_SET_BARE) != 0 {
            self.is_bare = o.is_bare;
            self.set_mask |= CFG_SET_BARE;
        }
        self.is_reftable |= o.is_reftable;
        if o.precompose_unicode.is_some() {
            self.precompose_unicode = o.precompose_unicode;
        }
        self.has_trace2 |= o.has_trace2;
        self.has_textconv_driver |= o.has_textconv_driver;
        self.has_astextplain_textconv |= o.has_astextplain_textconv;
        self.config_merge_diff |= o.config_merge_diff;
        if (o.set_mask & CFG_SET_RENAMES) != 0 {
            self.renames_copies = o.renames_copies;
            self.set_mask |= CFG_SET_RENAMES;
        }
        self.worktree_config |= o.worktree_config;
        self.has_custom_worktree |= o.has_custom_worktree;
        self.has_pager_subcmd_cfg |= o.has_pager_subcmd_cfg;
        self.has_unsafe_pretty |= o.has_unsafe_pretty;
        self.has_format_pretty |= o.has_format_pretty;
        if o.rename_limit.is_some() {
            self.rename_limit = o.rename_limit;
        }
        if o.attributes_file.is_some() {
            self.attributes_file.clone_from(&o.attributes_file);
        }
        if o.mailmap_file.is_some() {
            self.mailmap_file.clone_from(&o.mailmap_file);
        }
        if o.grep_pattern_type.is_some() {
            self.grep_pattern_type = o.grep_pattern_type;
        }
        if (o.set_mask & CFG_SET_GREP_EXT) != 0 {
            self.grep_extended = o.grep_extended;
            self.set_mask |= CFG_SET_GREP_EXT;
        }
        if (o.set_mask & CFG_SET_GREP_ICASE) != 0 {
            self.grep_icase = o.grep_icase;
            self.set_mask |= CFG_SET_GREP_ICASE;
        }
        if (o.set_mask & CFG_SET_SUBMOD_RECURSE) != 0 {
            self.submodule_recurse = o.submodule_recurse;
            self.set_mask |= CFG_SET_SUBMOD_RECURSE;
        }
        self.has_mailmap_cfg |= o.has_mailmap_cfg;
        if (o.set_mask & CFG_SET_MAILMAP) != 0 {
            self.log_mailmap_off = o.log_mailmap_off;
            self.set_mask |= CFG_SET_MAILMAP;
        }
        self.has_notes_cfg |= o.has_notes_cfg;
        if (o.set_mask & CFG_SET_TAG_SORT) != 0 {
            self.has_tag_sort = o.has_tag_sort;
            self.set_mask |= CFG_SET_TAG_SORT;
        }
        if (o.set_mask & CFG_SET_BRANCH_SORT) != 0 {
            self.has_branch_sort = o.has_branch_sort;
            self.set_mask |= CFG_SET_BRANCH_SORT;
        }
        if (o.set_mask & CFG_SET_SHOW_SIG) != 0 {
            self.log_show_signature = o.log_show_signature;
            self.set_mask |= CFG_SET_SHOW_SIG;
        }
        if (o.set_mask & CFG_SET_COLOR_ALWAYS) != 0 {
            self.color_always_mask = (self.color_always_mask & !o.color_set_mask)
                | (o.color_always_mask & o.color_set_mask);
            self.color_set_mask |= o.color_set_mask;
            self.set_mask |= CFG_SET_COLOR_ALWAYS;
        }
        if o.repo_fmt_ver.is_some() {
            self.repo_fmt_ver = o.repo_fmt_ver;
        }
        self.saw_v1_extension |= o.saw_v1_extension;
        if self.saw_v1_extension && self.repo_fmt_ver == Some(0) {
            self.passthrough_only = true;
        }
        if (o.set_mask & CFG_SET_COL_UI) != 0 {
            self.col_ui = o.col_ui;
            self.set_mask |= CFG_SET_COL_UI;
        }
        if (o.set_mask & CFG_SET_COL_TAG) != 0 {
            self.col_tag = o.col_tag;
            self.set_mask |= CFG_SET_COL_TAG;
        }
        if (o.set_mask & CFG_SET_COL_BRANCH) != 0 {
            self.col_branch = o.col_branch;
            self.set_mask |= CFG_SET_COL_BRANCH;
        }
        if (o.set_mask & CFG_SET_LOG_ENC) != 0 {
            if o.log_enc_non_utf8.is_some() {
                self.log_enc_non_utf8 = o.log_enc_non_utf8;
            }
            if o.commit_enc_non_utf8.is_some() {
                self.commit_enc_non_utf8 = o.commit_enc_non_utf8;
            }
            self.custom_log_encoding = self
                .log_enc_non_utf8
                .unwrap_or_else(|| self.commit_enc_non_utf8.unwrap_or(false));
            self.set_mask |= CFG_SET_LOG_ENC;
        }
        self.saw_include |= o.saw_include;
        if o.config_hash != 0 {
            mix_config_bytes(
                &mut self.config_hash,
                b"merge",
                &o.config_hash.to_le_bytes(),
            );
        }
    }
}

pub fn is_truthy(val: &[u8]) -> bool {
    !matches!(val, b"false" | b"0" | b"no" | b"off" | b"")
}

#[inline]
fn is_valid_git_bool(val: &[u8]) -> bool {
    matches!(
        val,
        b"true" | b"false" | b"yes" | b"no" | b"on" | b"off" | b"1" | b"0" | b""
    )
}

#[inline]
fn is_valid_color_val(val: &[u8]) -> bool {
    is_valid_git_bool(val) || matches!(val, b"always" | b"never" | b"auto")
}

/// Parses Git's case-sensitive `column.*` syntax (`column.c:parse_column_config`).
/// Returns `Err(())` for invalid tokens (including booleans `true`/`false`/`no` and `noalways`),
/// `Ok(None)` when no enable/disable mode token (`always`/`auto`/`never`) is present (leaving any
/// prior `column.ui` enablement untouched), and `Ok(Some(active))` for the last mode token.
#[inline]
fn parse_git_column_enable(val_raw: &[u8]) -> Result<Option<bool>, ()> {
    let mut enable: Option<bool> = None;
    for tok in val_raw
        .split(|&b| b == b',' || b.is_ascii_whitespace())
        .filter(|t| !t.is_empty())
    {
        match tok {
            b"always" | b"auto" => enable = Some(true),
            b"never" => enable = Some(false),
            b"column" | b"row" | b"plain" | b"dense" | b"nocolumn" | b"norow" | b"noplain"
            | b"nodense" => {}
            _ => return Err(()),
        }
    }
    Ok(enable)
}

fn is_valid_git_color_spec(val: &[u8]) -> bool {
    let trimmed = val.trim_ascii();
    if trimmed.is_empty() {
        return true;
    }
    let mut color_slots = 0usize;
    for tok in trimmed
        .split(u8::is_ascii_whitespace)
        .filter(|t| !t.is_empty())
    {
        let is_attr = matches!(
            tok,
            b"bold"
                | b"dim"
                | b"ul"
                | b"blink"
                | b"reverse"
                | b"italic"
                | b"strike"
                | b"nobold"
                | b"no-bold"
                | b"nodim"
                | b"no-dim"
                | b"noul"
                | b"no-ul"
                | b"noblink"
                | b"no-blink"
                | b"noreverse"
                | b"no-reverse"
                | b"noitalic"
                | b"no-italic"
                | b"nostrike"
                | b"no-strike"
                | b"reset"
        );
        if is_attr {
            continue;
        }
        let base_c = tok.strip_prefix(b"bright").unwrap_or(tok);
        let is_named = matches!(
            base_c,
            b"normal"
                | b"default"
                | b"black"
                | b"red"
                | b"green"
                | b"yellow"
                | b"blue"
                | b"magenta"
                | b"cyan"
                | b"white"
        ) && !(tok.starts_with(b"bright")
            && matches!(base_c, b"normal" | b"default"));
        let is_hex = tok.len() == 7 && tok[0] == b'#' && tok[1..].iter().all(u8::is_ascii_hexdigit);
        let is_256 = std::str::from_utf8(tok)
            .ok()
            .and_then(|s| s.parse::<i16>().ok())
            .is_some_and(|n| (-1..=255).contains(&n));
        if !is_named && !is_hex && !is_256 {
            return false;
        }
        color_slots += 1;
        if color_slots > 2 {
            return false;
        }
    }
    true
}

pub fn has_invalid_git_bool_env() -> bool {
    static INVALID_BOOL_ENV: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *INVALID_BOOL_ENV.get_or_init(|| {
        const BOOL_ENVS: [&str; 12] = [
            "GIT_NO_LAZY_FETCH",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_COMMIT_GRAPH_PARANOIA",
            "GIT_ICASE_PATHSPECS",
            "GIT_GLOB_PATHSPECS",
            "GIT_LITERAL_PATHSPECS",
            "GIT_NOGLOB_PATHSPECS",
            "GIT_REF_PARANOIA",
            "GIT_ATTR_NOSYSTEM",
            "GIT_FLUSH",
            "GIT_OPTIONAL_LOCKS",
            "GIT_ADVICE",
        ];
        for name in BOOL_ENVS {
            if let Some(os_v) = std::env::var_os(name) {
                let raw = os_v.as_encoded_bytes();
                if raw.len() > 5 {
                    return true;
                }
                let mut lc = [0u8; 5];
                for (d, &s) in lc.iter_mut().zip(raw.iter()) {
                    *d = s.to_ascii_lowercase();
                }
                if !is_valid_git_bool(&lc[..raw.len()]) {
                    return true;
                }
            }
        }
        false
    })
}

#[inline]
pub fn is_benign_blob_or_oid_dash_c(kv: &[u8]) -> bool {
    let (k_raw, v_raw) = match kv.iter().position(|&c| c == b'=') {
        Some(eq) => (&kv[..eq], &kv[eq + 1..]),
        None => (kv, &b"true"[..]),
    };
    let Some(first_dot) = k_raw.iter().position(|&b| b == b'.') else {
        return false;
    };
    let last_dot = k_raw.iter().rposition(|&b| b == b'.').unwrap();
    if first_dot != last_dot {
        return false;
    }
    let raw_sec = &k_raw[..first_dot];
    let raw_key = &k_raw[last_dot + 1..];
    if raw_sec.is_empty()
        || !raw_sec
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        || raw_key.is_empty()
        || !raw_key[0].is_ascii_alphabetic()
        || !raw_key
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        || v_raw.len() > 16
    {
        return false;
    }
    let mut val_buf = [0u8; 16];
    for (d, &s) in val_buf.iter_mut().zip(v_raw.iter()) {
        *d = s.to_ascii_lowercase();
    }
    let val = &val_buf[..v_raw.len()];
    if raw_sec.eq_ignore_ascii_case(b"color") {
        return (raw_key.eq_ignore_ascii_case(b"ui")
            || raw_key.eq_ignore_ascii_case(b"status")
            || raw_key.eq_ignore_ascii_case(b"branch")
            || raw_key.eq_ignore_ascii_case(b"diff"))
            && is_valid_color_val(val);
    }
    if raw_sec.eq_ignore_ascii_case(b"core") {
        if raw_key.eq_ignore_ascii_case(b"quotepath")
            || raw_key.eq_ignore_ascii_case(b"fsmonitor")
            || raw_key.eq_ignore_ascii_case(b"preloadindex")
        {
            return is_valid_git_bool(val);
        }
        if raw_key.eq_ignore_ascii_case(b"pager") {
            return matches!(val, b"" | b"cat");
        }
        return false;
    }
    if raw_sec.eq_ignore_ascii_case(b"advice") {
        return is_valid_git_bool(val);
    }
    if raw_sec.eq_ignore_ascii_case(b"gc") && raw_key.eq_ignore_ascii_case(b"auto") {
        return val == b"0";
    }
    if raw_sec.eq_ignore_ascii_case(b"diff")
        && (raw_key.eq_ignore_ascii_case(b"mnemonicprefix")
            || raw_key.eq_ignore_ascii_case(b"noprefix"))
    {
        return is_valid_git_bool(val);
    }
    if raw_sec.eq_ignore_ascii_case(b"log") && raw_key.eq_ignore_ascii_case(b"showsignature") {
        return matches!(val, b"false" | b"0" | b"no" | b"off");
    }
    false
}

#[derive(Clone, Debug)]
pub enum CommandRoute {
    ZgitMeta(MetaCmd),
    DirectExec,
    GuardedReadOnly { is_empty_tree_diff: bool },
    AcceleratedLog(Box<LogPlan>),
}

#[derive(Clone, Debug, Default)]
pub struct MetaTarget {
    pub global_args: Vec<OsString>,
    pub cwd_override: Vec<OsString>,
    pub git_dir_override: Option<OsString>,
    pub cli_cfg: ConfigFacts,
    pub bench_json: bool,
    pub bench_min_speedup: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistorySubcmd {
    Log,
    RevList { count_only: bool, left_right: bool },
    Shortlog,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheAction {
    Status { json: bool },
    Gc,
    Warm { dirs: Vec<OsString> },
}

#[derive(Clone, Debug)]
pub enum MetaCmd {
    Version,
    Help,
    Doctor(Box<MetaTarget>),
    RebuildIndex(Box<MetaTarget>),
    Bench(Box<MetaTarget>),
    Verify { git_args: Vec<OsString> },
    AuditAgents { fix: bool },
    Stats(crate::stats::StatsAction),
    Cache(CacheAction),
    Invalid(&'static str),
}

#[derive(Clone, Debug)]
pub struct LogPlan {
    pub subcmd_kind: HistorySubcmd,
    pub global_args: Vec<OsString>,
    pub cwd_override: Vec<OsString>,
    pub git_dir_override: Option<OsString>,
    pub cli_cfg: ConfigFacts,
    pub walk_args: Vec<OsString>,
    pub verify_diff_args: Vec<OsString>,
    pub render_args: Vec<OsString>,
    pub positional_revs: Vec<OsString>,
    pub pathspecs: Vec<OsString>,
    pub had_dashdash: bool,
    pub is_plain_head_walk: bool,
    pub is_plain_head_revs: bool,
    pub has_pickaxe: bool,
    pub has_grep: bool,
    pub needle: Vec<u8>,
    pub pickaxe_kind: PickaxeKind,
    pub grep_patterns: Vec<Vec<u8>>,
    pub author_patterns: Vec<Vec<u8>>,
    pub committer_patterns: Vec<Vec<u8>>,
    pub all_match: bool,
    pub invert_grep: bool,
    pub cli_grep_mode: Option<u8>,
    pub explicit_no_notes: bool,
    pub explicit_no_mailmap: bool,
    pub explicit_use_mailmap: bool,
    pub no_merges: bool,
    pub only_merges: bool,
    pub render_full_history: bool,
    pub diff_filter_mask: u16,
    pub has_full_diff: bool,
    pub min_commit_ts: Option<u64>,
    pub max_commit_ts: Option<u64>,
    pub has_since_bound: bool,
    pub has_until_bound: bool,
    pub skip_count: Option<usize>,
    pub ignore_case: bool,
    pub max_count: Option<usize>,
    pub reverse: bool,
    pub force_index_off: bool,
    pub cli_copy_count: u8,
    pub has_reverse_diff: bool,
    pub has_merge_diff: bool,
    pub explicit_no_diff_merges: bool,
    pub has_ignore_diff_flags: bool,
    pub explicit_no_textconv: bool,
    pub explicit_no_renames: bool,
    pub cli_rename_limit: Option<Result<i64, ()>>,
    pub uses_custom_pretty_alias: bool,
    pub format_requests_notes: bool,
    pub follow: bool,
}

impl LogPlan {
    #[inline]
    pub fn is_log(&self) -> bool {
        matches!(self.subcmd_kind, HistorySubcmd::Log)
    }

    #[inline]
    pub fn is_rev_list_count(&self) -> bool {
        matches!(
            self.subcmd_kind,
            HistorySubcmd::RevList {
                count_only: true,
                ..
            }
        )
    }

    #[inline]
    pub fn is_rev_list_left_right(&self) -> bool {
        matches!(
            self.subcmd_kind,
            HistorySubcmd::RevList {
                left_right: true,
                ..
            }
        )
    }

    #[inline]
    pub fn is_shortlog(&self) -> bool {
        matches!(self.subcmd_kind, HistorySubcmd::Shortlog)
    }

    #[inline]
    pub(crate) fn effective_grep_mode(&self, repo_cfg: &ConfigFacts) -> u8 {
        self.cli_grep_mode
            .or_else(|| {
                self.is_log()
                    .then_some(repo_cfg.grep_pattern_type.filter(|&m| m != 0))
                    .flatten()
            })
            .unwrap_or(if self.is_log() && repo_cfg.grep_extended {
                2
            } else {
                0
            })
    }

    #[inline]
    pub fn subcmd_name(&self) -> &'static str {
        match self.subcmd_kind {
            HistorySubcmd::Log => "log",
            HistorySubcmd::RevList { .. } => "rev-list",
            HistorySubcmd::Shortlog => "shortlog",
        }
    }

    #[inline]
    pub fn has_meta_patterns(&self) -> bool {
        !self.grep_patterns.is_empty()
            || !self.author_patterns.is_empty()
            || !self.committer_patterns.is_empty()
    }

    #[inline]
    pub fn has_active_diff_filter(&self) -> bool {
        self.diff_filter_mask != 0
    }

    #[inline]
    pub fn in_memory_skip(&self) -> usize {
        if self.reverse || self.follow || self.has_pickaxe || self.has_active_diff_filter() {
            0
        } else {
            self.skip_count.unwrap_or(0)
        }
    }
}

pub fn classify_invocation(argv: &[OsString], invoked_as_zgit: bool) -> CommandRoute {
    if argv.is_empty() {
        return CommandRoute::DirectExec;
    }
    match argv[0].as_encoded_bytes() {
        b"--zgit-version" => {
            return CommandRoute::ZgitMeta(if argv.len() == 1 {
                MetaCmd::Version
            } else {
                MetaCmd::Invalid("usage: zgit --zgit-version")
            });
        }
        b"--zgit-help" => {
            return CommandRoute::ZgitMeta(if argv.len() == 1 {
                MetaCmd::Help
            } else {
                MetaCmd::Invalid("usage: zgit --zgit-help")
            });
        }
        b"--doctor" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(if argv.len() == 1 {
                MetaCmd::Doctor(Box::default())
            } else {
                MetaCmd::Invalid("usage: zgit [-C <repo>] --doctor")
            });
        }
        b"--rebuild-index" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(if argv.len() == 1 {
                MetaCmd::RebuildIndex(Box::default())
            } else {
                MetaCmd::Invalid("usage: zgit [-C <repo>] --rebuild-index")
            });
        }
        b"--bench" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(parse_bench_meta(MetaTarget::default(), &argv[1..]));
        }
        b"--verify" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(MetaCmd::Verify {
                git_args: argv[1..].to_vec(),
            });
        }
        b"--audit-agents" if invoked_as_zgit => {
            let fix = argv
                .get(1)
                .is_some_and(|a| a.as_encoded_bytes() == b"--fix");
            return CommandRoute::ZgitMeta(if argv.len() == 1 || (argv.len() == 2 && fix) {
                MetaCmd::AuditAgents { fix }
            } else {
                MetaCmd::Invalid("usage: zgit --audit-agents [--fix]")
            });
        }
        b"--stats" if invoked_as_zgit => {
            use crate::stats::StatsAction;
            let act = match argv.get(1).map(|a| a.as_encoded_bytes()) {
                None if argv.len() == 1 => Some(StatsAction::Show { json: false }),
                Some(b"--json") if argv.len() == 2 => Some(StatsAction::Show { json: true }),
                Some(b"--enable") if argv.len() == 2 => Some(StatsAction::Enable),
                Some(b"--disable") if argv.len() == 2 => Some(StatsAction::Disable),
                Some(b"--reset") if argv.len() == 2 => Some(StatsAction::Reset),
                _ => None,
            };
            return CommandRoute::ZgitMeta(match act {
                Some(a) => MetaCmd::Stats(a),
                None => MetaCmd::Invalid(
                    "usage: zgit --stats [--enable | --disable | --reset | --json]",
                ),
            });
        }
        b"--cache" if invoked_as_zgit => {
            return CommandRoute::ZgitMeta(parse_cache_meta(&argv[1..]));
        }
        b"--help" | b"-h" if invoked_as_zgit && argv.len() == 1 => {
            return CommandRoute::ZgitMeta(MetaCmd::Help);
        }
        b"--version" | b"-v" if invoked_as_zgit && argv.len() == 1 => {
            return CommandRoute::ZgitMeta(MetaCmd::Version);
        }
        _ => {}
    }

    let mut global_args = Vec::new();
    let mut cwd_override = Vec::new();
    let mut git_dir_override = None;
    let mut cli_cfg = ConfigFacts::default();
    let mut idx = 0usize;

    while idx < argv.len() {
        let b = argv[idx].as_encoded_bytes();
        if !b.starts_with(b"-") || b == b"-" {
            break;
        }
        match b {
            b"-C" | b"-c" | b"--git-dir" | b"--work-tree" => {
                let Some(val) = argv.get(idx + 1) else {
                    return CommandRoute::DirectExec;
                };
                if b == b"-C" {
                    cwd_override.push(val.clone());
                } else if b == b"-c" {
                    let kv = val.as_encoded_bytes();
                    match kv.iter().position(|&c| c == b'=') {
                        Some(eq) => cli_cfg.apply_dotted_opt(&kv[..eq], Some(&kv[eq + 1..])),
                        None => cli_cfg.apply_dotted_opt(kv, None),
                    }
                } else if b == b"--git-dir" {
                    git_dir_override = Some(val.clone());
                }
                global_args.push(argv[idx].clone());
                global_args.push(val.clone());
                idx += 2;
            }
            b"--bare" => {
                cli_cfg.set_bare(true);
                global_args.push(argv[idx].clone());
                idx += 1;
            }
            b"-p"
            | b"--paginate"
            | b"-P"
            | b"--no-pager"
            | b"--no-replace-objects"
            | b"--literal-pathspecs"
            | b"--glob-pathspecs"
            | b"--noglob-pathspecs"
            | b"--icase-pathspecs"
            | b"--no-optional-locks" => {
                global_args.push(argv[idx].clone());
                idx += 1;
            }
            _ if b.starts_with(b"--git-dir=") => {
                git_dir_override = Some(slice_os(&argv[idx], b"--git-dir=".len()));
                global_args.push(argv[idx].clone());
                idx += 1;
            }
            _ if b.starts_with(b"--work-tree=") => {
                global_args.push(argv[idx].clone());
                idx += 1;
            }
            b"--doctor" if invoked_as_zgit => {
                return if idx + 1 == argv.len() {
                    CommandRoute::ZgitMeta(MetaCmd::Doctor(Box::new(MetaTarget {
                        global_args,
                        cwd_override,
                        git_dir_override,
                        cli_cfg,
                        ..MetaTarget::default()
                    })))
                } else {
                    CommandRoute::ZgitMeta(MetaCmd::Invalid(
                        "usage: zgit [-C <dir>] [--git-dir <dir>] --doctor",
                    ))
                };
            }
            b"--rebuild-index" if invoked_as_zgit => {
                return if idx + 1 == argv.len() {
                    CommandRoute::ZgitMeta(MetaCmd::RebuildIndex(Box::new(MetaTarget {
                        global_args,
                        cwd_override,
                        git_dir_override,
                        cli_cfg,
                        ..MetaTarget::default()
                    })))
                } else {
                    CommandRoute::ZgitMeta(MetaCmd::Invalid(
                        "usage: zgit [-C <dir>] [--git-dir <dir>] --rebuild-index",
                    ))
                };
            }
            b"--bench" if invoked_as_zgit => {
                return CommandRoute::ZgitMeta(parse_bench_meta(
                    MetaTarget {
                        global_args,
                        cwd_override,
                        git_dir_override,
                        cli_cfg,
                        ..MetaTarget::default()
                    },
                    &argv[idx + 1..],
                ));
            }
            b"--verify" if invoked_as_zgit => {
                let mut git_args = global_args;
                git_args.extend_from_slice(&argv[idx + 1..]);
                return CommandRoute::ZgitMeta(MetaCmd::Verify { git_args });
            }
            b"--cache" if invoked_as_zgit => {
                return CommandRoute::ZgitMeta(parse_cache_meta(&argv[idx + 1..]));
            }
            _ => return CommandRoute::DirectExec,
        }
    }

    let Some(subcmd) = argv.get(idx) else {
        return CommandRoute::DirectExec;
    };
    let rest = &argv[idx + 1..];

    match subcmd.as_encoded_bytes() {
        b"log" if !cli_cfg.passthrough_only => {
            match parse_history_subcommand(
                HistorySubcmd::Log,
                global_args,
                cwd_override,
                git_dir_override,
                cli_cfg,
                rest,
            ) {
                Some(plan) => CommandRoute::AcceleratedLog(Box::new(plan)),
                None => CommandRoute::GuardedReadOnly {
                    is_empty_tree_diff: false,
                },
            }
        }
        b"rev-list" if !cli_cfg.passthrough_only => {
            match parse_history_subcommand(
                HistorySubcmd::RevList {
                    count_only: false,
                    left_right: false,
                },
                global_args,
                cwd_override,
                git_dir_override,
                cli_cfg,
                rest,
            ) {
                Some(plan) => CommandRoute::AcceleratedLog(Box::new(plan)),
                None => CommandRoute::GuardedReadOnly {
                    is_empty_tree_diff: false,
                },
            }
        }
        b"shortlog" if !cli_cfg.passthrough_only => {
            match parse_history_subcommand(
                HistorySubcmd::Shortlog,
                global_args,
                cwd_override,
                git_dir_override,
                cli_cfg,
                rest,
            ) {
                Some(plan) => CommandRoute::AcceleratedLog(Box::new(plan)),
                None => CommandRoute::GuardedReadOnly {
                    is_empty_tree_diff: false,
                },
            }
        }
        b"diff" => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: detect_shareable_diff(rest),
        },
        b"diff-index" | b"diff-files" => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: detect_shareable_plumbing_diff(rest),
        },
        b"diff-tree" | b"last-modified" => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: false,
        },
        b"range-diff" => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: detect_shareable_range_diff(rest),
        },
        b"refs"
            if rest.first().is_some_and(|a| {
                matches!(a.as_encoded_bytes(), b"list" | b"exists" | b"verify")
            }) =>
        {
            CommandRoute::GuardedReadOnly {
                is_empty_tree_diff: false,
            }
        }
        b"repo"
            if rest
                .first()
                .is_some_and(|a| matches!(a.as_encoded_bytes(), b"info" | b"structure")) =>
        {
            CommandRoute::GuardedReadOnly {
                is_empty_tree_diff: false,
            }
        }
        b"symbolic-ref" if detect_readonly_symbolic_ref(rest) => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: false,
        },
        b"show" => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: false,
        },
        b"status" => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: detect_bounded_status(rest),
        },
        b"ls-files" => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: detect_bounded_ls_files(rest),
        },
        b"worktree"
            if rest
                .first()
                .is_some_and(|a| a.as_encoded_bytes() == b"list") =>
        {
            CommandRoute::GuardedReadOnly {
                is_empty_tree_diff: false,
            }
        }
        b"submodule"
            if rest
                .first()
                .is_some_and(|a| matches!(a.as_encoded_bytes(), b"status" | b"summary")) =>
        {
            CommandRoute::GuardedReadOnly {
                is_empty_tree_diff: false,
            }
        }
        b"reflog" if detect_readonly_reflog(rest) => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: false,
        },
        b"branch" if detect_readonly_branch(rest) => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: false,
        },
        b"tag" if detect_readonly_tag(rest) => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: false,
        },
        b"config" if detect_readonly_config(rest) => CommandRoute::GuardedReadOnly {
            is_empty_tree_diff: false,
        },
        b"log" | b"blame" | b"rev-list" | b"grep" | b"cat-file" | b"rev-parse" | b"shortlog"
        | b"describe" | b"merge-base" | b"for-each-ref" | b"ls-tree" | b"show-ref"
        | b"name-rev" | b"cherry" | b"whatchanged" | b"verify-commit" | b"verify-tag"
        | b"check-ignore" | b"check-attr" | b"check-mailmap" | b"check-ref-format" | b"var" => {
            CommandRoute::GuardedReadOnly {
                is_empty_tree_diff: false,
            }
        }
        _ => CommandRoute::DirectExec,
    }
}

#[inline]
pub(crate) fn has_unshareable_special_arg(args: &[OsString]) -> bool {
    args.iter().any(|a| {
        let b = a.as_encoded_bytes();
        let unix_dev = b == b"-"
            || b.windows(5).any(|w| w == b"/dev/")
            || b.windows(6).any(|w| w == b"/proc/");
        #[cfg(windows)]
        {
            unix_dev || b.eq_ignore_ascii_case(b"NUL") || b.starts_with(b"\\\\.\\")
        }
        #[cfg(not(windows))]
        {
            unix_dev
        }
    })
}

fn detect_shareable_diff(args: &[OsString]) -> bool {
    if has_unshareable_special_arg(args) {
        return false;
    }
    let pre_dd = match args.iter().position(|a| a.as_encoded_bytes() == b"--") {
        Some(p) => &args[..p],
        None => args,
    };
    let mut rev_args = 0usize;
    for a in pre_dd {
        let b = a.as_encoded_bytes();
        if b.starts_with(b"--output")
            || b == b"--no-index"
            || b == b"--ext-diff"
            || b.starts_with(b"-O")
            || b.starts_with(b"-S")
            || b.starts_with(b"-G")
            || b.starts_with(b"--pickaxe")
        {
            return false;
        }
        if !b.starts_with(b"-") {
            rev_args += if b.windows(2).any(|w| w == b"..") {
                2
            } else {
                1
            };
        }
    }
    rev_args <= 4
}

pub fn detect_shareable_plumbing_diff(args: &[OsString]) -> bool {
    if has_unshareable_special_arg(args) {
        return false;
    }
    let pre_dd = match args.iter().position(|a| a.as_encoded_bytes() == b"--") {
        Some(p) => &args[..p],
        None => args,
    };
    for a in pre_dd {
        let b = a.as_encoded_bytes();
        if b == b"--stdin"
            || b.starts_with(b"--output")
            || b == b"--ext-diff"
            || b.starts_with(b"-O")
            || b.starts_with(b"-S")
            || b.starts_with(b"-G")
            || b.starts_with(b"--pickaxe")
        {
            return false;
        }
    }
    true
}

fn detect_shareable_range_diff(args: &[OsString]) -> bool {
    !has_unshareable_special_arg(args)
        && !args.iter().any(|a| {
            let b = a.as_encoded_bytes();
            b.starts_with(b"--output") || b == b"--ext-diff" || b.starts_with(b"-O")
        })
}

fn detect_readonly_symbolic_ref(args: &[OsString]) -> bool {
    let mut pos = 0usize;
    let mut saw_dd = false;
    for a in args {
        let b = a.as_encoded_bytes();
        if saw_dd {
            pos += 1;
            continue;
        }
        if b == b"--" {
            saw_dd = true;
            continue;
        }
        if b == b"--delete" {
            return false;
        }
        if b.starts_with(b"-")
            && !b.starts_with(b"--")
            && b[1..].iter().any(|&c| c == b'd' || c == b'm')
        {
            return false;
        }
        if !b.starts_with(b"-") {
            pos += 1;
        }
    }
    pos == 1
}

pub fn is_shareable_grep(args: &[OsString]) -> bool {
    if has_unshareable_special_arg(args) {
        return false;
    }
    let pre_dd = match args.iter().position(|a| a.as_encoded_bytes() == b"--") {
        Some(p) => &args[..p],
        None => args,
    };
    let mut skip_next = false;
    for a in pre_dd {
        if skip_next {
            skip_next = false;
            continue;
        }
        let b = a.as_encoded_bytes();
        if matches!(
            b,
            b"--no-index" | b"--untracked" | b"-O" | b"--open-files-in-pager" | b"-f" | b"--file"
        ) || b.starts_with(b"-O")
            || b.starts_with(b"--open-files-in-pager=")
            || b.starts_with(b"-f")
            || b.starts_with(b"--file=")
        {
            return false;
        }
        if b.starts_with(b"-") && !b.starts_with(b"--") {
            let mut k = 1usize;
            while k < b.len() {
                match b[k] {
                    b'f' | b'O' => return false,
                    b'e' | b'A' | b'B' | b'C' | b'm' => {
                        if k + 1 == b.len() {
                            skip_next = true;
                        }
                        break;
                    }
                    _ => k += 1,
                }
            }
        }
    }
    true
}

fn detect_readonly_reflog(args: &[OsString]) -> bool {
    match args.first().map(|a| a.as_encoded_bytes()) {
        None | Some(b"show" | b"list" | b"exists") => true,
        Some(b) if b.starts_with(b"-") => !args.iter().any(|a| {
            matches!(
                a.as_encoded_bytes(),
                b"expire" | b"delete" | b"drop" | b"write"
            )
        }),
        _ => false,
    }
}

fn detect_readonly_branch(args: &[OsString]) -> bool {
    if args.is_empty() {
        return true;
    }
    let mut explicit_query = false;
    let mut positionals = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if b == b"--" {
            positionals += args.len().saturating_sub(i + 1);
            break;
        }
        if !b.starts_with(b"-") {
            positionals += 1;
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"-d"
                | b"-D"
                | b"--delete"
                | b"-m"
                | b"-M"
                | b"--move"
                | b"-c"
                | b"-C"
                | b"--copy"
                | b"-u"
                | b"--set-upstream-to"
                | b"--unset-upstream"
                | b"--edit-description"
                | b"-f"
                | b"--force"
                | b"--create-reflog"
                | b"-t"
                | b"--track"
                | b"--no-track"
        ) || b.starts_with(b"--set-upstream-to=")
            || b.starts_with(b"--track=")
        {
            return false;
        }
        if matches!(
            b,
            b"--contains" | b"--no-contains" | b"--merged" | b"--no-merged" | b"--points-at"
        ) {
            explicit_query = true;
            if let Some(nxt) = args.get(i + 1)
                && !nxt.as_encoded_bytes().starts_with(b"-")
            {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if matches!(b, b"--format" | b"--sort") {
            i += 2;
            continue;
        }
        if matches!(b, b"-l" | b"--list" | b"--show-current")
            || b.starts_with(b"--contains=")
            || b.starts_with(b"--no-contains=")
            || b.starts_with(b"--merged=")
            || b.starts_with(b"--no-merged=")
            || b.starts_with(b"--points-at=")
        {
            explicit_query = true;
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"-a"
                | b"--all"
                | b"-r"
                | b"--remotes"
                | b"-v"
                | b"-vv"
                | b"--verbose"
                | b"-i"
                | b"--ignore-case"
                | b"--abbrev"
                | b"--no-abbrev"
                | b"--color"
                | b"--no-color"
                | b"--column"
                | b"--no-column"
        ) || b.starts_with(b"--format=")
            || b.starts_with(b"--sort=")
            || b.starts_with(b"--color=")
            || b.starts_with(b"--column=")
            || b.starts_with(b"--abbrev=")
        {
            i += 1;
            continue;
        }
        return false;
    }
    explicit_query || positionals == 0
}

fn detect_readonly_tag(args: &[OsString]) -> bool {
    if args.is_empty() {
        return true;
    }
    let mut explicit_query = false;
    let mut i = 0usize;
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if b == b"--" {
            break;
        }
        if !b.starts_with(b"-") {
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"-d"
                | b"--delete"
                | b"-a"
                | b"--annotate"
                | b"-s"
                | b"--sign"
                | b"-u"
                | b"--local-user"
                | b"-f"
                | b"--force"
                | b"-m"
                | b"--message"
                | b"-F"
                | b"--file"
                | b"--cleanup"
                | b"--create-reflog"
        ) || b.starts_with(b"-m")
            || b.starts_with(b"-u")
            || b.starts_with(b"-F")
            || b.starts_with(b"--local-user=")
            || b.starts_with(b"--message=")
            || b.starts_with(b"--file=")
            || b.starts_with(b"--cleanup=")
        {
            return false;
        }
        if matches!(
            b,
            b"--contains" | b"--no-contains" | b"--merged" | b"--no-merged" | b"--points-at"
        ) {
            explicit_query = true;
            if let Some(nxt) = args.get(i + 1)
                && !nxt.as_encoded_bytes().starts_with(b"-")
            {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if matches!(b, b"--format" | b"--sort") {
            i += 2;
            continue;
        }
        if matches!(b, b"-l" | b"--list" | b"-v" | b"--verify")
            || b.starts_with(b"-n")
            || b.starts_with(b"--contains=")
            || b.starts_with(b"--no-contains=")
            || b.starts_with(b"--merged=")
            || b.starts_with(b"--no-merged=")
            || b.starts_with(b"--points-at=")
        {
            explicit_query = true;
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"-i" | b"--ignore-case" | b"--color" | b"--no-color" | b"--column" | b"--no-column"
        ) || b.starts_with(b"--format=")
            || b.starts_with(b"--sort=")
            || b.starts_with(b"--color=")
            || b.starts_with(b"--column=")
        {
            i += 1;
            continue;
        }
        return false;
    }
    explicit_query
}

fn detect_readonly_config(args: &[OsString]) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ReadAct {
        None,
        List,
        Get1Or2,
        GetUrlMatch,
    }
    if let Some(first) = args.first().map(|a| a.as_encoded_bytes()) {
        match first {
            b"set" | b"unset" | b"rename-section" | b"remove-section" | b"edit" => return false,
            b"list" => {
                return args[1..].iter().all(|a| {
                    let b = a.as_encoded_bytes();
                    b.starts_with(b"-") && b != b"--"
                });
            }
            b"get" => {
                let mut pos = 0usize;
                let mut saw_dd = false;
                let mut i = 1usize;
                while i < args.len() {
                    let b = args[i].as_encoded_bytes();
                    if saw_dd {
                        pos += 1;
                        i += 1;
                        continue;
                    }
                    if b == b"--" {
                        saw_dd = true;
                        i += 1;
                        continue;
                    }
                    if matches!(
                        b,
                        b"-f"
                            | b"--file"
                            | b"--blob"
                            | b"--default"
                            | b"--type"
                            | b"--value"
                            | b"--url"
                    ) {
                        if i + 1 >= args.len() {
                            return false;
                        }
                        i += 2;
                        continue;
                    }
                    if !b.starts_with(b"-") {
                        pos += 1;
                    }
                    i += 1;
                }
                return pos == 1;
            }
            _ => {}
        }
    }

    let mut act = ReadAct::None;
    let mut pos = 0usize;
    let mut saw_dd = false;
    let mut i = 0usize;
    while i < args.len() {
        let b = args[i].as_encoded_bytes();
        if saw_dd || pos > 0 {
            pos += 1;
            i += 1;
            continue;
        }
        if b == b"--" {
            saw_dd = true;
            i += 1;
            continue;
        }
        if matches!(
            b,
            b"--unset"
                | b"--unset-all"
                | b"--add"
                | b"--replace-all"
                | b"--rename-section"
                | b"--remove-section"
                | b"-e"
                | b"--edit"
        ) {
            return false;
        }
        if matches!(b, b"-f" | b"--file" | b"--blob" | b"--default" | b"--type") {
            if i + 1 >= args.len() {
                return false;
            }
            i += 2;
            continue;
        }
        match b {
            b"-l" | b"--list" => {
                if act != ReadAct::None {
                    return false;
                }
                act = ReadAct::List;
            }
            b"--get" | b"--get-all" | b"--get-regexp" => {
                if act != ReadAct::None {
                    return false;
                }
                act = ReadAct::Get1Or2;
            }
            b"--get-urlmatch" => {
                if act != ReadAct::None {
                    return false;
                }
                act = ReadAct::GetUrlMatch;
            }
            _ if !b.starts_with(b"-") => {
                pos += 1;
            }
            _ => {}
        }
        i += 1;
    }
    match act {
        ReadAct::None => false,
        ReadAct::List => pos == 0,
        ReadAct::Get1Or2 => (1..=2).contains(&pos),
        ReadAct::GetUrlMatch => pos == 2,
    }
}

fn detect_bounded_status(args: &[OsString]) -> bool {
    if has_unshareable_special_arg(args) {
        return false;
    }
    let pre_dd = match args.iter().position(|a| a.as_encoded_bytes() == b"--") {
        Some(p) => &args[..p],
        None => args,
    };
    for a in pre_dd {
        let b = a.as_encoded_bytes();
        if b == b"--stdin" || b.starts_with(b"--pathspec-from-file") {
            return false;
        }
        if matches!(
            b,
            b"-s"
                | b"--short"
                | b"--long"
                | b"--porcelain"
                | b"-b"
                | b"--branch"
                | b"-z"
                | b"-u"
                | b"-uno"
                | b"-unormal"
                | b"-uall"
                | b"--untracked-files"
                | b"--ignored"
                | b"--ahead-behind"
                | b"--no-ahead-behind"
                | b"--renames"
                | b"--no-renames"
                | b"--find-renames"
                | b"--ignore-submodules"
                | b"--show-stash"
                | b"--no-column"
                | b"--column"
        ) || b.starts_with(b"--porcelain=")
            || b.starts_with(b"--untracked-files=")
            || b.starts_with(b"--ignored=")
            || b.starts_with(b"--find-renames=")
            || b.starts_with(b"-M")
            || b.starts_with(b"--ignore-submodules=")
            || b.starts_with(b"--column=")
            || (b.len() >= 2
                && b[0] == b'-'
                && b[1] != b'-'
                && b[1..].iter().all(|c| matches!(c, b's' | b'b' | b'z')))
        {
            continue;
        }
        return false;
    }
    true
}

fn detect_bounded_ls_files(args: &[OsString]) -> bool {
    if has_unshareable_special_arg(args) {
        return false;
    }
    let pre_dd = match args.iter().position(|a| a.as_encoded_bytes() == b"--") {
        Some(p) => &args[..p],
        None => args,
    };
    for a in pre_dd {
        let b = a.as_encoded_bytes();
        if b == b"--stdin"
            || b.starts_with(b"--pathspec-from-file")
            || b.starts_with(b"-X")
            || b.starts_with(b"--exclude-from")
            || b.starts_with(b"--exclude-per-directory")
            || b == b"--help"
            || b == b"-h"
        {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy)]
enum Route {
    Walk,
    Diff,
    Render,
    WalkAndRender,
    WalkDiffRender,
}

#[derive(Default)]
struct RoutedArgs {
    walk: Vec<OsString>,
    diff: Vec<OsString>,
    render: Vec<OsString>,
}

impl RoutedArgs {
    fn push(&mut self, r: Route, tok: &OsString) {
        match r {
            Route::Walk => self.walk.push(tok.clone()),
            Route::Diff => {
                self.diff.push(tok.clone());
                self.render.push(tok.clone());
            }
            Route::Render => self.render.push(tok.clone()),
            Route::WalkAndRender => {
                self.walk.push(tok.clone());
                self.render.push(tok.clone());
            }
            Route::WalkDiffRender => {
                self.walk.push(tok.clone());
                self.diff.push(tok.clone());
                self.render.push(tok.clone());
            }
        }
    }
}

fn classify_two_token_flag(b: &[u8]) -> Option<Route> {
    match b {
        b"--glob" | b"--exclude" => Some(Route::Walk),
        b"--since" | b"--after" | b"--until" | b"--before" | b"--max-age" | b"--min-age"
        | b"--author" | b"--committer" | b"--grep" => Some(Route::WalkDiffRender),
        b"-I" | b"-O" | b"-l" | b"--diff-filter" => Some(Route::Diff),
        b"--date" => Some(Route::Render),
        _ => None,
    }
}

fn classify_single_token_flag(b: &[u8]) -> Option<Route> {
    match b {
        b"--all"
        | b"--branches"
        | b"--tags"
        | b"--remotes"
        | b"--not"
        | b"--no-min-parents"
        | b"--no-max-parents"
        | b"--exclude-first-parent-only"
        | b"--date-order"
        | b"--author-date-order"
        | b"--topo-order"
        | b"--full-history"
        | b"--dense"
        | b"--remove-empty"
        | b"--ancestry-path" => Some(Route::Walk),
        b"--first-parent"
        | b"--no-merges"
        | b"--merges"
        | b"-i"
        | b"--regexp-ignore-case"
        | b"--mailmap"
        | b"--no-mailmap"
        | b"--use-mailmap"
        | b"--no-use-mailmap"
        | b"--no-notes"
        | b"--all-match"
        | b"--invert-grep"
        | b"-F"
        | b"--fixed-strings"
        | b"-E"
        | b"--extended-regexp"
        | b"-P"
        | b"--perl-regexp"
        | b"--basic-regexp" => Some(Route::WalkDiffRender),
        b"--notes" => Some(Route::WalkAndRender),
        b"--pickaxe-all"
        | b"--no-renames"
        | b"--find-copies-harder"
        | b"-D"
        | b"--irreversible-delete"
        | b"-R"
        | b"--full-diff"
        | b"-w"
        | b"--ignore-all-space"
        | b"-b"
        | b"--ignore-space-change"
        | b"--ignore-space-at-eol"
        | b"--ignore-cr-at-eol"
        | b"--ignore-blank-lines"
        | b"--text"
        | b"-a"
        | b"--no-textconv"
        | b"--textconv"
        | b"--ext-diff"
        | b"--no-ext-diff"
        | b"--binary"
        | b"--patience"
        | b"--minimal"
        | b"--histogram"
        | b"--relative"
        | b"--no-relative"
        | b"--no-prefix"
        | b"--default-prefix"
        | b"-U"
        | b"--unified" => Some(Route::Diff),
        b"-p"
        | b"-u"
        | b"--patch"
        | b"-s"
        | b"--no-patch"
        | b"--raw"
        | b"--stat"
        | b"--numstat"
        | b"--shortstat"
        | b"--dirstat"
        | b"--summary"
        | b"--name-only"
        | b"--name-status"
        | b"--oneline"
        | b"--pretty"
        | b"--abbrev-commit"
        | b"--no-abbrev-commit"
        | b"--full-index"
        | b"--color"
        | b"--no-color"
        | b"--decorate"
        | b"--no-decorate"
        | b"--show-signature"
        | b"--no-show-signature"
        | b"-z"
        | b"--word-diff"
        | b"--color-moved"
        | b"--no-color-moved"
        | b"--submodule"
        | b"--compact-summary" => Some(Route::Render),
        _ if b.starts_with(b"--branches=")
            || b.starts_with(b"--tags=")
            || b.starts_with(b"--remotes=")
            || b.starts_with(b"--glob=")
            || b.starts_with(b"--exclude=")
            || b.starts_with(b"--min-parents=")
            || b.starts_with(b"--max-parents=")
            || b.starts_with(b"--ancestry-path=") =>
        {
            Some(Route::Walk)
        }
        _ if b.starts_with(b"--notes=") => Some(Route::WalkAndRender),
        _ if b.starts_with(b"--author=")
            || b.starts_with(b"--committer=")
            || b.starts_with(b"--grep=")
            || b.starts_with(b"--since=")
            || b.starts_with(b"--after=")
            || b.starts_with(b"--until=")
            || b.starts_with(b"--before=")
            || b.starts_with(b"--max-age=")
            || b.starts_with(b"--min-age=") =>
        {
            Some(Route::WalkDiffRender)
        }
        _ if b.starts_with(b"-M")
            || b.starts_with(b"--find-renames")
            || b.starts_with(b"-B")
            || b.starts_with(b"--break-rewrites")
            || b.starts_with(b"-C")
            || b.starts_with(b"--find-copies")
            || b.starts_with(b"-O")
            || b.starts_with(b"-I")
            || b.starts_with(b"--ignore-matching-lines=")
            || b.starts_with(b"--diff-algorithm=")
            || b.starts_with(b"--anchored=")
            || b.starts_with(b"--relative=")
            || b.starts_with(b"--src-prefix=")
            || b.starts_with(b"--dst-prefix=")
            || b.starts_with(b"-U")
            || b.starts_with(b"--unified=")
            || b.starts_with(b"--inter-hunk-context=")
            || b.starts_with(b"-l")
            || b.starts_with(b"--diff-filter=") =>
        {
            Some(Route::Diff)
        }
        _ if b.starts_with(b"--stat=")
            || b.starts_with(b"--dirstat=")
            || b.starts_with(b"--abbrev=")
            || b.starts_with(b"--color=")
            || b.starts_with(b"--decorate=")
            || b.starts_with(b"--date=")
            || b.starts_with(b"--word-diff=")
            || b.starts_with(b"--word-diff-regex=")
            || b.starts_with(b"--color-moved=")
            || b.starts_with(b"--submodule=") =>
        {
            Some(Route::Render)
        }
        _ => None,
    }
}

fn parse_bench_meta(mut target: MetaTarget, rest: &[OsString]) -> MetaCmd {
    const USAGE: &str =
        "usage: zgit [-C <dir>] [--git-dir <dir>] --bench [--json] [--min-speedup <X>] [repo]";
    let mut repo_arg: Option<OsString> = None;
    let mut i = 0usize;
    while i < rest.len() {
        let b = rest[i].as_encoded_bytes();
        if b == b"--json" {
            target.bench_json = true;
            i += 1;
        } else if b == b"--min-speedup" {
            let Some(v) = rest.get(i + 1).and_then(|s| s.to_str()) else {
                return MetaCmd::Invalid(USAGE);
            };
            let Ok(x) = v.parse::<f64>() else {
                return MetaCmd::Invalid(USAGE);
            };
            if !x.is_finite() || x <= 0.0 {
                return MetaCmd::Invalid(USAGE);
            }
            target.bench_min_speedup = Some(x);
            i += 2;
        } else if let Some(v_b) = b.strip_prefix(b"--min-speedup=") {
            let Ok(s) = std::str::from_utf8(v_b) else {
                return MetaCmd::Invalid(USAGE);
            };
            let Ok(x) = s.parse::<f64>() else {
                return MetaCmd::Invalid(USAGE);
            };
            if !x.is_finite() || x <= 0.0 {
                return MetaCmd::Invalid(USAGE);
            }
            target.bench_min_speedup = Some(x);
            i += 1;
        } else if b.starts_with(b"-") || repo_arg.is_some() {
            return MetaCmd::Invalid(USAGE);
        } else {
            repo_arg = Some(rest[i].clone());
            i += 1;
        }
    }
    if let Some(d) = repo_arg {
        target.global_args.push(OsString::from("-C"));
        target.global_args.push(d.clone());
        target.cwd_override.push(d);
    }
    MetaCmd::Bench(Box::new(target))
}

fn parse_cache_meta(rest: &[OsString]) -> MetaCmd {
    const USAGE: &str = "usage: zgit --cache [--status | --json | --gc | --warm [DIR...]]";
    match rest.first().map(|a| a.as_encoded_bytes()) {
        None => MetaCmd::Cache(CacheAction::Status { json: false }),
        Some(b"--status") if rest.len() == 1 => MetaCmd::Cache(CacheAction::Status { json: false }),
        Some(b"--json") if rest.len() == 1 => MetaCmd::Cache(CacheAction::Status { json: true }),
        Some(b"--status") if rest.len() == 2 && rest[1].as_encoded_bytes() == b"--json" => {
            MetaCmd::Cache(CacheAction::Status { json: true })
        }
        Some(b"--gc") if rest.len() == 1 => MetaCmd::Cache(CacheAction::Gc),
        Some(b"--warm") => {
            if rest[1..]
                .iter()
                .any(|d| d.as_encoded_bytes().starts_with(b"-"))
            {
                MetaCmd::Invalid(USAGE)
            } else {
                MetaCmd::Cache(CacheAction::Warm {
                    dirs: rest[1..].to_vec(),
                })
            }
        }
        _ => MetaCmd::Invalid(USAGE),
    }
}

fn parse_history_subcommand(
    mut subcmd_kind: HistorySubcmd,
    global_args: Vec<OsString>,
    cwd_override: Vec<OsString>,
    git_dir_override: Option<OsString>,
    cli_cfg: ConfigFacts,
    args: &[OsString],
) -> Option<LogPlan> {
    let is_log = matches!(subcmd_kind, HistorySubcmd::Log);
    let is_rev_list = matches!(subcmd_kind, HistorySubcmd::RevList { .. });
    let is_shortlog = matches!(subcmd_kind, HistorySubcmd::Shortlog);
    let (opt_slice, pathspecs, had_dashdash) =
        match args.iter().position(|a| a.as_encoded_bytes() == b"--") {
            Some(p) => (&args[..p], args[p + 1..].to_vec(), true),
            None => (args, Vec::new(), false),
        };

    let mut out = RoutedArgs::default();
    let mut positional_revs = Vec::new();
    let mut has_rev_generator = false;
    let mut rev_list_count = false;
    let mut rev_list_left_right = false;
    let mut s_needle: Option<Vec<u8>> = None;
    let mut g_needle: Option<Vec<u8>> = None;
    let mut pickaxe_regex = false;
    let mut ignore_case = false;
    let mut max_count: Option<usize> = None;
    let mut reverse = false;
    let mut first_parent = false;
    let mut explicit_no_textconv = false;
    let mut explicit_no_renames = false;
    let mut cli_rename_limit: Option<Result<i64, ()>> = cli_cfg.rename_limit;
    let mut force_index_off = cli_cfg.index_off;
    let mut cli_copy_count: u8 = 0;
    let mut has_reverse_diff = false;
    let mut has_merge_diff = is_log && cli_cfg.config_merge_diff;
    let mut explicit_no_diff_merges = false;
    let mut has_ignore_diff_flags = false;
    let mut has_grep = false;
    let mut grep_patterns: Vec<Vec<u8>> = Vec::new();
    let mut author_patterns: Vec<Vec<u8>> = Vec::new();
    let mut committer_patterns: Vec<Vec<u8>> = Vec::new();
    let mut all_match = false;
    let mut invert_grep = false;
    let mut cli_grep_mode: Option<u8> = None;
    let mut explicit_no_notes = false;
    let mut explicit_no_mailmap = false;
    let mut explicit_use_mailmap = false;
    let mut no_merges = false;
    let mut only_merges = false;
    let mut saw_parent_bound = false;
    let mut diff_filter_specs: Vec<Vec<u8>> = Vec::new();
    let mut has_full_diff = false;
    let mut min_commit_ts: Option<u64> = None;
    let mut max_commit_ts: Option<u64> = None;
    let mut has_since_bound = false;
    let mut has_until_bound = false;
    let mut skip_count: Option<usize> = None;
    let mut has_complex_walk = false;
    let mut has_bare_pretty = false;
    let mut has_explicit_notes_flag = false;
    let mut uses_custom_pretty_alias = false;
    let mut format_requests_notes = false;
    let mut non_head_revs = false;
    let mut follow = false;

    let mut i = 0usize;
    while i < opt_slice.len() {
        let arg = &opt_slice[i];
        let b = arg.as_encoded_bytes();

        if !b.starts_with(b"-") {
            non_head_revs |= b != b"HEAD";
            positional_revs.push(arg.clone());
            out.walk.push(arg.clone());
            i += 1;
            continue;
        }

        if b == b"--follow" {
            if !is_log {
                return None;
            }
            follow = true;
            out.walk.push(arg.clone());
            i += 1;
            continue;
        }

        if is_shortlog {
            if b == b"--group" {
                let val = opt_slice.get(i + 1)?;
                out.push(Route::Render, arg);
                out.push(Route::Render, val);
                i += 2;
                continue;
            }
            if matches!(
                b,
                b"-s"
                    | b"--summary"
                    | b"--no-summary"
                    | b"-n"
                    | b"--numbered"
                    | b"--no-numbered"
                    | b"-e"
                    | b"--email"
                    | b"--no-email"
                    | b"-c"
                    | b"--committer"
                    | b"--no-committer"
                    | b"--no-group"
                    | b"-w"
            ) || b.starts_with(b"--group=")
                || b.starts_with(b"-w")
                || (b.len() >= 2
                    && b[0] == b'-'
                    && b[1] != b'-'
                    && b[1..]
                        .iter()
                        .all(|c| matches!(c, b's' | b'n' | b'e' | b'c')))
            {
                out.push(Route::Render, arg);
                i += 1;
                continue;
            }
            if b.starts_with(b"--committer=") {
                return None;
            }
        }

        if is_rev_list
            && matches!(
                b,
                b"--count"
                    | b"--left-right"
                    | b"--header"
                    | b"--timestamp"
                    | b"--commit-header"
                    | b"--no-commit-header"
            )
        {
            rev_list_count |= b == b"--count";
            rev_list_left_right |= b == b"--left-right";
            out.push(Route::Render, arg);
            i += 1;
            continue;
        }

        if b == b"-S" || b == b"-G" {
            if !is_log || s_needle.is_some() || g_needle.is_some() {
                return None;
            }
            let val = opt_slice.get(i + 1)?;
            let slot = if b == b"-S" {
                &mut s_needle
            } else {
                &mut g_needle
            };
            *slot = Some(val.as_encoded_bytes().to_vec());
            out.push(Route::Diff, arg);
            out.push(Route::Diff, val);
            i += 2;
            continue;
        }
        if (b.starts_with(b"-S") || b.starts_with(b"-G")) && b.len() > 2 {
            if !is_log || s_needle.is_some() || g_needle.is_some() {
                return None;
            }
            let slot = if b[1] == b'S' {
                &mut s_needle
            } else {
                &mut g_needle
            };
            *slot = Some(b[2..].to_vec());
            out.push(Route::Diff, arg);
            i += 1;
            continue;
        }
        if b == b"--pickaxe-regex" {
            if !is_log {
                return None;
            }
            pickaxe_regex = true;
            out.push(Route::Diff, arg);
            i += 1;
            continue;
        }

        if (!is_shortlog && b == b"-n") || b == b"--max-count" {
            max_count = Some(parse_usize_bytes(opt_slice.get(i + 1)?.as_encoded_bytes())?);
            i += 2;
            continue;
        }
        if let Some(n_bytes) = (!is_shortlog)
            .then(|| b.strip_prefix(b"-n"))
            .flatten()
            .or_else(|| b.strip_prefix(b"--max-count="))
            .filter(|s| !s.is_empty())
        {
            max_count = Some(parse_usize_bytes(n_bytes)?);
            i += 1;
            continue;
        }
        if b.len() > 1 && b[1..].iter().all(u8::is_ascii_digit) {
            max_count = Some(parse_usize_bytes(&b[1..])?);
            i += 1;
            continue;
        }
        if b == b"--skip" {
            let val = opt_slice.get(i + 1)?;
            skip_count = Some(parse_usize_bytes(val.as_encoded_bytes())?);
            out.walk.push(arg.clone());
            out.walk.push(val.clone());
            i += 2;
            continue;
        }
        if let Some(s_bytes) = b.strip_prefix(b"--skip=") {
            skip_count = Some(parse_usize_bytes(s_bytes)?);
            out.walk.push(arg.clone());
            i += 1;
            continue;
        }
        if b == b"--reverse" {
            reverse = !reverse;
            non_head_revs = true;
            out.walk.push(arg.clone());
            i += 1;
            continue;
        }

        if matches!(b, b"-m" | b"-c" | b"--cc" | b"--no-diff-merges")
            || b.starts_with(b"--diff-merges")
        {
            if !is_log {
                return None;
            }
            out.push(Route::Diff, arg);
            if b == b"--diff-merges" {
                let val = opt_slice.get(i + 1)?;
                let vb = val.as_encoded_bytes();
                let is_off = matches!(vb, b"off" | b"none");
                has_merge_diff = !is_off;
                explicit_no_diff_merges = is_off;
                out.push(Route::Diff, val);
                i += 2;
            } else {
                let is_off = matches!(
                    b,
                    b"--no-diff-merges" | b"--diff-merges=off" | b"--diff-merges=none"
                );
                has_merge_diff = !is_off;
                explicit_no_diff_merges = is_off;
                i += 1;
            }
            continue;
        }

        if b.starts_with(b"--format=") || b.starts_with(b"--pretty=") {
            out.render.push(arg.clone());
            let fmt = &b[b.iter().position(|&c| c == b'=').unwrap() + 1..];
            let (notes, walk_dep) = scan_format_placeholders(fmt);
            if walk_dep {
                return None;
            }
            format_requests_notes |= notes;
            uses_custom_pretty_alias |= !is_known_safe_pretty_name(fmt) && !fmt.contains(&b'%');
            i += 1;
            continue;
        }

        if let Some(route) = classify_two_token_flag(b) {
            if !is_log && matches!(route, Route::Diff) {
                return None;
            }
            let val = opt_slice.get(i + 1)?;
            let vb = val.as_encoded_bytes();
            has_rev_generator |= matches!(b, b"--glob");
            non_head_revs |= matches!(route, Route::Walk | Route::WalkAndRender);
            has_complex_walk |= matches!(route, Route::Walk | Route::WalkAndRender)
                && !matches!(
                    b,
                    b"--since"
                        | b"--after"
                        | b"--max-age"
                        | b"--until"
                        | b"--before"
                        | b"--min-age"
                );
            match b {
                b"--grep" => {
                    has_grep = true;
                    grep_patterns.push(vb.to_vec());
                }
                b"--author" => author_patterns.push(vb.to_vec()),
                b"--committer" => committer_patterns.push(vb.to_vec()),
                b"--since" | b"--after" | b"--max-age" => {
                    has_since_bound = true;
                    min_commit_ts = parse_git_date_bound(vb, false, b == b"--max-age");
                }
                b"--until" | b"--before" | b"--min-age" => {
                    has_until_bound = true;
                    max_commit_ts = parse_git_date_bound(vb, true, b == b"--min-age");
                }
                b"--diff-filter" => {
                    diff_filter_specs.push(vb.to_vec());
                }
                _ => {}
            }
            has_ignore_diff_flags |= matches!(b, b"-I" | b"-O");
            if b == b"-l" {
                cli_rename_limit = Some(parse_git_i32_config(vb));
            }
            out.push(route, arg);
            out.push(route, val);
            i += 2;
            continue;
        }

        let route = classify_single_token_flag(b)?;
        if !is_log {
            if matches!(route, Route::Diff)
                || matches!(
                    b,
                    b"--mailmap"
                        | b"--no-mailmap"
                        | b"--use-mailmap"
                        | b"--no-use-mailmap"
                        | b"--notes"
                        | b"--show-signature"
                        | b"--no-show-signature"
                        | b"--decorate"
                        | b"--no-decorate"
                )
                || b.starts_with(b"--notes=")
                || b.starts_with(b"--decorate=")
                || (is_rev_list && (b.starts_with(b"--color") || b == b"--no-color"))
            {
                return None;
            }
            if matches!(route, Route::Render)
                && !matches!(
                    b,
                    b"--oneline" | b"--pretty" | b"--abbrev-commit" | b"--no-abbrev-commit" | b"-z"
                )
                && !b.starts_with(b"--abbrev=")
                && !b.starts_with(b"--date=")
            {
                return None;
            }
        }
        let is_in_mem_graph_walk_flag = matches!(
            b,
            b"--all" | b"--branches" | b"--tags" | b"--remotes" | b"--not" | b"--full-history"
        );
        has_rev_generator |= matches!(b, b"--all" | b"--branches" | b"--tags" | b"--remotes")
            || b.starts_with(b"--branches=")
            || b.starts_with(b"--tags=")
            || b.starts_with(b"--remotes=")
            || b.starts_with(b"--glob=");
        non_head_revs |= matches!(route, Route::Walk | Route::WalkAndRender)
            || matches!(b, b"--first-parent" | b"-P" | b"--perl-regexp");
        has_complex_walk |=
            matches!(route, Route::Walk | Route::WalkAndRender) && !is_in_mem_graph_walk_flag;
        first_parent |= b == b"--first-parent";
        no_merges |= b == b"--no-merges";
        only_merges |= b == b"--merges";
        saw_parent_bound |= matches!(b, b"--no-min-parents" | b"--no-max-parents")
            || b.starts_with(b"--min-parents=")
            || b.starts_with(b"--max-parents=");
        has_full_diff |= b == b"--full-diff";
        all_match |= b == b"--all-match";
        invert_grep |= b == b"--invert-grep";
        match b {
            b"--basic-regexp" => cli_grep_mode = Some(1),
            b"-E" | b"--extended-regexp" => cli_grep_mode = Some(2),
            b"-F" | b"--fixed-strings" => cli_grep_mode = Some(3),
            b"-P" | b"--perl-regexp" => cli_grep_mode = Some(4),
            b"--no-notes" => {
                explicit_no_notes = true;
                has_explicit_notes_flag = false;
            }
            b"--notes" => {
                explicit_no_notes = false;
                has_explicit_notes_flag = true;
            }
            b"--no-mailmap" | b"--no-use-mailmap" => {
                explicit_no_mailmap = true;
                explicit_use_mailmap = false;
            }
            b"--mailmap" | b"--use-mailmap" => {
                explicit_no_mailmap = false;
                explicit_use_mailmap = true;
            }
            _ => {}
        }
        if let Some(v) = b.strip_prefix(b"--grep=") {
            has_grep = true;
            grep_patterns.push(v.to_vec());
        } else if let Some(v) = b.strip_prefix(b"--author=") {
            author_patterns.push(v.to_vec());
        } else if let Some(v) = b.strip_prefix(b"--committer=") {
            committer_patterns.push(v.to_vec());
        } else if let Some(v) = b
            .strip_prefix(b"--since=")
            .or_else(|| b.strip_prefix(b"--after="))
        {
            has_since_bound = true;
            min_commit_ts = parse_git_date_bound(v, false, false);
        } else if let Some(v) = b.strip_prefix(b"--max-age=") {
            has_since_bound = true;
            min_commit_ts = parse_git_date_bound(v, false, true);
        } else if let Some(v) = b
            .strip_prefix(b"--until=")
            .or_else(|| b.strip_prefix(b"--before="))
        {
            has_until_bound = true;
            max_commit_ts = parse_git_date_bound(v, true, false);
        } else if let Some(v) = b.strip_prefix(b"--min-age=") {
            has_until_bound = true;
            max_commit_ts = parse_git_date_bound(v, true, true);
        } else if let Some(v) = b.strip_prefix(b"--diff-filter=") {
            diff_filter_specs.push(v.to_vec());
        } else if b.starts_with(b"--notes=") {
            explicit_no_notes = false;
            has_explicit_notes_flag = true;
        }
        ignore_case |= b == b"-i" || b == b"--regexp-ignore-case";
        has_reverse_diff |= b == b"-R";
        has_bare_pretty |= b == b"--pretty";
        explicit_no_textconv |= b == b"--no-textconv";
        if b == b"--no-renames" {
            explicit_no_renames = true;
        } else if b.starts_with(b"-M")
            || b.starts_with(b"--find-renames")
            || b.starts_with(b"-C")
            || b.starts_with(b"--find-copies")
        {
            explicit_no_renames = false;
        }
        if let Some(rest) = b.strip_prefix(b"-l") {
            cli_rename_limit = Some(parse_git_i32_config(rest));
        }
        has_ignore_diff_flags |= matches!(
            b,
            b"-w"
                | b"--ignore-all-space"
                | b"-b"
                | b"--ignore-space-change"
                | b"--ignore-space-at-eol"
                | b"--ignore-cr-at-eol"
                | b"--ignore-blank-lines"
                | b"--relative"
        ) || b.starts_with(b"-I")
            || b.starts_with(b"--ignore-matching-lines=")
            || b.starts_with(b"-O")
            || b.starts_with(b"--relative=")
            || b.starts_with(b"--word-diff-regex=");
        if b == b"--find-copies-harder" || b.starts_with(b"-CC") {
            cli_copy_count = cli_copy_count.saturating_add(2);
            force_index_off = true;
        } else if b.starts_with(b"-C") || b.starts_with(b"--find-copies") {
            cli_copy_count = cli_copy_count.saturating_add(1);
            force_index_off |= cli_copy_count >= 2 || (b != b"-C" && b != b"--find-copies");
        } else if b == b"--textconv"
            || b == b"--ext-diff"
            || b.starts_with(b"-B")
            || b.starts_with(b"--break-rewrites")
        {
            force_index_off = true;
        }
        out.push(route, arg);
        i += 1;
    }

    if is_rev_list {
        if (positional_revs.is_empty() && !has_rev_generator)
            || (rev_list_left_right && !rev_list_count)
        {
            return None;
        }
        subcmd_kind = HistorySubcmd::RevList {
            count_only: rev_list_count,
            left_right: rev_list_left_right,
        };
    } else if is_shortlog
        && positional_revs.is_empty()
        && !has_rev_generator
        && !std::io::stdin().is_terminal()
    {
        return None;
    }

    if (g_needle.is_some() && pickaxe_regex)
        || (no_merges && only_merges)
        || (saw_parent_bound && (no_merges || only_merges))
        || (has_merge_diff && !pathspecs.is_empty() && !first_parent)
        || (has_grep && (has_bare_pretty || has_explicit_notes_flag || uses_custom_pretty_alias))
        || (follow
            && (!had_dashdash
                || pathspecs.len() != 1
                || reverse
                || has_reverse_diff
                || skip_count.is_some_and(|k| k > 0)
                || has_complex_walk
                || has_merge_diff))
    {
        return None;
    }
    let (diff_filter_mask, diff_filter_neg_only) =
        crate::needle::eval_git_diff_filter_mask(&diff_filter_specs).ok()?;
    if diff_filter_neg_only && s_needle.is_none() && g_needle.is_none() {
        // Git 2.36..=2.50 (Debian 12, Ubuntu 24.04) left `revs->diff == 0` on negative-only
        // `--diff-filter=d` unless `-S`/`-G`/`-p` also enabled diff (`RelNotes/2.51.0.adoc`);
        // delegate standalone negative-only filters to stock `git` for cross-version parity.
        return None;
    }
    if skip_count.is_some_and(|k| k > 0)
        && (reverse || s_needle.is_some() || g_needle.is_some() || diff_filter_mask != 0)
    {
        non_head_revs = true;
        has_complex_walk = true;
    }

    let has_meta = (!grep_patterns.is_empty() && !invert_grep)
        || !author_patterns.is_empty()
        || !committer_patterns.is_empty();
    let has_diff_flt = diff_filter_mask != 0;
    let has_fast_walk_pred =
        (min_commit_ts.is_some() || max_commit_ts.is_some() || only_merges) && !has_complex_walk;
    let has_pure_count = rev_list_count && !has_complex_walk && pathspecs.is_empty();
    let (has_pickaxe, needle, pickaxe_kind) = match (s_needle, g_needle) {
        (Some(s), None) => (
            true,
            s,
            if pickaxe_regex {
                PickaxeKind::RegexS
            } else {
                PickaxeKind::LiteralS
            },
        ),
        (None, Some(g)) => (true, g, PickaxeKind::GrepG),
        (None, None) => {
            if pickaxe_regex || force_index_off {
                return None;
            }
            if !has_meta
                && !has_diff_flt
                && !has_fast_walk_pred
                && !has_pure_count
                && (!had_dashdash || pathspecs.is_empty() || has_complex_walk)
            {
                return None;
            }
            (false, Vec::new(), PickaxeKind::LiteralS)
        }
        (Some(_), Some(_)) => return None,
    };
    if follow && has_full_diff {
        return None;
    }
    if reverse && let Some(n) = max_count {
        out.walk.push(OsString::from(format!("-n{n}")));
    }

    Some(LogPlan {
        subcmd_kind,
        global_args,
        cwd_override,
        git_dir_override,
        cli_cfg,
        walk_args: out.walk,
        verify_diff_args: out.diff,
        render_args: out.render,
        positional_revs,
        is_plain_head_walk: !non_head_revs && pathspecs.is_empty(),
        is_plain_head_revs: !non_head_revs,
        pathspecs,
        had_dashdash,
        has_pickaxe,
        has_grep,
        needle,
        pickaxe_kind,
        grep_patterns,
        author_patterns,
        committer_patterns,
        all_match,
        invert_grep,
        cli_grep_mode,
        explicit_no_notes,
        explicit_no_mailmap,
        explicit_use_mailmap,
        no_merges,
        only_merges,
        render_full_history: false,
        diff_filter_mask,
        has_full_diff,
        min_commit_ts,
        max_commit_ts,
        has_since_bound,
        has_until_bound,
        skip_count,
        ignore_case,
        max_count,
        reverse,
        force_index_off,
        cli_copy_count,
        has_reverse_diff,
        has_merge_diff,
        explicit_no_diff_merges,
        has_ignore_diff_flags,
        explicit_no_textconv,
        explicit_no_renames,
        cli_rename_limit,
        uses_custom_pretty_alias,
        format_requests_notes,
        follow,
    })
}

const MIN_FAST_EPOCH_SECS: u64 = 946_684_800; // 2000-01-01T00:00:00Z (safely above Git approxidate's 1970s sanity floor)

fn parse_u32_fixed(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        v = v.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(v)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    if !(2000..=2099).contains(&y) || !(1..=12).contains(&m) || d == 0 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if d > max_d {
        return None;
    }
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj - era * 400;
    let mp = (m as i64) + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + (d as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Parses epoch, ISO-8601 (UTC, explicit offset, or local), slash/dot dates, and relative human
/// date strings (`"7 days ago"`, `"2 weeks ago"`, `"yesterday"`, `"today"`, `"now"`) into a
/// conservative `ZGITIDX1` commit-time bound. Stock `git log --no-walk=unsorted --stdin` still
/// receives the original `--since`/`--until` flag and enforces the exact second boundary.
pub fn parse_git_date_bound(raw: &[u8], is_upper_bound: bool, is_age_flag: bool) -> Option<u64> {
    let s = raw.trim_ascii();
    if s.is_empty() {
        return None;
    }
    if is_age_flag {
        if !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let ts = std::str::from_utf8(s).ok()?.parse::<u64>().ok()?;
        return (ts >= MIN_FAST_EPOCH_SECS).then_some(ts);
    }
    if let Some(rel) = parse_relative_git_date_bound(s, is_upper_bound) {
        return (rel >= MIN_FAST_EPOCH_SECS).then_some(rel);
    }
    if let Some(rest) = s.strip_prefix(b"@") {
        let end = rest
            .iter()
            .position(|b| b.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let digits = &rest[..end];
        if digits.is_empty() || digits.len() > 12 || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let tz = rest[end..].trim_ascii();
        if !tz.is_empty()
            && (tz.len() != 5
                || !matches!(tz[0], b'+' | b'-')
                || !tz[1..].iter().all(u8::is_ascii_digit))
        {
            return None;
        }
        let ts = std::str::from_utf8(digits).ok()?.parse::<u64>().ok()?;
        return (ts >= MIN_FAST_EPOCH_SECS).then_some(ts);
    }
    if s.iter().all(u8::is_ascii_digit) && (9..=12).contains(&s.len()) {
        let ts = std::str::from_utf8(s).ok()?.parse::<u64>().ok()?;
        return (ts >= MIN_FAST_EPOCH_SECS).then_some(ts);
    }
    if s.len() < 10 || !matches!(s[4], b'-' | b'/' | b'.') || s[7] != s[4] {
        return None;
    }
    let y = parse_u32_fixed(&s[0..4])? as i64;
    let m = parse_u32_fixed(&s[5..7])?;
    let d = parse_u32_fixed(&s[8..10])?;
    let days = days_from_civil(y, m, d)?;
    let utc_midnight = u64::try_from(days * 86_400).ok()?;
    if s.len() == 10 {
        let bound = if is_upper_bound {
            utc_midnight.saturating_add(40 * 3600)
        } else {
            utc_midnight.saturating_sub(16 * 3600)
        };
        return (bound >= MIN_FAST_EPOCH_SECS).then_some(bound);
    }
    if s[4] != b'-' || !matches!(s[10], b'T' | b't' | b' ') || s.len() < 16 || s[13] != b':' {
        return None;
    }
    let hh = parse_u32_fixed(&s[11..13])?;
    let mm = parse_u32_fixed(&s[14..16])?;
    let (ss, mut pos) = if s.get(16) == Some(&b':') {
        if s.len() < 19 {
            return None;
        }
        (parse_u32_fixed(&s[17..19])?, 19usize)
    } else {
        (0u32, 16usize)
    };
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut had_frac = false;
    if pos < s.len() && s[pos] == b'.' {
        pos += 1;
        let fstart = pos;
        while pos < s.len() && s[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == fstart {
            return None;
        }
        had_frac = true;
    }
    let tz = s[pos..].trim_ascii_start();
    if tz.is_empty() {
        // Local timestamp without explicit timezone: bracket across all civil timezones (`UTC-14..UTC+14` + DST).
        let raw_utc =
            u64::try_from(days * 86_400 + (hh as i64) * 3600 + (mm as i64) * 60 + (ss as i64))
                .ok()?;
        let bound = if is_upper_bound {
            raw_utc.saturating_add(16 * 3600 + 60)
        } else {
            raw_utc.saturating_sub(16 * 3600 + 60)
        };
        return (bound >= MIN_FAST_EPOCH_SECS).then_some(bound);
    }
    let offset_secs: i64 = if matches!(tz, b"Z" | b"z") {
        0
    } else if matches!(tz[0], b'+' | b'-') {
        let sign = if tz[0] == b'+' { 1i64 } else { -1i64 };
        let (th, tm) = match &tz[1..] {
            [a, b, b':', c, d] => (parse_u32_fixed(&[*a, *b])?, parse_u32_fixed(&[*c, *d])?),
            [a, b, c, d] => (parse_u32_fixed(&[*a, *b])?, parse_u32_fixed(&[*c, *d])?),
            [a, b] => (parse_u32_fixed(&[*a, *b])?, 0),
            _ => return None,
        };
        if th > 14 || tm > 59 {
            return None;
        }
        sign * ((th as i64) * 3600 + (tm as i64) * 60)
    } else {
        return None;
    };
    let raw_utc = days * 86_400 + (hh as i64) * 3600 + (mm as i64) * 60 + (ss as i64) - offset_secs;
    let ts = u64::try_from(raw_utc).ok()?;
    let adj = if !had_frac {
        ts
    } else if is_upper_bound {
        ts.saturating_add(1)
    } else {
        ts.saturating_sub(1)
    };
    (adj >= MIN_FAST_EPOCH_SECS).then_some(adj)
}

fn parse_relative_git_date_bound(s: &[u8], is_upper_bound: bool) -> Option<u64> {
    if s.len() > 64 || !s.is_ascii() || std::env::var_os("GIT_TEST_DATE_NOW").is_some() {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let lc: Vec<u8> = s
        .iter()
        .map(|&b| match b {
            b'.' | b'_' | b',' | b'-' => b' ',
            _ => b.to_ascii_lowercase(),
        })
        .collect();
    let toks: Vec<&[u8]> = lc
        .split(|&b| b.is_ascii_whitespace())
        .filter(|t| !t.is_empty())
        .collect();
    match toks.as_slice() {
        [b"now"] | [b"today"] => {
            return Some(if is_upper_bound {
                now.saturating_add(36 * 3600)
            } else {
                now.saturating_sub(36 * 3600)
            });
        }
        [b"yesterday"] => {
            return Some(if is_upper_bound {
                now.saturating_add(12 * 3600)
            } else {
                now.saturating_sub(60 * 3600)
            });
        }
        _ => {}
    }
    if toks.last().copied() != Some(b"ago") || toks.len() < 3 {
        return None;
    }
    let body = &toks[..toks.len() - 1];
    let mut lo_delta: u64 = 0;
    let mut hi_delta: u64 = 0;
    let mut idx = 0usize;
    while idx < body.len() {
        if body[idx] == b"and" {
            idx += 1;
            continue;
        }
        let d = body[idx];
        if d.is_empty() || (d.len() >= 3 && d[0] == b'0') || !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let qty = std::str::from_utf8(d).ok()?.parse::<u64>().ok()?;
        if qty == 0 || qty > 100_000 {
            return None;
        }
        let unit = *body.get(idx + 1)?;
        let (u_min_secs, u_max_secs): (u64, u64) = match unit {
            b"second" | b"seconds" => (1, 1),
            b"minute" | b"minutes" => (60, 60),
            b"hour" | b"hours" => (3600, 3600),
            b"day" | b"days" => (86_400, 86_400),
            b"week" | b"weeks" => (7 * 86_400, 7 * 86_400),
            b"month" | b"months" => (27 * 86_400, 32 * 86_400),
            b"year" | b"years" => (364 * 86_400, 367 * 86_400),
            _ => return None,
        };
        lo_delta = lo_delta.checked_add(qty.checked_mul(u_min_secs)?)?;
        hi_delta = hi_delta.checked_add(qty.checked_mul(u_max_secs)?)?;
        idx += 2;
    }
    if is_upper_bound {
        // `--until="N units ago"` -> conservative upper cutoff `>=` Git's exact cutoff
        Some(now.saturating_sub(lo_delta).saturating_add(36 * 3600))
    } else {
        // `--since="N units ago"` -> conservative lower cutoff `<=` Git's exact cutoff
        Some(now.saturating_sub(hi_delta).saturating_sub(36 * 3600))
    }
}

/// Single-pass `%`-placeholder scanner returning `(mentions_notes, uses_walk_dependent)`.
pub fn scan_format_placeholders(fmt: &[u8]) -> (bool, bool) {
    let (mut notes, mut walk_dep, mut i) = (false, false, 0usize);
    while i + 1 < fmt.len() {
        if fmt[i] == b'%' {
            let mut j = i + 1;
            if fmt[j] == b'%' {
                i += 2;
                continue;
            }
            while j < fmt.len() && matches!(fmt[j], b'+' | b'-' | b' ') {
                j += 1;
            }
            if j < fmt.len() {
                notes |= fmt[j] == b'N';
                walk_dep |= matches!(fmt[j], b'm' | b'S');
            }
        }
        i += 1;
    }
    (notes, walk_dep)
}

pub(crate) fn is_known_safe_pretty_name(fmt: &[u8]) -> bool {
    matches!(
        fmt,
        b"oneline"
            | b"short"
            | b"medium"
            | b"full"
            | b"fuller"
            | b"reference"
            | b"email"
            | b"raw"
            | b"mboxrd"
    ) || fmt.starts_with(b"format:")
        || fmt.starts_with(b"tformat:")
}

fn parse_usize_bytes(b: &[u8]) -> Option<usize> {
    let v = std::str::from_utf8(b).ok()?.parse::<i32>().ok()?;
    usize::try_from(v).ok()
}

#[inline]
pub fn slice_os(s: &OsString, start: usize) -> OsString {
    unsafe { OsString::from_encoded_bytes_unchecked(s.as_encoded_bytes()[start..].to_vec()) }
}
