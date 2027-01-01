//! Unified Git configuration facts, INI/CLI key validation, and `[include]`/`[includeIf]` flags.

use std::{path::PathBuf, sync::OnceLock};

use super::{
    has_any_prefix,
    history::{is_known_safe_pretty_name, scan_format_placeholders},
    in_words,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ColDelta(u8);

impl ColDelta {
    #[inline]
    pub fn then(self, next: Self) -> Self {
        let en = if (next.0 & 0x03) != 0 { next.0 & 0x03 } else { self.0 & 0x03 };
        let lay = if (next.0 & 0x0c) != 0 { next.0 & 0x0c } else { self.0 & 0x0c };
        Self(en | lay)
    }

    #[inline]
    pub fn may_enable_columns(self, allow_auto: bool) -> bool {
        let en = self.0 & 0x03; // 0=unset(never), 1=never, 2=auto, 3=always
        let lay = (self.0 >> 2) & 0x03; // 0=unset(column), 1=plain, 2=column/row
        lay != 1 && (en == 3 || (allow_auto && en == 2))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
    pub col_tag: ColDelta,
    pub col_branch: ColDelta,
    pub log_enc_non_utf8: Option<bool>,
    pub commit_enc_non_utf8: Option<bool>,
    pub custom_log_encoding: bool,
    pub log_show_signature: bool,
    pub log_show_root_false: bool,
    pub has_log_date_cfg: bool,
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
const CFG_SET_LOG_ENC: u32 = 1 << 7;
const CFG_SET_SUBMOD_RECURSE: u32 = 1 << 10;
const CFG_SET_BRANCH_SORT: u32 = 1 << 11;
const CFG_SET_SHOW_SIG: u32 = 1 << 12;
const CFG_SET_COLOR_ALWAYS: u32 = 1 << 13;
const CFG_SET_SHOW_ROOT: u32 = 1 << 14;

#[inline]
pub fn mix_config_bytes(h: &mut u64, tag: &[u8], val: &[u8]) {
    let mut x = (*h).wrapping_add(0x9e37_79b9_7f4a_7c15);
    for &b in tag.iter().chain([&0xffu8]).chain(val.iter()) {
        x = (x ^ (b as u64)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    *h = x ^ (x >> 31);
}

#[inline]
pub(crate) fn parse_git_int_config(raw: &[u8]) -> Result<i64, ()> {
    let s = raw.trim_ascii_start();
    let (digits, mult) = match (*s.last().ok_or(())?).to_ascii_lowercase() {
        b'k' => (&s[..s.len() - 1], 1024i64),
        b'm' => (&s[..s.len() - 1], 1024i64 * 1024),
        b'g' => (&s[..s.len() - 1], 1024i64 * 1024 * 1024),
        _ => (s, 1i64),
    };
    let (neg, d) = digits
        .strip_prefix(b"-")
        .map_or((false, digits.strip_prefix(b"+").unwrap_or(digits)), |d| (true, d));
    if d.is_empty() {
        return Err(());
    }
    let u = if let Some(hex) = d.strip_prefix(b"0x").or_else(|| d.strip_prefix(b"0X")) {
        (!hex.is_empty() && hex.iter().all(u8::is_ascii_hexdigit))
            .then(|| i64::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok())
            .flatten()
    } else if d.len() > 1 && d[0] == b'0' {
        d.iter()
            .all(|&b| (b'0'..=b'7').contains(&b))
            .then(|| i64::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok())
            .flatten()
    } else {
        d.iter()
            .all(u8::is_ascii_digit)
            .then(|| std::str::from_utf8(d).ok()?.parse().ok())
            .flatten()
    };
    let u = u.and_then(|n| n.checked_mul(mult)).ok_or(())?;
    Ok(if neg { -u } else { u })
}

#[inline]
pub(super) fn parse_git_i32_config(raw: &[u8]) -> Result<i64, ()> {
    i32::try_from(parse_git_int_config(raw)?).map(|v| v as i64).map_err(|_| ())
}

#[inline]
fn is_ident_bytes(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
}

fn expand_tilde_utf8(val_raw: &[u8], allow_bare_tilde: bool) -> Option<PathBuf> {
    if val_raw.starts_with(b"%(") || val_raw.starts_with(b":(") {
        return None;
    }
    let home_slash = val_raw.starts_with(b"~/") || (cfg!(windows) && val_raw.starts_with(b"~\\"));
    if val_raw.starts_with(b"~") && !(allow_bare_tilde && val_raw == b"~") && !home_slash {
        return None;
    }
    let s = std::str::from_utf8(val_raw).ok()?;
    if s == "~" {
        return crate::sys::user_home_dir();
    }
    if home_slash {
        let home = crate::sys::user_home_dir()?;
        let rest = s[2..].trim_start_matches(|c| c == '/' || (cfg!(windows) && c == '\\'));
        let rel = std::path::Path::new(rest);
        if !crate::sys::is_clean_tilde_rel_path(rel) {
            return None;
        }
        return Some(if rest.is_empty() { home } else { home.join(rel) });
    }
    Some(PathBuf::from(s))
}

fn is_nonbool_config_key(section: &[u8], subsec: Option<&[u8]>, key: &[u8]) -> bool {
    const CORE_NONBOOL: &str = "
        abbrev editor pager askpass excludesfile attributesfile hookspath notesref commentchar
        commentstring whitespace worktree checkstat checkroundtripencoding createobject disambiguate
        eol sharedrepository fsync fsyncmethod compression loosecompression packedgitlimit
        packedgitwindowsize bigfilethreshold deltabasecachelimit maxtreedepth alternaterefscommand
        alternaterefsprefixes
    ";
    const DIFF_NONBOOL: &str = "
        srcprefix dstprefix external orderfile algorithm submodule wserrorhighlight colormovedws
        dirstat renamelimit context statgraphwidth statnamewidth interhunkcontext ignoresubmodules
        wordregex
    ";
    let has_subsec = subsec.is_some();
    match (section, has_subsec, key) {
        (b"diff", true, _) if subsec == Some(b"color") => true,
        (b"core", false, k) => in_words(k, CORE_NONBOOL),
        (b"diff", false, k) => in_words(k, DIFF_NONBOOL),
        (
            b"diff",
            true,
            b"command" | b"textconv" | b"xfuncname" | b"wordregex" | b"funcname" | b"algorithm",
        )
        | (b"color", true, _)
        | (b"column" | b"pretty", _, _)
        | (b"user" | b"author" | b"committer", false, b"name" | b"email")
        | (b"attr", false, b"tree")
        | (b"push", false, b"default")
        | (b"fetch", false, b"negotiationalgorithm")
        | (b"branch", false, b"autosetuprebase" | b"sort")
        | (b"tag", false, b"sort")
        | (b"grep", false, b"patterntype")
        | (b"mailmap", false, b"file" | b"blob")
        | (b"notes", false, b"displayref")
        | (b"i18n", false, b"commitencoding" | b"logoutputencoding")
        | (b"commitgraph", false, b"generationversion" | b"changedpathsversion")
        | (b"index", false, b"version")
        | (b"pack", false, b"packsizelimit" | b"compression")
        | (b"include" | b"includeif", _, b"path") => true,
        (b"format", false, k) => in_words(
            k,
            "pretty subjectprefix outputdirectory signature signaturefile from notes coverfromdescription",
        ),
        (b"log", false, k) => in_words(k, "date diffmerges excludedecoration initialdecorationset"),
        _ => false,
    }
}

impl ConfigFacts {
    #[inline]
    fn require(&mut self, ok: bool) {
        self.passthrough_only |= !ok;
    }

    #[inline]
    fn parse_bool(&mut self, val: &[u8]) -> Option<bool> {
        is_valid_git_bool(val).then(|| is_truthy(val)).or_else(|| {
            self.passthrough_only = true;
            None
        })
    }

    #[inline]
    fn parse_masked_bool(&mut self, val: &[u8], bit: u32) -> Option<bool> {
        let b = self.parse_bool(val)?;
        self.set_mask |= bit;
        Some(b)
    }

    #[inline]
    fn apply_color_slot(&mut self, bit: u8, val: &[u8]) {
        if !is_valid_color_val(val) {
            self.passthrough_only = true;
        } else if bit != 0 {
            self.color_always_mask = if val == b"always" {
                self.color_always_mask | bit
            } else {
                self.color_always_mask & !bit
            };
            self.color_set_mask |= bit;
            self.set_mask |= CFG_SET_COLOR_ALWAYS;
        }
    }

    #[inline]
    pub fn color_always(&self) -> bool {
        self.color_always_mask != 0
    }

    pub fn effective_precompose_unicode(&self) -> bool {
        self.precompose_unicode.unwrap_or(cfg!(target_os = "macos"))
    }

    pub fn apply_entry_opt(
        &mut self,
        sec: &[u8],
        subsec: Option<&[u8]>,
        key: &[u8],
        val_opt: Option<&[u8]>,
    ) {
        const CORE_BOOL_KEYS: &str = "
            filemode symlinks ignorecase trustctime preferstat prefersymlinkrefs warnambiguousrefs
            commitgraph multipackindex usereplacerefs quotepath sparsecheckout sparsecheckoutcone
            protectntfs protecthfs preloadindex fscache untrackedcache splitindex hidedotfiles
        ";
        const FSYNC_ITEMS: &str = "loose-object pack pack-metadata commit-graph index objects reference derived-metadata all none";
        const CORE_NONNEG: &str =
            "packedgitlimit packedgitwindowsize bigfilethreshold deltabasecachelimit";
        const DIFF_MERGES_VALS: &str =
            "off none on 1 first-parent separate m combined c dense-combined cc remerge r";
        const LOG_DATE_VALS: &str = "
            relative iso iso8601 iso-local iso-strict iso8601-strict iso-strict-local rfc rfc2822
            rfc-local short short-local local default default-local human human-local raw raw-local
            unix auto:human
        ";
        const DIFF_BOOL_KEYS: &str = "
            noprefix mnemonicprefix indentheuristic compactionheuristic autorefreshindex
            suppressblankempty trustexitcode relative
        ";

        let (has_sub, is_vless, val_raw) =
            (subsec.is_some(), val_opt.is_none(), val_opt.unwrap_or(b"true"));
        mix_config_bytes(&mut self.config_hash, sec, &[u8::from(has_sub), u8::from(is_vless)]);
        if let Some(sub) = subsec {
            mix_config_bytes(&mut self.config_hash, b"subsec", sub);
        }
        mix_config_bytes(&mut self.config_hash, key, val_raw);

        let mut val_stack = [0u8; 64];
        let val_heap: Vec<u8>;
        let val = match lc_into(&mut val_stack, val_raw) {
            Some(v) => v,
            None => {
                val_heap = val_raw.iter().map(u8::to_ascii_lowercase).collect();
                &val_heap
            }
        };

        // `config_error_nonbool`: valueless non-boolean keys fail with exit 128 in Git.
        if is_vless && is_nonbool_config_key(sec, subsec, key) {
            self.passthrough_only = true;
            return;
        }
        let i32_in = |s: &[u8], lo: i64, hi: i64| {
            parse_git_i32_config(s).is_ok_and(|n| (lo..=hi).contains(&n))
        };

        match sec {
            b"include" | b"includeif" => self.saw_include = true,
            b"trace2" if !val.is_empty() && !matches!(val, b"false" | b"0") => {
                self.has_trace2 = true
            }
            // Honored in v0 repositories too: Git enables it without bumping the format version.
            b"extensions" if !has_sub && key == b"worktreeconfig" => {
                if let Some(b) = self.parse_bool(val) {
                    self.worktree_config = b;
                }
            }
            b"extensions" => {
                self.saw_v1_extension = true;
                self.require(self.repo_fmt_ver != Some(0));
                match key {
                    _ if has_sub => self.passthrough_only = true,
                    b"objectformat" if val == b"sha1" => {}
                    b"refstorage" if val == b"files" => {}
                    b"refstorage" if val == b"reftable" => self.is_reftable = true,
                    b"relativeworktrees" | b"preciousobjects" => {
                        self.require(is_valid_git_bool(val))
                    }
                    b"noop" | b"noop-v1" => {}
                    _ => self.passthrough_only = true,
                }
            }
            b"remote" => {
                self.passthrough_only |= (key == b"promisor" && is_truthy(val))
                    || (key == b"partialclonefilter" && !val.is_empty())
            }
            b"core" if !has_sub && key == b"repositoryformatversion" => match val {
                b"0" => {
                    self.repo_fmt_ver = Some(0);
                    self.require(!self.saw_v1_extension);
                }
                b"1" => self.repo_fmt_ver = Some(1),
                _ => self.passthrough_only = true,
            },
            b"core" if !has_sub => match key {
                b"bare" => {
                    if let Some(b) = self.parse_bool(val) {
                        self.set_bare(b);
                    }
                }
                b"precomposeunicode" => {
                    self.precompose_unicode = self.parse_bool(val).or(self.precompose_unicode)
                }
                k if in_words(k, CORE_BOOL_KEYS) => self.require(
                    (k == b"hidedotfiles" && val == b"dotgitonly") || is_valid_git_bool(val),
                ),
                b"createobject" => self.require(matches!(val_raw, b"link" | b"rename")),
                b"fsyncobjectfiles" | b"maxtreedepth" => self.passthrough_only = true,
                b"fsyncmethod" => {
                    self.require(matches!(val_raw, b"fsync" | b"writeout-only" | b"batch"))
                }
                b"fsync" => self.require(val_raw.split(|&c| c == b',').all(|p| {
                    in_words(
                        p.trim_ascii().strip_prefix(b"-").unwrap_or(p.trim_ascii()),
                        FSYNC_ITEMS,
                    )
                })),
                b"checkstat" => self.require(matches!(val, b"default" | b"minimal")),
                b"safecrlf" => self.require(is_valid_git_bool(val) || val == b"warn"),
                b"autocrlf" => self.require(is_valid_git_bool(val) || val == b"input"),
                b"logallrefupdates" => self.require(is_valid_git_bool(val) || val == b"always"),
                b"disambiguate" => {
                    self.require(in_words(val, "none commit committish tree treeish blob"))
                }
                k if in_words(k, CORE_NONNEG) => {
                    self.require(parse_git_int_config(val_raw).is_ok_and(|n| n >= 0))
                }
                b"compression" | b"loosecompression" => self.require(i32_in(val_raw, -1, 9)),
                b"commentchar" | b"commentstring" => self.require(
                    !val_raw.is_empty()
                        && (key != b"commentchar" || val == b"auto" || val_raw.len() == 1),
                ),
                b"excludesfile" | b"hookspath" => self.require(
                    !val_raw.starts_with(b"~") || val_raw == b"~" || val_raw.starts_with(b"~/"),
                ),
                b"whitespace" => {
                    const WS_RULES: &str = "blank-at-eol space-before-tab indent-with-non-tab tab-in-indent blank-at-eof cr-at-eol trailing-space";
                    let (mut tab_in, mut non_tab, mut ok) = (false, false, true);
                    for p in
                        val.split(|&c| c == b',').map(|s| s.trim_ascii()).filter(|s| !s.is_empty())
                    {
                        match p {
                            b"tab-in-indent" | b"-tab-in-indent" => tab_in = !p.starts_with(b"-"),
                            b"indent-with-non-tab" | b"-indent-with-non-tab" => {
                                non_tab = !p.starts_with(b"-")
                            }
                            _ if p.starts_with(b"tabwidth=") => {
                                let tw = &p[9..];
                                ok &= !tw.is_empty()
                                    && tw.iter().all(u8::is_ascii_digit)
                                    && std::str::from_utf8(tw)
                                        .ok()
                                        .and_then(|s| s.parse::<u32>().ok())
                                        .is_some_and(|n| (1..=63).contains(&n));
                            }
                            _ => {
                                let base = p.strip_prefix(b"-").unwrap_or(p);
                                ok &= in_words(base, WS_RULES);
                            }
                        }
                    }
                    self.require(ok && !(tab_in && non_tab));
                }
                b"abbrev" => self.require(
                    in_words(val, "auto false no off")
                        || val.is_empty()
                        || parse_git_int_config(val_raw).is_ok_and(|n| (4..=40).contains(&n)),
                ),
                b"worktree" if !val.is_empty() => self.has_custom_worktree = true,
                b"notesref" if !val_raw.is_empty() => self.has_notes_cfg = true,
                b"attributesfile" if val_raw.is_empty() => self.attributes_file = None,
                b"attributesfile" => match expand_tilde_utf8(val_raw, false) {
                    Some(p) => self.attributes_file = Some(p),
                    None => self.passthrough_only = true,
                },
                _ => {}
            },
            b"feature" if !has_sub && matches!(key, b"experimental" | b"manyfiles") => {
                self.require(is_valid_git_bool(val))
            }
            b"commitgraph" if !has_sub => match key {
                b"generationversion" | b"changedpathsversion" => {
                    self.require(matches!(val_raw, b"1" | b"2"))
                }
                b"readchangedpaths" | b"writechangedpaths" => self.require(is_valid_git_bool(val)),
                _ => {}
            },
            b"index" if !has_sub => match key {
                b"version" => self.require(matches!(val, b"2" | b"3" | b"4")),
                b"sparse" | b"skiphash" => self.require(is_valid_git_bool(val)),
                b"threads" => self.require(is_valid_git_bool(val) || i32_in(val_raw, 0, i64::MAX)),
                _ => {}
            },
            b"gc" if !has_sub && key == b"writecommitgraph" => self.require(is_valid_git_bool(val)),
            b"fetch" if !has_sub => match key {
                b"writecommitgraph" => self.require(is_valid_git_bool(val)),
                b"negotiationalgorithm" => {
                    self.require(in_words(val, "consecutive skipping noop default"))
                }
                _ => {}
            },
            b"user" if !has_sub && key == b"useconfigonly" => self.require(is_valid_git_bool(val)),
            b"push" if !has_sub && key == b"default" => {
                self.require(in_words(val_raw, "nothing matching simple upstream tracking current"))
            }
            b"branch" if !has_sub => match key {
                b"autosetupmerge" => self
                    .require(is_valid_git_bool(val) || in_words(val_raw, "always inherit simple")),
                b"autosetuprebase" => self.require(
                    is_valid_git_bool(val) || in_words(val_raw, "never local remote always"),
                ),
                b"sort" => {
                    (self.has_branch_sort, self.set_mask) =
                        (!val_raw.is_empty(), self.set_mask | CFG_SET_BRANCH_SORT)
                }
                _ => {}
            },
            b"pack" if !has_sub => match key {
                b"packsizelimit" => {
                    self.require(parse_git_int_config(val_raw).is_ok_and(|n| n >= 0))
                }
                b"compression" => self.require(i32_in(val_raw, -1, 9)),
                b"usesparse"
                | b"readreverseindex"
                | b"usebitmapboundarytraversal"
                | b"usepathwalk" => self.require(is_valid_git_bool(val)),
                _ => {}
            },
            b"sparse" if !has_sub && key == b"expectfilesoutsideofpatterns" => {
                self.require(is_valid_git_bool(val))
            }
            b"pager" if !has_sub => {
                if key == b"color" {
                    self.require(is_valid_git_bool(val));
                } else {
                    self.has_pager_subcmd_cfg |= !is_valid_git_bool(val) || is_truthy(val);
                }
            }
            b"advice" if !has_sub => self.require(is_valid_git_bool(val)),
            b"submodule" if !has_sub => match key {
                b"recurse" => {
                    if let Some(b) = self.parse_masked_bool(val, CFG_SET_SUBMOD_RECURSE) {
                        self.submodule_recurse = b;
                    }
                }
                b"propagatebranches" => self.require(is_valid_git_bool(val)),
                _ => {}
            },
            b"color" if !has_sub => {
                if key == b"pager" {
                    self.require(is_valid_git_bool(val));
                } else {
                    let bit = match key {
                        b"ui" => 1,
                        b"diff" => 2,
                        b"showbranch" => 4,
                        b"decorate" => 8,
                        b"grep" => 16,
                        b"status" => 32,
                        b"branch" => 64,
                        _ => 0,
                    };
                    self.apply_color_slot(bit, val);
                }
            }
            b"color" if has_sub => self.require(is_valid_git_color_spec(val_raw)),
            b"log" if key == b"follow" => self.require(is_valid_git_bool(val) && !is_truthy(val)),
            b"log" if key == b"diffmerges" => {
                if !in_words(val_raw, DIFF_MERGES_VALS) {
                    self.passthrough_only = true;
                } else {
                    self.config_merge_diff |= !matches!(val_raw, b"off" | b"none");
                }
            }
            b"log" if !has_sub => match key {
                b"mailmap" => {
                    if let Some(b) = self.parse_masked_bool(val, CFG_SET_MAILMAP) {
                        self.log_mailmap_off = !b;
                    }
                }
                b"showsignature" => {
                    if let Some(b) = self.parse_masked_bool(val, CFG_SET_SHOW_SIG) {
                        self.log_show_signature = b;
                    }
                }
                b"abbrevcommit" => self.require(is_valid_git_bool(val)),
                b"showroot" => {
                    if let Some(b) = self.parse_masked_bool(val, CFG_SET_SHOW_ROOT) {
                        self.log_show_root_false = !b;
                    }
                }
                b"decorate" => {
                    self.require(is_valid_git_bool(val) || in_words(val, "short full auto no"))
                }
                b"date" => {
                    self.has_log_date_cfg = true;
                    self.require(
                        in_words(val_raw, LOG_DATE_VALS)
                            || has_any_prefix(val_raw, &[b"format:", b"format-local:"]),
                    )
                }
                _ => {}
            },
            b"grep" if !has_sub => match key {
                b"patterntype" => {
                    let pt = ["default", "basic", "extended", "fixed", "perl"]
                        .iter()
                        .position(|p| p.as_bytes() == val_raw)
                        .map(|i| i as u8);
                    self.require(pt.is_some());
                    self.grep_pattern_type = pt;
                }
                b"extendedregexp" => {
                    if let Some(b) = self.parse_masked_bool(val, CFG_SET_GREP_EXT) {
                        self.grep_extended = b;
                    }
                }
                b"ignorecase" => {
                    if let Some(b) = self.parse_masked_bool(val, CFG_SET_GREP_ICASE) {
                        self.grep_icase = b;
                    }
                }
                b"column" | b"linenumber" | b"fullname" | b"fallbacktonoindex" => {
                    self.require(is_valid_git_bool(val))
                }
                b"threads" => self.require(i32_in(val_raw, 0, i64::MAX)),
                _ => {}
            },
            b"mailmap" if key == b"file" => {
                if val_raw.is_empty() {
                    self.mailmap_file = None;
                } else if let Some(p) = expand_tilde_utf8(val_raw, true) {
                    (self.has_mailmap_cfg, self.mailmap_file) = (true, Some(p));
                } else {
                    self.passthrough_only = true;
                }
            }
            b"mailmap" if key == b"blob" && !val_raw.is_empty() => self.has_mailmap_cfg = true,
            b"notes" if key == b"displayref" && !val_raw.is_empty() => self.has_notes_cfg = true,
            b"tag" if !has_sub => match key {
                b"sort" => {
                    (self.has_tag_sort, self.set_mask) =
                        (!val_raw.is_empty(), self.set_mask | CFG_SET_TAG_SORT)
                }
                b"gpgsign" | b"forcesignannotated" => self.require(is_valid_git_bool(val)),
                _ => {}
            },
            b"column" if !has_sub && matches!(key, b"ui" | b"tag" | b"branch") => {
                match parse_git_column_delta(val_raw) {
                    Err(()) => self.passthrough_only = true,
                    Ok(d) => match key {
                        b"ui" => {
                            self.col_tag = self.col_tag.then(d);
                            self.col_branch = self.col_branch.then(d);
                        }
                        b"tag" => self.col_tag = self.col_tag.then(d),
                        _ => self.col_branch = self.col_branch.then(d),
                    },
                }
            }
            b"i18n" if !has_sub && matches!(key, b"logoutputencoding" | b"commitencoding") => {
                let is_utf8 = matches!(val, b"" | b"utf-8" | b"utf8");
                if key == b"logoutputencoding" {
                    self.log_enc_non_utf8 = (!val.is_empty()).then_some(!is_utf8);
                } else {
                    self.commit_enc_non_utf8 = Some(!is_utf8);
                }
                self.custom_log_encoding = self
                    .log_enc_non_utf8
                    .unwrap_or_else(|| self.commit_enc_non_utf8.unwrap_or(false));
                self.set_mask |= CFG_SET_LOG_ENC;
            }
            b"diff" if !has_sub => match key {
                b"color" => self.apply_color_slot(2, val),
                b"external" | b"orderfile" if !val.is_empty() => self.passthrough_only = true,
                b"algorithm" => {
                    self.require(in_words(val, "myers default minimal patience histogram"))
                }
                b"submodule" => self.require(matches!(val_raw, b"short" | b"log" | b"diff")),
                b"colormoved" => self.require(
                    is_valid_git_bool(val)
                        || in_words(
                            val_raw,
                            "no default plain blocks zebra dimmed-zebra dimmed_zebra",
                        ),
                ),
                b"wserrorhighlight" => self.require(
                    val_raw.is_empty()
                        || val_raw
                            .split(|&c| c == b',')
                            .all(|p| in_words(p, "context old new all default none")),
                ),
                k if in_words(k, DIFF_BOOL_KEYS) => {
                    self.require(is_valid_git_bool(val) && !(k == b"relative" && is_truthy(val)))
                }
                b"ignoresubmodules" => self.require(val_raw == b"none"),
                b"colormovedws" => {
                    let (mut saw_ind, mut saw_ws, mut ok) = (false, false, true);
                    for part in val_raw.split(|&c| c == b',') {
                        match part.trim_ascii() {
                            b"no" => (saw_ind, saw_ws) = (false, false),
                            b"allow-indentation-change" => saw_ind = true,
                            p if in_words(
                                p,
                                "ignore-space-at-eol ignore-space-change ignore-all-space",
                            ) =>
                            {
                                saw_ws = true
                            }
                            _ => ok = false,
                        }
                    }
                    self.require(ok && !(saw_ind && saw_ws));
                }
                b"dirstat" => self.require(
                    val_raw.is_empty()
                        || val_raw.split(|&c| c == b',').all(|p| {
                            in_words(p, "changes lines files cumulative noncumulative")
                                || (!p.is_empty()
                                    && p[0].is_ascii_digit()
                                    && p.iter().all(|&b| b.is_ascii_digit() || b == b'.')
                                    && p.iter().filter(|&&b| b == b'.').count() <= 1)
                        }),
                ),
                b"renames" => {
                    let copies = matches!(val, b"copies" | b"copy");
                    if !is_valid_git_bool(val) && !copies {
                        self.passthrough_only = true;
                    } else {
                        (self.renames_copies, self.set_mask) =
                            (copies, self.set_mask | CFG_SET_RENAMES);
                    }
                }
                b"renamelimit" => {
                    let parsed = parse_git_i32_config(val_raw);
                    self.require(parsed.is_ok());
                    self.rename_limit = Some(parsed);
                }
                b"context" | b"statgraphwidth" | b"statnamewidth" | b"interhunkcontext" => {
                    self.require(i32_in(val_raw, 0, i64::MAX))
                }
                _ => {}
            },
            b"diff" if subsec == Some(b"color") => self.require(is_valid_git_color_spec(val_raw)),
            b"diff" if has_sub => match key {
                b"command" if !val.is_empty() => self.passthrough_only = true,
                b"binary" | b"cachetextconv" | b"trustexitcode" => {
                    self.require(is_valid_git_bool(val))
                }
                b"algorithm" => {
                    self.require(in_words(val, "myers default minimal patience histogram"))
                }
                b"textconv" if subsec == Some(b"astextplain") && val_raw == b"astextplain" => {
                    self.has_astextplain_textconv = true
                }
                b"textconv" => self.has_textconv_driver = true,
                _ => {}
            },
            b"format" if !has_sub => match key {
                b"pretty" => {
                    self.has_format_pretty = !val.is_empty();
                    self.has_unsafe_pretty |= scan_format_placeholders(val_raw).1
                        || (!is_known_safe_pretty_name(val) && !val_raw.contains(&b'%'));
                }
                b"filenamemaxlength" => self.require(parse_git_i32_config(val_raw).is_ok()),
                b"encodeemailheaders" => self.require(is_valid_git_bool(val)),
                _ => {}
            },
            b"pretty" if scan_format_placeholders(val_raw).1 => self.has_unsafe_pretty = true,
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
        let (raw_sec, raw_key) = (&full_key_raw[..first_dot], &full_key_raw[last_dot + 1..]);
        let valid_sub = last_dot == first_dot
            || !full_key_raw[first_dot + 1..last_dot].iter().any(|&b| b == b'\n' || b == 0);
        if !is_ident_bytes(raw_sec)
            || !is_ident_bytes(raw_key)
            || !raw_key[0].is_ascii_alphabetic()
            || !valid_sub
        {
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
        self.col_tag.may_enable_columns(true)
    }

    #[inline]
    pub fn effective_branch_column(&self) -> bool {
        self.col_branch.may_enable_columns(true)
    }

    #[inline]
    pub fn set_bare(&mut self, bare: bool) {
        self.is_bare = bare;
        self.set_mask |= CFG_SET_BARE;
    }

    pub fn merge_from(&mut self, o: &Self) {
        macro_rules! or_bools { ($($f:ident),+) => { $(self.$f |= o.$f;)+ }; }
        macro_rules! or_opts { ($($f:ident),+) => { $(self.$f = o.$f.or(self.$f);)+ }; }
        macro_rules! merge_masked { ($(($bit:ident, $f:ident)),+) => { $(if (o.set_mask & $bit) != 0 { self.$f = o.$f; self.set_mask |= $bit; })+ }; }

        or_bools!(
            passthrough_only,
            index_off,
            is_reftable,
            has_trace2,
            has_textconv_driver,
            has_astextplain_textconv,
            config_merge_diff
        );
        or_bools!(
            worktree_config,
            has_custom_worktree,
            has_pager_subcmd_cfg,
            has_unsafe_pretty,
            has_format_pretty,
            has_mailmap_cfg,
            has_notes_cfg,
            has_log_date_cfg,
            saw_v1_extension,
            saw_include
        );
        or_opts!(precompose_unicode, rename_limit, grep_pattern_type, repo_fmt_ver);
        if o.attributes_file.is_some() {
            self.attributes_file.clone_from(&o.attributes_file);
        }
        if o.mailmap_file.is_some() {
            self.mailmap_file.clone_from(&o.mailmap_file);
        }
        merge_masked!(
            (CFG_SET_BARE, is_bare),
            (CFG_SET_RENAMES, renames_copies),
            (CFG_SET_GREP_EXT, grep_extended),
            (CFG_SET_GREP_ICASE, grep_icase)
        );
        merge_masked!(
            (CFG_SET_SUBMOD_RECURSE, submodule_recurse),
            (CFG_SET_MAILMAP, log_mailmap_off),
            (CFG_SET_TAG_SORT, has_tag_sort),
            (CFG_SET_BRANCH_SORT, has_branch_sort)
        );
        merge_masked!(
            (CFG_SET_SHOW_SIG, log_show_signature),
            (CFG_SET_SHOW_ROOT, log_show_root_false)
        );
        self.col_tag = self.col_tag.then(o.col_tag);
        self.col_branch = self.col_branch.then(o.col_branch);
        if (o.set_mask & CFG_SET_COLOR_ALWAYS) != 0 {
            self.color_always_mask = (self.color_always_mask & !o.color_set_mask)
                | (o.color_always_mask & o.color_set_mask);
            self.color_set_mask |= o.color_set_mask;
            self.set_mask |= CFG_SET_COLOR_ALWAYS;
        }
        self.passthrough_only |= self.saw_v1_extension && self.repo_fmt_ver == Some(0);
        if (o.set_mask & CFG_SET_LOG_ENC) != 0 {
            or_opts!(log_enc_non_utf8, commit_enc_non_utf8);
            self.custom_log_encoding =
                self.log_enc_non_utf8.unwrap_or_else(|| self.commit_enc_non_utf8.unwrap_or(false));
            self.set_mask |= CFG_SET_LOG_ENC;
        }
        if o.config_hash != 0 {
            mix_config_bytes(&mut self.config_hash, b"merge", &o.config_hash.to_le_bytes());
        }
    }
}

pub fn is_truthy(val: &[u8]) -> bool {
    !matches!(val, b"false" | b"0" | b"no" | b"off" | b"")
}

#[inline]
fn is_valid_git_bool(val: &[u8]) -> bool {
    matches!(val, b"true" | b"false" | b"yes" | b"no" | b"on" | b"off" | b"1" | b"0" | b"")
}

#[inline]
fn is_valid_color_val(val: &[u8]) -> bool {
    is_valid_git_bool(val) || matches!(val, b"always" | b"never" | b"auto")
}

/// Parses Git's case-sensitive `column.*` syntax (`column.c:parse_column_config`, delimiter `" ,"`).
#[inline]
fn parse_git_column_delta(val_raw: &[u8]) -> Result<ColDelta, ()> {
    let (mut en, mut lay) = (0u8, 0u8);
    for tok in val_raw.split(|&b| matches!(b, b',' | b' ')).filter(|t| !t.is_empty()) {
        match tok {
            b"never" => en = 1,
            b"auto" => en = 2,
            b"always" => en = 3,
            b"plain" => lay = 1,
            b"column" | b"row" => lay = 2,
            b"dense" | b"nodense" => {}
            _ => return Err(()),
        }
    }
    if lay != 0 && en == 0 {
        en = 3;
    }
    Ok(ColDelta(en | (lay << 2)))
}

fn is_valid_git_color_spec(val_raw: &[u8]) -> bool {
    const ATTRS: &str = "bold dim ul blink reverse italic strike nobold no-bold nodim no-dim noul no-ul noblink no-blink noreverse no-reverse noitalic no-italic nostrike no-strike reset";
    const COLORS: &str = "normal default black red green yellow blue magenta cyan white";
    let mut color_slots = 0usize;
    for tok in val_raw.trim_ascii().split(u8::is_ascii_whitespace).filter(|t| !t.is_empty()) {
        // Attribute names are case-sensitive in Git's `color.c:parse_attr`; color names are not.
        if in_words(tok, ATTRS) {
            continue;
        }
        let lc: Vec<u8> = tok.iter().map(u8::to_ascii_lowercase).collect();
        let base_c = lc.strip_prefix(b"bright").unwrap_or(&lc);
        let is_named = in_words(base_c, COLORS)
            && !(lc.starts_with(b"bright") && matches!(base_c, b"normal" | b"default"));
        let is_hex = lc.len() == 7 && lc[0] == b'#' && lc[1..].iter().all(u8::is_ascii_hexdigit);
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

#[inline]
fn lc_into<'a>(dst: &'a mut [u8], src: &[u8]) -> Option<&'a [u8]> {
    (src.len() <= dst.len()).then(|| {
        for (d, &s) in dst.iter_mut().zip(src) {
            *d = s.to_ascii_lowercase();
        }
        &dst[..src.len()]
    })
}

pub fn has_invalid_git_bool_env() -> bool {
    static INVALID_BOOL_ENV: OnceLock<bool> = OnceLock::new();
    *INVALID_BOOL_ENV.get_or_init(|| {
        "GIT_NO_LAZY_FETCH GIT_CONFIG_NOSYSTEM GIT_COMMIT_GRAPH_PARANOIA GIT_ICASE_PATHSPECS \
         GIT_GLOB_PATHSPECS GIT_LITERAL_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_REF_PARANOIA \
         GIT_ATTR_NOSYSTEM GIT_FLUSH GIT_OPTIONAL_LOCKS GIT_ADVICE"
            .split_whitespace()
            .any(|name| {
                std::env::var_os(name).is_some_and(|os_v| {
                    let mut lc = [0u8; 5];
                    lc_into(&mut lc, os_v.as_encoded_bytes()).is_none_or(|v| !is_valid_git_bool(v))
                })
            })
    })
}

#[inline]
pub fn is_benign_blob_or_oid_dash_c(kv: &[u8]) -> bool {
    let (k_raw, v_raw) = kv
        .iter()
        .position(|&c| c == b'=')
        .map_or((kv, &b"true"[..]), |eq| (&kv[..eq], &kv[eq + 1..]));
    let Some(dot) = k_raw
        .iter()
        .position(|&b| b == b'.')
        .filter(|&d| k_raw.iter().rposition(|&b| b == b'.') == Some(d))
    else {
        return false;
    };
    let (rs, rk) = (&k_raw[..dot], &k_raw[dot + 1..]);
    if !is_ident_bytes(rs) || !is_ident_bytes(rk) || !rk[0].is_ascii_alphabetic() {
        return false;
    }
    let (mut sb, mut kb, mut vb) = ([0u8; 8], [0u8; 16], [0u8; 16]);
    let (Some(sec), Some(val)) = (lc_into(&mut sb, rs), lc_into(&mut vb, v_raw)) else {
        return false;
    };
    if sec == b"advice" {
        return is_valid_git_bool(val);
    }
    let Some(key) = lc_into(&mut kb, rk) else { return false };
    match (sec, key, val) {
        (b"color", b"ui" | b"status" | b"branch" | b"diff", v) => is_valid_color_val(v),
        (b"core", b"quotepath" | b"fsmonitor" | b"preloadindex", v) => is_valid_git_bool(v),
        (b"core", b"pager", b"" | b"cat") | (b"gc", b"auto", b"0") => true,
        (b"diff", b"mnemonicprefix" | b"noprefix", v) => is_valid_git_bool(v),
        (b"log", b"showsignature", b"false" | b"0" | b"no" | b"off") => true,
        _ => false,
    }
}
