#!/usr/bin/env bash
# ZenGit (zgit) Safe, Reversible Installer & Agent Adapter (Bash 3.2+, never writes to /tmp)
set -euo pipefail

AUTO_WIRE=0
AUTO_UPDATE_EXPLICIT=0
if [[ -n "${ZGIT_AUTO_UPDATE:-}" ]]; then AUTO_UPDATE_EXPLICIT=1; fi
AUTO_UPDATE="${ZGIT_AUTO_UPDATE:-on}"
NATIVE_CPU=0
DO_UNINSTALL=0
DRY_RUN=0
REPO_SLUG="PedroACFerreira/ZenGit"
PREFIX="${ZGIT_INSTALL_DIR:-${ZGIT_INSTALL_PREFIX:-__ZGIT_DEFAULT_PREFIX__}}"

die1() { echo "error: $*" >&2; exit 1; }
die2() { echo "error: $*" >&2; exit 2; }
require_opt_val() { [[ $# -ge 2 && "$2" != --* ]] || die2 "option '$1' requires a value (try --help)"; }

usage() {
  cat <<'EOF'
ZenGit (zgit) Safe, Reversible Installer & Coding-Agent Shim
Usage:
  curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash
  curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash -s -- --auto
  ./scripts/install.sh [OPTIONS]

Modes & Options:
  (no flags)              Install `zgit` side-by-side into <prefix>/zgit (leaves `git` untouched)
  --auto                  Also wire <prefix>/git -> zgit (backs up any existing <prefix>/git to git.bak-pre-zgit)
  --auto-update <on|off>  Automatic 24h GitHub Release updates (`on`, default) or opt out (`off` / `--no-auto-update`)
  --no-auto-update        Disable automatic 24h GitHub Release updates (can also toggle via `zgit --auto-update off`)
  --prefix <DIR>          Target bin directory (default: ~/.local/bin)
  --native                Compile with `-C target-cpu=native` when building from source
  --uninstall             Remove <prefix>/git (only if managed by zgit), restore backup if present, and remove zgit
  --dry-run               Print planned actions without modifying the filesystem
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  # Bash 3.2 (macOS) crashes on `"${@:2}"` under `set -u` when `$#` is 1, so branch explicitly.
  case "$1" in
    --prefix=*|--auto-update=*)
      if [ "$#" -gt 1 ]; then set -- "${1%%=*}" "${1#*=}" "${@:2}"; else set -- "${1%%=*}" "${1#*=}"; fi ;;
  esac
  case "$1" in
    --auto)            AUTO_WIRE=1; shift ;;
    --auto-update)     require_opt_val "$@"; AUTO_UPDATE="$2"; AUTO_UPDATE_EXPLICIT=1; shift 2 ;;
    --no-auto-update)  AUTO_UPDATE="off"; AUTO_UPDATE_EXPLICIT=1; shift ;;
    --native)          NATIVE_CPU=1; shift ;;
    --uninstall)       DO_UNINSTALL=1; shift ;;
    --dry-run)         DRY_RUN=1; shift ;;
    --prefix)          require_opt_val "$@"; PREFIX="$2"; shift 2 ;;
    -h|--help)         usage; exit 0 ;;
    *)                 die2 "unknown option '$1' (try --help)" ;;
  esac
done

_AU_NORM="$(printf '%s' "$AUTO_UPDATE" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
case "$_AU_NORM" in
  1|true|on|yes|enable|enabled) AUTO_UPDATE="on" ;;
  0|false|off|no|disable|disabled) AUTO_UPDATE="off" ;;
  *) die2 "invalid --auto-update '$AUTO_UPDATE' (expected on or off)" ;;
esac

_REQ_TAG=""
if [[ -n "${ZGIT_VERSION:-}" && "${ZGIT_VERSION}" != "latest" ]]; then
  _REQ_VER="${ZGIT_VERSION#v}"
  _SEMVER_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
  if [[ ! "$_REQ_VER" =~ $_SEMVER_RE ]]; then
    die2 "invalid ZGIT_VERSION '${ZGIT_VERSION}' (expected latest, or a version such as 0.1.0)"
  fi
  _REQ_TAG="v${_REQ_VER}"
fi

[[ -n "${HOME:-}" && "$HOME" == /* && "$HOME" != "/" && "$HOME" != *$'\n'* ]] || die2 "HOME must be set to a valid absolute user directory"
[[ "$PREFIX" != "__ZGIT_DEFAULT_PREFIX__" ]] || PREFIX="$HOME/.local/bin"

normalize_abs_path() {
  local tok joined=""; local -a raw_tokens=() parts=()
  IFS='/' read -r -a raw_tokens <<< "$1"
  for tok in "${raw_tokens[@]+"${raw_tokens[@]}"}"; do
    case "$tok" in
      ""|".") ;;
      "..") [[ ${#parts[@]} -eq 0 ]] || unset 'parts[${#parts[@]}-1]' ;;
      *) if [[ ${#parts[@]} -eq 0 ]]; then parts=("$tok"); else parts=("${parts[@]}" "$tok"); fi ;;
    esac
  done
  if [[ ${#parts[@]} -eq 0 ]]; then printf '/'; else for tok in "${parts[@]}"; do joined="${joined}/${tok}"; done; printf '%s' "$joined"; fi
}

resolve_physical_abs_path() {
  local cur="$1" tail="" base phys _hops=0
  while [[ "$cur" != "/" && ! -e "$cur" && ! -L "$cur" ]]; do
    base="${cur##*/}"
    tail="/${base}${tail}"
    cur="${cur%/*}"
    [[ -n "$cur" ]] || cur="/"
  done
  while [[ -L "$cur" && "$_hops" -lt 16 ]]; do
    local parent="${cur%/*}" tgt
    [[ -n "$parent" ]] || parent="/"
    tgt="$(readlink "$cur" 2>/dev/null || true)"
    [[ -n "$tgt" ]] || break
    if [[ "$tgt" == /* ]]; then
      cur="$(normalize_abs_path "$tgt")"
    else
      cur="$(normalize_abs_path "${parent}/${tgt}")"
    fi
    _hops=$((_hops + 1))
    while [[ "$cur" != "/" && ! -e "$cur" && ! -L "$cur" ]]; do
      base="${cur##*/}"
      tail="/${base}${tail}"
      cur="${cur%/*}"
      [[ -n "$cur" ]] || cur="/"
    done
  done
  if [[ -d "$cur" ]]; then
    phys="$(cd -P "$cur" 2>/dev/null && pwd -P)" || phys="$cur"
  elif [[ -e "$cur" ]]; then
    local parent="${cur%/*}" leaf="${cur##*/}"
    [[ -n "$parent" ]] || parent="/"
    if [[ -d "$parent" ]]; then
      phys="$(cd -P "$parent" 2>/dev/null && pwd -P)/${leaf}" || phys="$cur"
    else
      phys="$cur"
    fi
  else
    phys="$cur"
  fi
  normalize_abs_path "${phys%/}${tail}"
}

_SAFE_DIR=""
resolve_safe_abs_dir() {
  local strict_mode="$1" label="$2" raw_dir="$3" forbid_colon="${4:-0}" norm_dir resolved_dir _chk
  if [[ -z "$raw_dir" || "$raw_dir" != /* || "$raw_dir" == *$'\n'* || "$raw_dir" == *$'\t'* || ( "$forbid_colon" -eq 1 && "$raw_dir" == *:* ) ]]; then
    [[ "$strict_mode" == "soft" ]] && return 1
    die2 "invalid $label '$raw_dir' (must be an absolute directory path without tabs, newlines, or colons)"
  fi
  norm_dir="$(normalize_abs_path "$raw_dir")"
  resolved_dir="$(resolve_physical_abs_path "$norm_dir")"
  for _chk in "$norm_dir" "$resolved_dir"; do
    case "$_chk" in
      /) [[ "$strict_mode" == "soft" ]] && return 1; die2 "refusing $label '$raw_dir' (resolves to '/')" ;;
      /tmp|/tmp/*|/private/tmp|/private/tmp/*|/var/tmp|/var/tmp/*|/private/var/tmp|/private/var/tmp/*|/dev/shm|/dev/shm/*|/run/shm|/run/shm/*)
        [[ "$strict_mode" == "soft" ]] && return 1
        die2 "refusing $label '$raw_dir' (resolves to '$_chk' under volatile RAM tmpfs)" ;;
    esac
  done
  _SAFE_DIR="$norm_dir"
}

resolve_safe_abs_dir strict "--prefix" "$PREFIX" 1; PREFIX="$_SAFE_DIR"
if resolve_safe_abs_dir soft "TMPDIR" "${TMPDIR:-}" 0; then
  SCRATCH_DIR="$_SAFE_DIR"
elif resolve_safe_abs_dir soft "XDG_CACHE_HOME" "${XDG_CACHE_HOME:-}" 0 \
  && resolve_safe_abs_dir soft "XDG_CACHE_HOME" "${_SAFE_DIR}/zgit/build-tmp" 0; then
  SCRATCH_DIR="$_SAFE_DIR"
else
  resolve_safe_abs_dir strict "HOME/.cache" "${HOME}/.cache/zgit/build-tmp" 0
  SCRATCH_DIR="$_SAFE_DIR"
fi

SYS_GREP="/usr/bin/grep"; [[ -x "$SYS_GREP" ]] || SYS_GREP="/bin/grep"; [[ -x "$SYS_GREP" ]] || SYS_GREP="grep"
HOST_OS="$(uname -s 2>/dev/null || echo unknown)"
HOST_ARCH="$(uname -m 2>/dev/null || echo unknown)"
EXE_EXT=""
case "$HOST_OS" in MINGW*|MSYS*|CYGWIN*) EXE_EXT=".exe" ;; esac

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run]'; printf ' %q' "$@"; printf '\n'
  else
    "$@"
  fi
}

is_zgit_managed_binary() {
  local p="$1"
  if [[ -L "$p" ]]; then
    case "$(readlink "$p" 2>/dev/null || true)" in
      zgit|./zgit|zgit.exe|./zgit.exe|*/zgit|*/zgit.exe) return 0 ;;
    esac
  fi
  [[ -f "$p" ]] || return 1
  local mkr="ZGIT_SELF_""9F4A2C"
  LC_ALL=C "$SYS_GREP" -Faq "$mkr" "$p" 2>/dev/null
}

if [[ "$DO_UNINSTALL" -eq 1 ]]; then
  echo "Uninstalling ZenGit from $PREFIX ..."
  g_cand="$PREFIX/git${EXE_EXT}"
  if [[ -e "$g_cand" || -L "$g_cand" ]]; then
    if is_zgit_managed_binary "$g_cand"; then
      echo "  -> removing zgit shim $g_cand"
      run rm -f "$g_cand"
      if [[ -e "${g_cand}.bak-pre-zgit" || -L "${g_cand}.bak-pre-zgit" ]]; then
        if ! is_zgit_managed_binary "${g_cand}.bak-pre-zgit"; then
          echo "  -> restoring ${g_cand}.bak-pre-zgit -> $g_cand"
          run mv -f "${g_cand}.bak-pre-zgit" "$g_cand"
        else
          echo "  -> removing stale zgit-managed backup ${g_cand}.bak-pre-zgit"
          run rm -f "${g_cand}.bak-pre-zgit"
        fi
      fi
    else
      echo "  -> note: leaving non-ZenGit file $g_cand untouched"
    fi
  fi
  z_cand="$PREFIX/zgit${EXE_EXT}"
  if [[ -e "$z_cand" || -L "$z_cand" ]] && is_zgit_managed_binary "$z_cand"; then
    echo "  -> removing $z_cand"
    run rm -f "$z_cand"
  fi
  if [[ "$PREFIX" == "$HOME/.local/bin" ]]; then
    _CFG_AU="${ZGIT_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/zgit}/autoupdate"
    [[ ! -f "$_CFG_AU" ]] || run rm -f "$_CFG_AU"
  fi
  for _old in "${g_cand}.bak-pre-zgit"*; do [[ ! -e "$_old" && ! -L "$_old" ]] || echo "  -> note: older backup left at $_old"; done
  echo "Uninstall complete. (Search index cache left in ${ZGIT_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/zgit}; safe to delete.)"
  exit 0
fi

is_zengit_cargo_toml() { [[ -f "$1" ]] && "$SYS_GREP" -q 'name = "zengit"' "$1" 2>/dev/null; }
_SCRIPT_SRC="${BASH_SOURCE[0]:-}"
REMOTE_BOOTSTRAP=0; SCRIPT_DIR=""; ROOT_DIR=""
if [[ -n "${ZGIT_VERSION:-}" || -z "$_SCRIPT_SRC" || ! -f "$_SCRIPT_SRC" ]]; then
  REMOTE_BOOTSTRAP=1
else
  SCRIPT_DIR="$(cd "$(dirname "$_SCRIPT_SRC")" && pwd)"; ROOT_DIR="$SCRIPT_DIR"
  if [[ "$(basename "$SCRIPT_DIR")" == "scripts" ]] && is_zengit_cargo_toml "$SCRIPT_DIR/../Cargo.toml"; then
    ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  elif ! is_zengit_cargo_toml "$SCRIPT_DIR/Cargo.toml"; then
    if [[ -f "$SCRIPT_DIR/zgit.exe" ]]; then EXE_EXT=".exe"
    elif [[ ! -x "$SCRIPT_DIR/zgit" ]]; then REMOTE_BOOTSTRAP=1; fi
  fi
fi

detect_release_target() {
  case "$1" in
    MINGW*|MSYS*|CYGWIN*)
      case "$2" in x86_64|amd64) printf '%s\n' "x86_64-pc-windows-msvc" ;; aarch64|arm64) printf '%s\n' "aarch64-pc-windows-msvc" ;; esac ;;
    Linux)
      case "$2" in
        x86_64|amd64) printf '%s\n' "x86_64-unknown-linux-musl" "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) printf '%s\n' "aarch64-unknown-linux-musl" "aarch64-unknown-linux-gnu" ;;
      esac ;;
    Darwin)
      # Under Rosetta 2 `uname -m` reports x86_64 on Apple Silicon; probe the CPU capability.
      if [ "$2" = "x86_64" ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
        printf '%s\n' "aarch64-apple-darwin"
      else
        case "$2" in arm64|aarch64) printf '%s\n' "aarch64-apple-darwin" ;; x86_64) printf '%s\n' "x86_64-apple-darwin" ;; esac
      fi ;;
  esac
}

BOOTSTRAP_CLEANUP_DIR=""
_TMP_DEST=""
cleanup_installer_temps() {
  [[ -z "$_TMP_DEST" || ! -e "$_TMP_DEST" ]] || rm -f "$_TMP_DEST" 2>/dev/null || true
  [[ -z "$BOOTSTRAP_CLEANUP_DIR" || ! -d "$BOOTSTRAP_CLEANUP_DIR" ]] || rm -rf "$BOOTSTRAP_CLEANUP_DIR" 2>/dev/null || true
}
trap cleanup_installer_temps EXIT
trap 'cleanup_installer_temps; exit 130' INT
trap 'cleanup_installer_temps; exit 143' TERM

http_download() {
  local url="$1" dest="$2" max_s="${3:-180}" tls=() wtls=() is_https=0 wget_ok=1 wget_help=""
  # Force HTTPS + TLS 1.2+ for network fetches; leave `file://` (and other local schemes) usable.
  case "$url" in
    https://*)
      is_https=1
      tls=(--proto '=https' --tlsv1.2)
      ;;
  esac
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL ${tls[@]+"${tls[@]}"} --connect-timeout 15 --max-time "$max_s" "$url" -o "$dest" 2>/dev/null
  elif command -v wget >/dev/null 2>&1; then
    if [[ "$is_https" -eq 1 ]]; then
      wget_help="$(wget --help 2>&1 || true)"
      case "$wget_help" in
        *--https-only*) wtls+=(--https-only) ;;
        *) wget_ok=0 ;;
      esac
      case "$wget_help" in
        *--secure-protocol*) wtls+=(--secure-protocol=TLSv1_2) ;;
      esac
    fi
    [[ "$wget_ok" -eq 1 ]] && wget -q ${wtls[@]+"${wtls[@]}"} --timeout=15 --tries=2 -O "$dest" "$url" 2>/dev/null
  elif command -v fetch >/dev/null 2>&1; then
    fetch -q -T 15 -o "$dest" "$url" 2>/dev/null
  elif [[ "$HOST_OS" == "OpenBSD" ]] && command -v ftp >/dev/null 2>&1; then
    ftp -V -w 15 -o "$dest" "$url" 2>/dev/null
  else
    return 1
  fi
}

can_http_download() {
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || command -v fetch >/dev/null 2>&1 || { [[ "$HOST_OS" == "OpenBSD" ]] && command -v ftp >/dev/null 2>&1; }
}

# Every `tar -tvzf` line must start with a regular-file (`-`) or directory (`d`) mode character,
# so `l` symlinks, `h` hardlinks, and `b`/`c`/`p` device/FIFO entries are rejected BEFORE extraction.
tar_listing_is_plain() {
  local listing="$1" line
  while IFS= read -r line; do
    [[ -z "${line//[[:space:]]/}" ]] && continue
    case "$line" in
      [-d]*) ;;
      *) return 1 ;;
    esac
  done <<<"$listing"
  return 0
}

# `unzip -Z` (zipinfo) prints the Unix mode as its first column: reject `l...` (symlink) entries.
# Only lines that look like a 10-character mode column are inspected, so the `Archive:`/`N files,`
# header and footer lines are ignored.
zipinfo_listing_is_plain() {
  local listing="$1" line
  while IFS= read -r line; do
    [[ "${#line}" -ge 11 && "${line:10:1}" == " " ]] || continue
    case "${line:0:10}" in
      [-d]*) ;;
      [-dlbcps]*) return 1 ;;
    esac
  done <<<"$listing"
  return 0
}

compute_sha256_hex() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{ print tolower($1); exit }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | awk '{ print tolower($1); exit }'
  elif command -v sha256 >/dev/null 2>&1; then
    sha256 -q "$f" 2>/dev/null | awk '{ print tolower($1); exit }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$f" | awk '{ print tolower($NF); exit }'
  else
    die1 "SHA-256 tool required (sha256sum, shasum, sha256, or openssl)"
  fi
}

ZGIT_SRC_BIN=""
if [[ "$REMOTE_BOOTSTRAP" -eq 1 ]]; then
  _REL_TARGETS=()
  while IFS= read -r _t; do
    if [[ -n "$_t" ]]; then
      if [[ ${#_REL_TARGETS[@]} -eq 0 ]]; then _REL_TARGETS=("$_t"); else _REL_TARGETS=("${_REL_TARGETS[@]}" "$_t"); fi
    fi
  done < <(detect_release_target "$HOST_OS" "$HOST_ARCH")
  if [[ "$DRY_RUN" -eq 1 ]]; then
    _DRY_TGT="source"; [[ ${#_REL_TARGETS[@]} -eq 0 ]] || _DRY_TGT="${_REL_TARGETS[0]}"
    echo "[dry-run] bootstrap ZenGit ($REPO_SLUG) for $_DRY_TGT via $SCRATCH_DIR -> $PREFIX"
    ZGIT_SRC_BIN="$SCRATCH_DIR/zgit${EXE_EXT}"
  else
    mkdir -p -m 0700 "$SCRATCH_DIR"
    BOOTSTRAP_CLEANUP_DIR="$(mktemp -d "$SCRATCH_DIR/zgit-bootstrap.XXXXXX")"
    _FETCHED=0
    if [[ ${#_REL_TARGETS[@]} -gt 0 && "$NATIVE_CPU" -eq 0 && "${ZGIT_BUILD_FROM_SOURCE:-0}" != "1" ]] && can_http_download; then
      _REL_URL="https://github.com/${REPO_SLUG}/releases/latest/download"
      [[ -z "$_REQ_TAG" ]] || _REL_URL="https://github.com/${REPO_SLUG}/releases/download/${_REQ_TAG}"
      if http_download "${_REL_URL}/SHA256SUMS" "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS" 60; then
        for _tgt in "${_REL_TARGETS[@]}"; do
          _ARCH_NAME="$(awk -v tgt="$_tgt" '{ n=$2; sub(/\r$/,"",n); sub(/^\*/,"",n); if (n ~ ("^zengit-[0-9A-Za-z._+-]+-" tgt "\\.(tar\\.gz|zip)$")) { print n; exit } }' "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS" || true)"
          [[ -n "$_ARCH_NAME" ]] || continue
          # Defence in depth: never let an archive name escape the scratch directory.
          case "$_ARCH_NAME" in
            */*|*..*) die1 "unsafe archive name '${_ARCH_NAME}' in SHA256SUMS" ;;
          esac
          if http_download "${_REL_URL}/${_ARCH_NAME}" "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}" 180; then
            _EXP_SHA="$(awk -v f="$_ARCH_NAME" '{ n=$2; sub(/\r$/,"",n); sub(/^\*/,"",n); if (n == f) { print tolower($1); exit } }' "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS")"
            [[ -n "$_EXP_SHA" ]] || die1 "SHA256SUMS missing entry for ${_ARCH_NAME}"
            _ACT_SHA="$(compute_sha256_hex "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}")"
            [[ "$_ACT_SHA" == "$_EXP_SHA" ]] || die1 "SHA-256 verification failed for ${_ARCH_NAME}"
            _EXT_DIR="$BOOTSTRAP_CLEANUP_DIR/ext-${_tgt}"
            mkdir -p "$_EXT_DIR"
            if [[ "$_ARCH_NAME" == *.zip ]]; then
              _ZIP_SRC="$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}"
              _ZIP_DONE=0
              if command -v unzip >/dev/null 2>&1 && _ENTRIES="$(unzip -Z -1 "$_ZIP_SRC" 2>/dev/null)"; then
                "$SYS_GREP" -Eq '(^/|(^|/)\.\.(/|$)|\\)' <<<"$_ENTRIES" && die1 "unsafe path in ${_ARCH_NAME}"
                _MODES="$(LC_ALL=C unzip -Z "$_ZIP_SRC" 2>/dev/null)" || die1 "corrupt zip metadata in ${_ARCH_NAME}"
                zipinfo_listing_is_plain "$_MODES" || die1 "unsafe symlink or special entry in ${_ARCH_NAME}"
                if unzip -q "$_ZIP_SRC" -d "$_EXT_DIR" 2>/dev/null; then _ZIP_DONE=1; fi
              fi
              if [[ "$_ZIP_DONE" -eq 0 ]] && command -v python3 >/dev/null 2>&1; then
                rm -rf "$_EXT_DIR" 2>/dev/null || true; mkdir -p "$_EXT_DIR"
                if python3 - "$_ZIP_SRC" "$_EXT_DIR" <<'PYZIP' 2>/dev/null
import os, sys, zipfile
zf_path, out_dir = sys.argv[1], os.path.realpath(sys.argv[2])
with zipfile.ZipFile(zf_path) as zf:
    for info in zf.infolist():
        n = info.filename.replace("\\", "/")
        if n.startswith("/") or ".." in n.split("/"):
            sys.exit(2)
        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
            sys.exit(2)
        dest = os.path.realpath(os.path.join(out_dir, n))
        if dest != out_dir and not dest.startswith(out_dir + os.sep):
            sys.exit(2)
    zf.extractall(out_dir)
PYZIP
                then
                  _ZIP_DONE=1
                elif [[ $? -eq 2 ]]; then
                  die1 "unsafe archive ${_ARCH_NAME}"
                fi
              fi
              if [[ "$_ZIP_DONE" -eq 0 ]] && command -v powershell.exe >/dev/null 2>&1; then
                rm -rf "$_EXT_DIR" 2>/dev/null || true; mkdir -p "$_EXT_DIR"
                _PS_ZIP="$_ZIP_SRC"; _PS_DST="$_EXT_DIR"
                if command -v cygpath >/dev/null 2>&1; then
                  _PS_ZIP="$(cygpath -w "$_ZIP_SRC")"
                  _PS_DST="$(cygpath -w "$_EXT_DIR")"
                fi
                if ZGIT_ZIP_PATH="$_PS_ZIP" ZGIT_EXT_DIR="$_PS_DST" powershell.exe -NoProfile -NonInteractive -Command '
                  $ErrorActionPreference = "Stop"
                  Add-Type -AssemblyName System.IO.Compression.FileSystem
                  $destFull = [IO.Path]::GetFullPath($env:ZGIT_EXT_DIR)
                  $prefix = $destFull.TrimEnd("\") + "\"
                  $z = [System.IO.Compression.ZipFile]::OpenRead($env:ZGIT_ZIP_PATH)
                  try {
                    foreach ($e in $z.Entries) {
                      if ([string]::IsNullOrWhiteSpace($e.FullName)) { continue }
                      $target = [IO.Path]::GetFullPath((Join-Path $destFull $e.FullName))
                      if (-not $target.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { exit 2 }
                    }
                  } finally { $z.Dispose() }
                  [System.IO.Compression.ZipFile]::ExtractToDirectory($env:ZGIT_ZIP_PATH, $destFull)
                ' 2>/dev/null; then
                  _ZIP_DONE=1
                elif [[ $? -eq 2 ]]; then
                  die1 "unsafe archive ${_ARCH_NAME}"
                fi
              fi
              if [[ "$_ZIP_DONE" -eq 0 ]] && command -v tar >/dev/null 2>&1 && _ENTRIES="$(LC_ALL=C TAR_OPTIONS= tar -tf "$_ZIP_SRC" 2>/dev/null)"; then
                rm -rf "$_EXT_DIR" 2>/dev/null || true; mkdir -p "$_EXT_DIR"
                "$SYS_GREP" -Eq '(^/|(^|/)\.\.(/|$)|\\)' <<<"$_ENTRIES" && die1 "unsafe path in ${_ARCH_NAME}"
                _MODES="$(LC_ALL=C TAR_OPTIONS= tar -tvf "$_ZIP_SRC" 2>/dev/null)" || die1 "corrupt archive ${_ARCH_NAME}"
                tar_listing_is_plain "$_MODES" || die1 "unsafe symlink or special entry in ${_ARCH_NAME}"
                if LC_ALL=C TAR_OPTIONS= tar -xf "$_ZIP_SRC" -C "$_EXT_DIR" 2>/dev/null; then _ZIP_DONE=1; fi
              fi
              [[ "$_ZIP_DONE" -eq 1 ]] || die1 "corrupt archive or no zip extractor available (unzip, python3, powershell.exe, or bsdtar)"
              [[ -z "$(find "$_EXT_DIR" ! -type f ! -type d 2>/dev/null)" ]] || die1 "unsafe symlink or special entry in ${_ARCH_NAME}"
            else
              _ENTRIES="$(LC_ALL=C TAR_OPTIONS= tar -tzf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}")" || die1 "corrupt archive ${_ARCH_NAME}"
              "$SYS_GREP" -Eq '(^/|(^|/)\.\.(/|$)|\\)' <<<"$_ENTRIES" && die1 "unsafe path in ${_ARCH_NAME}"
              _MODES="$(LC_ALL=C TAR_OPTIONS= tar -tvzf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}" 2>/dev/null)" || die1 "corrupt archive ${_ARCH_NAME}"
              tar_listing_is_plain "$_MODES" || die1 "unsafe symlink, hardlink, or special entry in ${_ARCH_NAME}"
              LC_ALL=C TAR_OPTIONS= tar -xzf "$BOOTSTRAP_CLEANUP_DIR/${_ARCH_NAME}" -C "$_EXT_DIR"
              [[ -z "$(find "$_EXT_DIR" ! -type f ! -type d 2>/dev/null)" ]] || die1 "unsafe link or special entry in ${_ARCH_NAME}"
            fi
            _HIT="$(find "$_EXT_DIR" -maxdepth 2 -type f \( -name zgit -o -name 'zgit.exe' \) | head -n 1 || true)"
            if [[ -n "$_HIT" ]]; then
              chmod 0755 "$_HIT" 2>/dev/null || true
              if "$_HIT" --zgit-version >/dev/null 2>&1; then
                ROOT_DIR="$(dirname "$_HIT")"; _FETCHED=1; break
              fi
            fi
            rm -rf "$_EXT_DIR" 2>/dev/null || true
          fi
        done
      fi
    fi
    if [[ "$_FETCHED" -eq 0 ]]; then
      if [[ -n "$_REQ_TAG" && "$NATIVE_CPU" -eq 0 && "${ZGIT_BUILD_FROM_SOURCE:-0}" != "1" ]]; then
        die1 "prebuilt release archive for ${_REQ_TAG} is unavailable (set ZGIT_BUILD_FROM_SOURCE=1 or pass --native to build tag from source)"
      fi
      echo "note: prebuilt release archive unavailable or skipped; building ZenGit from source ..." >&2
      command -v git >/dev/null 2>&1 || die1 "git is required to bootstrap ZenGit from source"
      _CLONE_REF="$_REQ_TAG"
      if [[ -z "$_CLONE_REF" && -f "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS" ]]; then
        _PIN_VER="$(awk '{ n=$2; sub(/\r$/,"",n); sub(/^\*/,"",n); if (match(n, /^zengit-[0-9]+\.[0-9]+\.[0-9]+/)) { s=substr(n, 8, RLENGTH-7); print "v" s; exit } }' "$BOOTSTRAP_CLEANUP_DIR/SHA256SUMS" || true)"
        [[ -z "$_PIN_VER" ]] || _CLONE_REF="$_PIN_VER"
      fi
      echo "[1/3] Cloning https://github.com/${REPO_SLUG}.git ${_CLONE_REF:+($_CLONE_REF) }into scratch workspace ..."
      if [[ -n "$_CLONE_REF" ]] && git clone --depth 1 --branch "$_CLONE_REF" "https://github.com/${REPO_SLUG}.git" "$BOOTSTRAP_CLEANUP_DIR/src" 2>/dev/null; then
        :
      elif [[ -n "$_REQ_TAG" ]]; then
        die1 "git tag '${_REQ_TAG}' not found in https://github.com/${REPO_SLUG}.git"
      else
        rm -rf "$BOOTSTRAP_CLEANUP_DIR/src" 2>/dev/null || true
        git clone --depth 1 "https://github.com/${REPO_SLUG}.git" "$BOOTSTRAP_CLEANUP_DIR/src"
      fi
      ROOT_DIR="$BOOTSTRAP_CLEANUP_DIR/src"
    fi
  fi
fi

if [[ -n "$ZGIT_SRC_BIN" && "$DRY_RUN" -eq 1 ]]; then :
elif [[ -n "$ROOT_DIR" ]] && is_zengit_cargo_toml "$ROOT_DIR/Cargo.toml"; then
  _TGT_DIR="${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-$ROOT_DIR/target}}"
  if [[ "$_TGT_DIR" == [A-Za-z]:[\\/]* ]] && command -v cygpath >/dev/null 2>&1; then
    _TGT_DIR="$(cygpath -u "$_TGT_DIR")"
  elif [[ "$_TGT_DIR" != /* && "$_TGT_DIR" != [A-Za-z]:[\\/]* ]]; then
    _TGT_DIR="$(pwd)/$_TGT_DIR"
  fi
  _REL_DIR="$_TGT_DIR/release"
  [[ -z "${CARGO_BUILD_TARGET:-}" ]] || _REL_DIR="$_TGT_DIR/${CARGO_BUILD_TARGET}/release"
  if [[ "$NATIVE_CPU" -eq 0 && "${ZGIT_BUILD_FROM_SOURCE:-0}" != "1" && -x "$_REL_DIR/zgit${EXE_EXT}" ]] && [[ -z "$(find "$ROOT_DIR/src" "$ROOT_DIR/Cargo.toml" "$ROOT_DIR/Cargo.lock" -newer "$_REL_DIR/zgit${EXE_EXT}" 2>/dev/null)" ]] && "$_REL_DIR/zgit${EXE_EXT}" --zgit-version >/dev/null 2>&1; then
    echo "[1/3] Using up-to-date release binary in $_REL_DIR ..."
    ZGIT_SRC_BIN="$_REL_DIR/zgit${EXE_EXT}"
  else
    command -v cargo >/dev/null 2>&1 || die1 "cargo not found on PATH (install Rust 1.89+ via https://rustup.rs or use a prebuilt release archive)"
    run mkdir -p "$SCRATCH_DIR"
    LOCKED_ARGS=(); [[ ! -f "$ROOT_DIR/Cargo.lock" ]] || LOCKED_ARGS=(--locked)
    EXTRA_RUSTFLAGS="${RUSTFLAGS:-}"; [[ "$NATIVE_CPU" -eq 0 ]] || EXTRA_RUSTFLAGS="${EXTRA_RUSTFLAGS:+$EXTRA_RUSTFLAGS }-C target-cpu=native"
    echo "[1/3] Building ZenGit (release LTO) ..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] (cd $ROOT_DIR && TMPDIR=$SCRATCH_DIR RUSTFLAGS='$EXTRA_RUSTFLAGS' cargo build ${LOCKED_ARGS[*]+"${LOCKED_ARGS[*]}"} --target-dir $_TGT_DIR --release)"
    else
      _BUILD_STAMP="$SCRATCH_DIR/.zgit-build-stamp.$$"
      : > "$_BUILD_STAMP"
      (cd "$ROOT_DIR" && TMPDIR="$SCRATCH_DIR" RUSTFLAGS="$EXTRA_RUSTFLAGS" cargo build ${LOCKED_ARGS[@]+"${LOCKED_ARGS[@]}"} --target-dir "$_TGT_DIR" --release)
      if [[ -z "${CARGO_BUILD_TARGET:-}" ]]; then
        for _cand in "$_TGT_DIR"/*/release/"zgit${EXE_EXT}"; do
          if [[ -x "$_cand" && ( ! -x "$_REL_DIR/zgit${EXE_EXT}" || ( "$_cand" -nt "$_BUILD_STAMP" && ! "$_REL_DIR/zgit${EXE_EXT}" -nt "$_BUILD_STAMP" ) ) ]] && "$_cand" --zgit-version >/dev/null 2>&1; then
            _REL_DIR="${_cand%/*}"
          fi
        done
      fi
      rm -f "$_BUILD_STAMP" 2>/dev/null || true
    fi
    ZGIT_SRC_BIN="$_REL_DIR/zgit${EXE_EXT}"
  fi
elif [[ -f "$ROOT_DIR/zgit.exe" ]]; then
  EXE_EXT=".exe"; ZGIT_SRC_BIN="$ROOT_DIR/zgit.exe"
elif [[ -x "$ROOT_DIR/zgit" ]]; then
  ZGIT_SRC_BIN="$ROOT_DIR/zgit"
else
  die1 "neither Cargo.toml nor prebuilt zgit binary found in $ROOT_DIR"
fi

echo "[2/3] Installing zgit to $PREFIX ..."
[[ ! -d "$PREFIX/zgit${EXE_EXT}" ]] || die1 "destination '$PREFIX/zgit${EXE_EXT}' is a directory"
run mkdir -p "$PREFIX"
if [[ "$DRY_RUN" -eq 1 ]]; then
  run install -m 0755 "$ZGIT_SRC_BIN" "$PREFIX/zgit${EXE_EXT}"
else
  _TMP_DEST="$(mktemp "$PREFIX/.zgit.new.XXXXXX")"
  cp -f "$ZGIT_SRC_BIN" "$_TMP_DEST"
  chmod 0755 "$_TMP_DEST"
  mv -f "$_TMP_DEST" "$PREFIX/zgit${EXE_EXT}"
  _TMP_DEST=""
  if [[ "$AUTO_UPDATE_EXPLICIT" -eq 1 ]]; then
    "$PREFIX/zgit${EXE_EXT}" --auto-update "$AUTO_UPDATE" >/dev/null || \
      printf 'warning: could not save auto-update preference via %s\n' "$PREFIX/zgit${EXE_EXT}" >&2
  fi
fi

_ZGIT_INST_DIR="$PREFIX"
if [[ -n "$EXE_EXT" ]] && command -v cygpath >/dev/null 2>&1; then
  _ZGIT_INST_DIR="$(cygpath -w "$PREFIX")"
fi
if [[ "$AUTO_WIRE" -eq 1 ]]; then
  echo "[3/3] Wiring drop-in git shim in $PREFIX ..."
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] $PREFIX/zgit${EXE_EXT} --audit-agents --fix (in $_ZGIT_INST_DIR)"
  else
    ZGIT_INSTALL_DIR="$_ZGIT_INST_DIR" "$PREFIX/zgit${EXE_EXT}" --audit-agents --fix
    hash -r; _FIRST_GIT="$(command -v "git${EXE_EXT}" || true)"
    [[ "$_FIRST_GIT" == "$PREFIX/git${EXE_EXT}" ]] || printf 'warning: your shell still runs %s; put %s earlier in PATH to use zgit.\n' "${_FIRST_GIT:-no git}" "$PREFIX" >&2
  fi
else
  echo "[3/3] Installed '$PREFIX/zgit${EXE_EXT}' side-by-side (left system 'git' untouched)."
  echo "      Tip: run 'ZGIT_INSTALL_DIR=$_ZGIT_INST_DIR $PREFIX/zgit${EXE_EXT} --audit-agents --fix' (or re-run install.sh with '--auto') for zero-config drop-in acceleration."
fi

case ":${PATH:-}:" in *":$PREFIX:"*) ;; *)
  printf 'note: %s is not currently in your PATH. Prepend it in your shell profile:\n      export PATH="%s:$PATH"\n' "$PREFIX" "$PREFIX"
;; esac
