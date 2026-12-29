# Launch & Release Runbook (`v0.1.1`)

All repository URLs, manifests, installers, docs, and standalone site artifacts are synced to `PedroACFerreira/ZenGit` (`./scripts/set-repo-url.sh --check`).

## 1. Local Pre-Flight Check

```bash
./scripts/set-repo-url.sh --check
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items
cargo build --locked --release
CARGO_BIN_EXE_zgit="$PWD/target/release/zgit" cargo test --locked
```

## 2. Create Public GitHub Repository & Push `main`

> **Important:** Create the repository as **public** so GitHub's free ARM64 runners (`ubuntu-24.04-arm` and `windows-11-arm`) schedule immediately.

```bash
gh repo create PedroACFerreira/ZenGit --public \
  --description "A drop-in git that remembers your repo's history. Millisecond git log -S and -G, with output identical to stock git." \
  --homepage "https://pedroacferreira.github.io/ZenGit/" \
  --source=. --remote=origin

git push -u origin main
```

In GitHub repository settings:
1. Enable **Private Vulnerability Reporting** (`Settings -> Code security -> Private vulnerability reporting`) so the link in `SECURITY.md` accepts private reports.
2. Enable **Discussions** (`Settings -> General -> Features -> Discussions`).
3. Set **Pages** source to **GitHub Actions** (`Settings -> Pages -> Build and deployment -> GitHub Actions`) so `.github/workflows/pages.yml` publishes `site/index.html`.

## 3. Cut & Push `v0.1.1` Release Tag

Wait for `ci.yml` on `main` to turn green, then tag and push `v0.1.1`:

```bash
git tag -a v0.1.1 -m "ZenGit 0.1.1"
git push origin v0.1.1
```

`.github/workflows/release.yml` will automatically:
1. Re-verify slug sync, formatting, Clippy, rustdoc, and the differential parity suite.
2. Build 8 self-contained LTO archives (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`), ad-hoc codesign macOS binaries, verify static `musl` linkage, and bundle `install.sh` (plus `install.ps1` in Windows `.zip` archives).
3. Generate normalized `SHA256SUMS`, extract the `v0.1.1` notes from `CHANGELOG.md`, and publish the GitHub Release.

## 4. Stamp `HomebrewFormula/zengit.rb` Stable Tarball SHA-256

Once the `v0.1.1` GitHub Release is published, compute the source tarball SHA-256 and update `url` / `sha256` / `version` in `HomebrewFormula/zengit.rb` so `brew install pedroacferreira/zengit/zengit` installs the pinned release without `--HEAD`:

```bash
curl -fsSL https://github.com/PedroACFerreira/ZenGit/archive/refs/tags/v0.1.1.tar.gz | sha256sum
```

## 5. Smoke-Test One-Line Public Installers

```bash
# Side-by-side install (zgit only):
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash
# Full install (zgit + ~/.local/bin/git shim + coding agents):
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash -s -- --auto
zgit --zgit-version && zgit --doctor
```

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.ps1 | iex
zgit --zgit-version
```
