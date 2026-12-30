# Launch & Release Runbook (`v0.1.5`)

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

## 2. Cut & Push `v0.1.5` Release Tag

Wait for `ci.yml` on `main` to turn green, then tag and push `v0.1.5`:

```bash
git tag -a v0.1.5 -m "ZenGit 0.1.5"
git push origin v0.1.5
```

`.github/workflows/release.yml` builds 8 self-contained LTO archives (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`), ad-hoc codesigns macOS binaries, verifies static `musl` linkage, generates normalized `SHA256SUMS`, and publishes the GitHub Release.

## 3. Stamp `HomebrewFormula/zengit.rb` Prebuilt Archive SHA-256s

Once `v0.1.5` is published, copy the 4 prebuilt archive digests (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `aarch64-unknown-linux-musl`, `x86_64-unknown-linux-musl`) from `SHA256SUMS` into `HomebrewFormula/zengit.rb` and push to `main`:

```bash
gh release download v0.1.5 -R PedroACFerreira/ZenGit -p SHA256SUMS -O -
```

## 4. Smoke-Test Public Installers

```bash
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenGit/main/scripts/install.sh | bash -s -- --auto
zgit --zgit-version && zgit --doctor
```
