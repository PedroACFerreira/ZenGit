class Zengit < Formula
  desc "Drop-in read-only Git accelerator for git log -S/-G and coding agents"
  homepage "https://github.com/PedroACFerreira/ZenGit"
  license any_of: ["MIT", "Unlicense"]
  head "https://github.com/PedroACFerreira/ZenGit.git", branch: "main"

  # Uncomment and stamp `sha256` when publishing the v0.1.0 release tag:
  # url "https://github.com/PedroACFerreira/ZenGit/archive/refs/tags/v0.1.0.tar.gz"
  # sha256 "<64-hex-sha256-of-release-tarball>"
  # version "0.1.0"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    repo = testpath/"sample-repo"
    repo.mkpath
    system "git", "-C", repo, "init", "-q"
    system "git", "-C", repo, "config", "user.email", "test@example.com"
    system "git", "-C", repo, "config", "user.name", "ZenGit Test"
    (repo/"lib.rs").write("pub fn needle_alpha_token() -> u32 { 42 }\n")
    system "git", "-C", repo, "add", "lib.rs"
    system "git", "-C", repo, "commit", "-q", "-m", "initial"
    ENV["ZGIT_CACHE_DIR"] = (testpath/"cache").to_s
    assert_match "initial", shell_output("#{bin}/zgit -C #{repo} log --oneline -S needle_alpha_token")
    assert_match "zgit", shell_output("#{bin}/zgit --zgit-version")
  end
end
