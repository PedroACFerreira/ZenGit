class Zengit < Formula
  desc "Drop-in read-only Git accelerator for git log -S/-G and coding agents"
  homepage "https://github.com/PedroACFerreira/ZenGit"
  license any_of: ["MIT", "Unlicense"]
  head "https://github.com/PedroACFerreira/ZenGit.git", branch: "main"

  url "https://github.com/PedroACFerreira/ZenGit/archive/refs/tags/v0.1.2.tar.gz"
  sha256 "3d8c8c2a027d716ae21c5bbe58d03280cfa8dc886b9f1b7a07845175390f2ffd"
  version "0.1.2"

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
