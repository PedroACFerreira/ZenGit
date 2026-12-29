class Zengit < Formula
  desc "Drop-in read-only Git accelerator for git log -S/-G and coding agents"
  homepage "https://github.com/PedroACFerreira/ZenGit"
  version "0.1.3"
  license any_of: ["MIT", "Unlicense"]

  depends_on "git"

  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "18c14e62fa8cae7a01f9d6c0e0d76efc2e18f7d1b8b318fed43b50f20af85df1"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "286d85cd691dbd813e90a8a8ad795c5b2b69252d46dd3d6aa7e1f054aba3d9f4"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "bb9f6312559ccefe8fb7dc84795f2a58cbe7e5ad5ab9e6045b0b67bb795e87fb"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "24fb841891713ff0424ffd2aaec2d9f79de984c80b2514c418d12ebd07add10c"
    end
  end

  head do
    url "https://github.com/PedroACFerreira/ZenGit.git", branch: "main"
    depends_on "rust" => :build
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args
    else
      zgit_bin = (buildpath/"zgit").exist? ? buildpath/"zgit" : Dir[buildpath/"*/zgit"].first
      odie "zgit binary not found in release archive" unless zgit_bin
      bin.install zgit_bin
    end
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
