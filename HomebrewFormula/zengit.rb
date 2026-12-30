class Zengit < Formula
  desc "Drop-in read-only Git accelerator for git log -S/-G and coding agents"
  homepage "https://github.com/PedroACFerreira/ZenGit"
  version "0.1.6"
  license any_of: ["MIT", "Unlicense"]

  depends_on "git"

  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "76026ebdb3ed37e2c9d9e9e4140d48c87c5c546646981b2aec28f266928ffcdb"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "23328d166378f83b1d421cbf0563b0e8b98f2acb961c11bf9aab9fdc8414f47d"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "d703c21767ac30341c40364a51d1525a0aabf584d02737d500f09b5d47c88aee"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "d14243dc081c42b6ea0049d8272851273d4beef72da86c72352dcd0ce3ac33f7"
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
