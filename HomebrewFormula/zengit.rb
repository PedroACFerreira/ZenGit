class Zengit < Formula
  desc "Drop-in read-only Git accelerator for git log -S/-G and coding agents"
  homepage "https://github.com/PedroACFerreira/ZenGit"
  version "0.1.4"
  license any_of: ["MIT", "Unlicense"]

  depends_on "git"

  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "baa08d6f4b4e90bd7c26df4e83300397d6e07993407855e7982b23ba00603726"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "9bf1ccde8c3e115800327748d7018e4b49cd3e2620678590c59aa50c5e783676"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "e0a37fd5d5a82ea401e699e48c4143ed74bd87a871f22226d2ba2116f132c179"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "fa9754c40abdc1f3651e2fa8d6ddd9d91edb1aef90f2ac6f136149fe2f0bc86b"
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
