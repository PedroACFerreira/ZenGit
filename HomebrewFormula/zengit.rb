class Zengit < Formula
  desc "Drop-in read-only Git accelerator for git log -S/-G and coding agents"
  homepage "https://github.com/PedroACFerreira/ZenGit"
  version "0.1.5"
  license any_of: ["MIT", "Unlicense"]

  depends_on "git"

  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "10fbccd863597e5076340521fd5e0f03d64b0a761bade9429c1dc45c6d45bfa1"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "050f5289ef5ba11dec1533873ed1fb6e6e210fe9fa380e26da301e84ee57eed1"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "fc42b4d0dde885208e9de2a2ee3db6b5873ac3e01cbc6f56d40e05e405f3b11d"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenGit/releases/download/v#{version}/zengit-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "89b1dd459d604e871debca4b135751746198916b7d2be4da6cbdfddbc876cf9c"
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
