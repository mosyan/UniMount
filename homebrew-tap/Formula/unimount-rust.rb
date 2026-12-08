# Homebrew Formula for UniMount macOS Native Rust CLI + Daemon (Universal2)
# Install via: `brew install mosyan/unimount/unimount-rust`
class UnimountRust < Formula
  desc "Universal2 Rust Partition Mounter, Forensic 0-Bit Write-Blocker & Multi-Boot Daemon for macOS"
  homepage "https://github.com/mosyan/UniMount"
  version "2.0.0"
  url "https://github.com/mosyan/UniMount/releases/download/v#{version}/unimount-cli-#{version}-macos-universal.tar.gz"
  sha256 :no_check
  license "MIT"

  depends_on :macos

  def install
    bin.install "bin/unimount"
    sbin.install "bin/unimountd"
    pkgshare.install "system/com.mosyans.unimountd.plist"
    pkgshare.install "install-macos-rust.sh"
    generate_completions_from_executable(bin/"unimount", "completions")
  end

  def caveats
    <<~EOS
      To enable the privileged Root LaunchDaemon (recommended):
        sudo /bin/sh #{pkgshare}/install-macos-rust.sh
      Launch Embedded Web Control Center:
        unimount web
      Launch Interactive Terminal UI:
        unimount tui
    EOS
  end

  test do
    assert_match "unimount #{version}", shell_output("#{bin}/unimount version")
  end
end

