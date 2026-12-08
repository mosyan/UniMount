# Homebrew Formula for UniMount CLI (`brew install mosyan/unimount/unimount`)
class Unimount < Formula
  desc "Universal Partition Mounter, Forensic Write-Blocker & Multi-Boot Daemon for macOS"
  homepage "https://github.com/mosyan/UniMount"
  url "https://github.com/mosyan/UniMount/archive/refs/tags/v1.0.0.tar.gz"
  sha256 "3f81d01c7557751825e6803b8936643e60aa229bed6a61a44616d9c30dcab9f9"
  license "MIT"
  head "https://github.com/mosyan/UniMount.git", branch: "main"

  depends_on :macos

  def install
    libexec.install "bin", "daemon", "config", "scripts", "vendor", "app", "completions", "docs"

    (bin/"unimount").write <<~EOS
      #!/bin/zsh
      export UNIMOUNT_ROOT="#{libexec}"
      exec /usr/bin/ruby "#{libexec}/bin/unimount" "$@"
    EOS
    chmod 0755, bin/"unimount"

    zsh_completion.install libexec/"completions/_unimount"
    bash_completion.install libexec/"completions/unimount.bash" => "unimount"
    fish_completion.install libexec/"completions/unimount.fish"
    man1.install libexec/"docs/unimount.1"
  end

  def caveats
    <<~EOS
      To install bundled filesystem drivers (macFUSE, ntfs-3g, fuse2fs, fuse-ufs)
      and enable the passwordless Root LaunchDaemon (recommended):
        sudo unimount setup

      Read the complete CLI Field Manual:
        man unimount
    EOS
  end

  test do
    assert_match "unimount v#{version}", shell_output("#{bin}/unimount version")
  end
end
