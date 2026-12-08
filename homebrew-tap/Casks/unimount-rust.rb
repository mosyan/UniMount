# Homebrew Cask for UniMount macOS Native Rust Edition (Universal2: Apple Silicon + Intel/AMD)
# Install via: `brew install --cask mosyan/unimount/unimount-rust`
cask "unimount-rust" do
  version "2.0.0"
  sha256 :no_check

  url "https://github.com/mosyan/UniMount/releases/download/v#{version}/UniMount-#{version}-macos-universal.dmg"
  name "UniMount (macOS Native Rust)"
  desc "Universal2 Partition Mounter, Forensic 0-Bit Write-Blocker & Multi-Boot Guard (macOS 11-27)"
  homepage "https://github.com/mosyan/UniMount"

  depends_on macos: ">= :big_sur"

  app "UniMount.app"
  binary "#{appdir}/UniMount.app/Contents/Resources/bin/unimount", target: "unimount"

  caveats <<~EOS
    UniMount macOS Native Rust (Universal2 arm64 + x86_64) has been installed.
    If macOS Gatekeeper blocks unsigned builds, run:
      xattr -dr com.apple.quarantine #{appdir}/UniMount.app
    Then launch UniMount.app or run `sudo unimount setup` to enable the Root LaunchDaemon.
  EOS
end

