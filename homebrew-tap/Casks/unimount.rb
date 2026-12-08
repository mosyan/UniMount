# Homebrew Cask for UniMount GUI + CLI (`brew install --cask mosyan/unimount/unimount`)
cask "unimount" do
  version "1.0.0"
  sha256 "bdad59f5746dbfa4429ba58cd773b8eddec48e3679ad9bb5898d0d8fa59531e3"

  url "https://github.com/mosyan/UniMount/releases/download/v#{version}/UniMount-#{version}.dmg"
  name "UniMount"
  desc "Universal Partition Mounter, Forensic Write-Blocker & Multi-Boot Guard for macOS"
  homepage "https://github.com/mosyan/UniMount"

  depends_on macos: ">= :big_sur"

  app "UniMount.app"
  binary "#{appdir}/UniMount.app/Contents/Resources/bin/unimount", target: "unimount"

  caveats <<~EOS
    UniMount GUI and CLI (`unimount`) have been installed.
    If macOS Gatekeeper blocks opening the app on Apple Silicon / macOS 15-26, run:
      xattr -dr com.apple.quarantine #{appdir}/UniMount.app
    Then open UniMount.app or run `sudo unimount setup` to enable the Root LaunchDaemon.
  EOS
end
