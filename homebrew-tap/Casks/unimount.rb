# Homebrew Cask for UniMount GUI + CLI (`brew install --cask mosyans/unimount/unimount`)
cask "unimount" do
  version "1.0.0"
  sha256 "REPLACE_WITH_DMG_SHA256"

  url "https://github.com/mosyans/UniMount/releases/download/v#{version}/UniMount-#{version}.dmg"
  name "UniMount by Mosyans"
  desc "Universal Partition Mounter, Forensic Write-Blocker & Multi-Boot Guard for macOS"
  homepage "https://mosyans.web.id"

  depends_on macos: ">= :big_sur"

  app "UniMount.app"
  binary "#{appdir}/UniMount.app/Contents/Resources/bin/unimount", target: "unimount"

  caveats <<~EOS
    UniMount GUI and CLI (`unimount`) have been installed.
    Open UniMount.app or run `sudo unimount setup` to enable the Root LaunchDaemon.
  EOS
end
