# homebrew-unimount

Official Homebrew Tap for **UniMount by Mosyans** (`https://github.com/mosyan/UniMount` · `https://mosyans.web.id`).

## Installation

```bash
# 1. Tap repository
brew tap mosyan/unimount

# 2. Install macOS Native Rust Universal2 CLI + Daemon (Recommended — Big Sur 11 → macOS 27)
brew install mosyan/unimount/unimount-rust

# OR install the full macOS Native Rust GUI App + CLI via Cask
brew install --cask mosyan/unimount/unimount-rust

# Legacy v1.0 Ruby Edition (still supported)
brew install mosyan/unimount/unimount
brew install --cask mosyan/unimount/unimount
```

## Publishing This Tap to GitHub

1. Create a public GitHub repository named `mosyan/homebrew-unimount`.
2. Copy the `Formula/` and `Casks/` directories from `homebrew-tap/` into that repository.
3. Update `sha256` in `Formula/unimount.rb`, `Casks/unimount.rb`, `Formula/unimount-rust.rb`, and `Casks/unimount-rust.rb`:
   ```bash
   shasum -a 256 dist/UniMount-2.0.0-macos-universal.dmg dist/unimount-cli-2.0.0-macos-universal.tar.gz
   ```
4. Push to GitHub — anyone worldwide can now run `brew install mosyan/unimount/unimount-rust` (or `mosyan/unimount/unimount`)!
