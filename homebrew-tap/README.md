# homebrew-unimount

Official Homebrew Tap for **UniMount by Mosyans** (`https://mosyans.web.id`).

## Installation

```bash
# 1. Tap repository
brew tap mosyans/unimount

# 2. Install Official CLI (`unimount`) + Zsh/Bash/Fish completions + man page
brew install mosyans/unimount/unimount

# OR install the full macOS GUI App + CLI via Cask
brew install --cask mosyans/unimount/unimount
```

## Publishing This Tap to GitHub

1. Create a public GitHub repository named `mosyans/homebrew-unimount`.
2. Copy the `Formula/` and `Casks/` directories from `homebrew-tap/` into that repository.
3. Update `sha256` in `Formula/unimount.rb` and `Casks/unimount.rb`:
   ```bash
   shasum -a 256 dist/UniMount-1.0.0.dmg
   ```
4. Push to GitHub — anyone worldwide can now run `brew install mosyans/unimount/unimount`!
