# Contributing to UniMount

Thank you for your interest in contributing to **UniMount**! We welcome community contributions to help improve filesystem support, daemon performance, and cross-platform multi-boot reliability on macOS.

---

## 🛠️ Development Setup

1. **Clone your fork:**
   ```bash
   git clone https://github.com/<your-username>/UniMount.git
   cd UniMount
   ```

2. **Verify prerequisites:**
   - macOS Monterey (12.x) or newer
   - Ruby 2.6+ (native macOS system ruby or Homebrew ruby)
   - macFUSE 4.x / 5.x installed

3. **Check daemon syntax:**
   ```bash
   ruby -c daemon/unimountd.rb
   ```

---

## 🌿 Branching Strategy & Workflow

- `main`: Production-ready branch. All releases are tagged from here.
- `feat/<feature-name>`: For new drivers, filesystem engines, or UI components.
- `fix/<bug-name>`: For bugfixes, shutdown handler adjustments, or hygiene patches.

---

## 📝 Commit Conventions

We follow the Conventional Commits specification:

- `feat(engine)`: Add or enhance filesystem driver engine
- `fix(daemon)`: Resolve unmount, timeout, or lock issues
- `docs(readme)`: Documentation or guide updates
- `refactor(core)`: Code cleanup without altering behavior

Example:
```bash
git commit -m "fix(daemon): increase graceful unmount timeout for slow mechanical drives"
```

---

## 🧪 Testing Guidelines

Before opening a Pull Request:
1. Validate Ruby syntax: `ruby -c daemon/unimountd.rb`
2. Test partition probe: `sudo ./daemon/unimountd.rb status`
3. Verify that the 4-layer hygiene hook executes cleanly without creating stray AppleDouble files on test partitions.

---

## 📬 Submitting a Pull Request

1. Push your branch to your fork.
2. Open a Pull Request against the `main` branch.
3. Describe the problem your change solves and include test output if possible.
4. Maintainers will review and merge once validated.
