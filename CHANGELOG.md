# Changelog

Notable changes to CipherStitch, in the format of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Changes that are not released
yet go under *Unreleased*.

## [Unreleased]

### Added

- Public keys: a file can be hidden for someone's public key instead of a password, and only
  their private key reveals it. `ciphst keygen` makes a key pair, with the private key in a
  file locked by a passphrase, and prints the public key and its fingerprint. `ciphst hide
  -r` hides for a public key, `ciphst reveal -k` reveals with a private key, `ciphst pubkey`
  prints a lost public key again, and `ciphst capacity` adds the room for a file hidden for
  a public key. `hide_file` takes `recipient=`, and `reveal_file` takes `private_key=` and
  `passphrase=`. The key exchange is X25519, stored with Elligator 2 so that it looks like
  random bytes, in Standard and Research mode. Files hidden with a password read as before.

### Changed

- Two abbreviated options need more letters, since new options share their start:
  `ciphst hide --re` (now also `--recipient`) must be at least `--res` for `--research`,
  and `ciphst reveal --pr` (now also `--private-key`) at least `--pro` for `--profile`.

## [0.2.0] - 2026-12-03

### Added

- Passphrase suggestions: the dice button in the app's password field and
  `ciphst passphrase` draw six words from EFF's Long Wordlist, about 77 bits.
- Keyfiles: a file of 32 bytes to 16 MiB that joins the password in the key, so the hidden
  file can't be revealed without it. `ciphst keyfile` and the app's plus button make one
  with 32 random bytes. `ciphst hide` and `reveal` take `--keyfile`, the app has a Keyfile
  row on both pages, and `hide_file` and `reveal_file` take `keyfile=`. Files hidden
  without a keyfile read as before.

### Changed

- Standard mode requires a very strong password, one zxcvbn estimates would take at least
  10¹⁰ guesses (it was strong, 10⁸). Hovering over the app's password note or strength meter
  explains the minimum. Research mode still requires a strong password unless `crypto.minpw`
  says otherwise.

## [0.1.0] - 2026-11-09

The first release.

### Added

- Standard mode, the default, with three recommended methods: image LSB (PNG, BMP, TIFF),
  DCT coefficients (JPEG, or a camera RAW, PNG or TIFF compressed to JPEG with side
  information) and audio LSB (WAV, FLAC). All three use syndrome-trellis codes with
  content-adaptive costs, always encrypt (Argon2id, then AES-256-GCM, ChaCha20-Poly1305 or
  XChaCha20-Poly1305) and keep payloads at the advised size.
- Research mode: the other methods (phase coding, echo hiding, embedded object streams,
  DOCX whitespace padding, zero-width characters, sequential LSB replacement), the other
  ciphers and no encryption, the parameter editor, `.csprofile` profiles and other cost
  functions (WOW, S-UNIWARD, MiPOD, UERD).
- Extensions: drop-in methods, ciphers, parameter groups and cost functions for Research
  mode, with a contract, load-time checks and a testing helper.
- The `ciphst` command line, the `ciphst-gui` desktop app and the Python API (`hide_file`,
  `reveal_file`, `capacity`). The app keeps no record of its use: no settings, and its file
  dialogs leave Qt's folder history as it was.
- The detectability study: 3,000 ALASKA v2 photos per method against detectors trained on
  CipherStitch's own output, with the protocol and results in `benchmarks/detectability/`
  and a summary in `docs/detectability.md`.

[Unreleased]: https://github.com/leo-scientist/cipherstitch/compare/0.2.0...HEAD
[0.2.0]: https://github.com/leo-scientist/cipherstitch/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/leo-scientist/cipherstitch/releases/tag/0.1.0
