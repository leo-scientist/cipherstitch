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
  a public key. A file that can't be a private key, such as a photo, is named before its
  passphrase is asked for. `hide_file` takes `recipient=`, and `reveal_file` takes
  `private_key=` and `passphrase=`. The key exchange is X25519, stored with Elligator 2 so
  that it looks like random bytes, in Standard and Research mode. Files hidden with a
  password read as before.
- The app hides for a public key too: *Who can open it* offers *Anyone with the password* or
  *One person, by their public key*. Paste their key or open their `.cspub` file, or drop
  it on the window, and a chip shows its fingerprint to check with them. The Options show
  *Classical key exchange* in place of the keyfile, and the footer says whom the file was
  hidden for.
- The app reveals with your private key too: *Unlock with* offers *Password* or *My private
  key*. Open your `.cskey` file or drop it on the window and type its passphrase. The key is
  unlocked as the reveal's first step and stays unlocked in memory until you clear it,
  choose *Password*, switch Research mode or close the window, so the next files don't ask
  again. When nothing is found, the error names your key's fingerprint to check with the
  sender, and the result card says *classical key exchange*.
- Post-quantum keys in Research mode: `ciphst keygen --pq --research` makes a PQ-ready key,
  whose public key (`ciphstpq1…`, about 2000 characters) adds a post-quantum part. Research
  mode hides for it with hybrid post-quantum key exchange, X-Wing over X25519 and
  ML-KEM-768 with the ciphertext encoded by Kemeleon, so the file stays unreadable to a
  future quantum computer. It adds 1268 bytes and is built on IETF drafts. `ciphst hide
  --classical` uses only the key's classical part, `--pq` asks for post-quantum, and the
  command says which one it used. Research mode warns when the post-quantum part takes more
  than a quarter of the carrier, and never refuses for it. Standard mode hides for a
  PQ-ready key through its classical part, with a note, and its reveal finds either kind.
  `ciphst capacity --research` adds the room with post-quantum key exchange, and
  `hide_file` takes `post_quantum=`. Without ML-KEM in the `cryptography` package, a
  PQ-ready key still works classically.
- The app makes key pairs too: the header's *Keys* menu, in both modes, opens a sheet with
  *New key pair…* (a passphrase with the mode's password minimum, then where to save the
  private key, never over a file) and *Get a public key back…* (a private key and its
  passphrase). It shows the public key's fingerprint, with *Copy*, the only clipboard write
  in the app, and *Save .cspub…*. *Make a key pair…* on Reveal opens it too.
- Post-quantum keys in the app, in Research mode: the Keys sheet asks for the *Kind*,
  *Classical* or *PQ-ready*, and Hide's *Key exchange* option offers *Classical* or *Hybrid
  post-quantum*, the default for a PQ-ready key each time one is chosen. The capacity bar
  stripes the post-quantum part, and a line under it warns when that part takes over a
  quarter of the carrier. Standard mode shows *Hybrid post-quantum* greyed out with a note
  that it uses the key's classical part. Chips and the public key card tag a PQ-ready key,
  and the result card says *hybrid post-quantum*.

### Changed

- Some abbreviated options need more letters, since new options share their start:
  `ciphst hide --re` (now also `--recipient`) must be at least `--res` for `--research`,
  `ciphst hide --p` (now also `--pq`) at least `--pr` for `--profile`, and
  `ciphst reveal --pr` (now also `--private-key`) at least `--pro` for `--profile`.
- A simpler app. Hide asks three numbered questions, *What to hide*, *Hide it in* and *Who
  can open it*, and Reveal two, *File to reveal* and *Unlock with*. Each turns into a check
  once answered, and an empty step is a card to drop a file on or click.
- The app's other choices moved to one Options line under the steps, which shows each
  option's value as a token: method, encryption, keyfile, Research parameters and where the
  file goes. A token opens a popover with that option, and *All options…* opens a sheet with
  every option. They last until the window closes, and the app still keeps no settings.
- The carrier file decides its kind, so the carrier type control is gone. The file's chip
  names the kind, the capacity bar reads like *24.6 KiB of 31.5 KiB safe size*, and the
  detection advice sits under the bar instead of in a row of its own.
- The password and its repeat sit side by side over one strength label, which says whether
  they match and what the mode needs.
- The footer always says what to do next, such as *Choose a file to hide it in* or *Enter
  the password twice*. Its buttons read *Hide* and *Reveal*.
- A reveal that finds nothing shows one block under the password, *Nothing found with this
  password.*, with short lines on what to check.
- Research mode is a switch named *Research* with a banner under the header on both pages.
  Standard mode's note line is gone.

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
