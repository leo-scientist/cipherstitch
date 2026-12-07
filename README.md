<img src="src/cipherstitch/gui/resources/app-icon/cipherstitch_128.png" width="96" alt="">

# CipherStitch

[![CI](https://img.shields.io/github/actions/workflow/status/leo-scientist/cipherstitch/ci.yml?branch=main&label=CI)](https://github.com/leo-scientist/cipherstitch/actions/workflows/ci.yml)
[![CodeQL](https://img.shields.io/github/actions/workflow/status/leo-scientist/cipherstitch/codeql.yml?branch=main&label=CodeQL)](https://github.com/leo-scientist/cipherstitch/actions/workflows/codeql.yml)
[![License](https://img.shields.io/github/license/leo-scientist/cipherstitch?label=License)](LICENSE)

Hide any file inside an image, a recording, a document or a plain-text file, encrypted
with a password or for one person's public key. CipherStitch comes as a command-line tool,
a desktop app and a Python package.

CipherStitch is an educational project for research and teaching. Read
[Purpose and disclaimer](#purpose-and-disclaimer) before you use it.

<img src="assets/screenshots/hide.png" width="49%" alt="Hide: a PDF in a PNG, for anyone with the password">
<img src="assets/screenshots/reveal.png" width="49%" alt="Reveal: the PDF extracted and verified">

## What it does

- **Hides a file in a picture or a recording:** PNG, BMP, TIFF, JPEG, camera RAW, WAV and
  FLAC. Research mode adds PDF, DOCX and plain text.
- **Encrypts it:** a key derived with Argon2id, then AES-256-GCM, ChaCha20-Poly1305 or
  XChaCha20-Poly1305. The app and `ciphst passphrase` suggest a passphrase, and an optional
  keyfile can join the password.
- **Or hides it for one person:** their public key encrypts it and only their private key
  reveals it, so no password changes hands. Research mode adds PQ-ready keys, which join
  X25519 and ML-KEM-768 against a future quantum computer.
- **Leaves no readable marker:** no magic bytes and no readable header, and "wrong
  password" looks exactly like "nothing hidden".
- **Is hard to detect:** the changes go where the picture or the sound is busy, spread over
  the whole carrier in a secret order. We measured it against trained detectors (see
  [How hard is it to detect](#how-hard-is-it-to-detect)).
- **Advises a size:** the app and `ciphst capacity` show how much each carrier should hold
  before a payload gets easier to detect.
- **Handles files safely and leaves no traces:** revealing never overwrites a file, hiding
  writes its result atomically, and the app keeps no settings or history.

More in [Embedding methods](docs/methods.md) and the [Security model](docs/security.md).

## Standard and Research mode

Standard mode is the default everywhere. It offers only the recommended methods and
ciphers at their tested defaults, keeps payloads to the advised size and requires a very
strong password. Research mode (`--research`, or the app's switch) opens every method,
cipher and parameter for study. Its output may be easier to detect, so it is not for real
secrets.

|             | Standard mode                       | Research mode                                                 |
| ----------- | ----------------------------------- | ------------------------------------------------------------- |
| Methods     | LSB and DCT for images, audio LSB   | also phase coding, echo hiding, methods for PDF, DOCX and plain text, and sequential LSB replacement |
| Encryption  | always, with a recommended cipher   | any cipher, or none                                           |
| Public keys | classical key exchange              | also hybrid post-quantum, for PQ-ready keys                   |
| Payload     | up to the advised size              | up to the capacity                                            |
| Parameters  | the tested defaults                 | editable, kept in `.csprofile` profiles                       |
| Extensions  | never loaded                        | your own methods, ciphers and cost functions                  |

More in the [user guide](docs/user-guide.md#standard-and-research-mode).

## Quick start

You need Python 3.12 or later and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/leo-scientist/cipherstitch.git && cd cipherstitch
make install-app                                 # the CLI and the desktop app, every extra
ciphst capacity cover.png                        # how much the cover should hold
ciphst passphrase                                # a random six-word passphrase
ciphst hide cover.png report.pdf -o cover-2.png  # encrypts, asks for the password
ciphst reveal cover-2.png -d ./out -e            # -e: ask for the password
ciphst-gui                                       # the desktop app
```

To receive files without sharing a password, make a key pair and give out the public key:

```bash
ciphst keygen me.cskey --public me.cspub                 # you: a key pair, asks for a passphrase
ciphst hide cover.png report.pdf -o out.png -r me.cspub  # a sender: for your public key
ciphst reveal out.png -d ./out -k me.cskey               # you: reveal with your private key
ciphst pubkey me.cskey                                   # prints your public key again
```

The app does the same: *Keys* makes a key pair, and *Who can open it* hides for one
person's public key. `keygen --pq --research` makes a PQ-ready key for post-quantum key
exchange.

<img src="assets/screenshots/hide-public-key.png" width="49%" alt="Hide for one person: their public key and its fingerprint">
<img src="assets/screenshots/keys.png" width="49%" alt="Keys: a new key pair and its fingerprint">

More in the [user guide](docs/user-guide.md): every command and option, keyfiles, public
keys, the desktop app, Research mode and the Python API.

## Installation

Without uv, pip installs it straight from GitHub:

```bash
pip install "cipherstitch[gui] @ git+https://github.com/leo-scientist/cipherstitch"
```

Optional extras add the JPEG DCT method, camera RAW and FLAC carriers, XChaCha20-Poly1305,
PDF carriers and DOCX whitespace padding, and Research mode's phase coding and echo hiding.
Pick them inside the brackets, for example `uv tool install ".[gui,jpeg,raw,audio]"`, or
install every one with `make install-app`. An error that names a missing extra means: add
it inside the brackets and install again.

More in [Installation](docs/installation.md): every extra, platform notes, updating and
uninstalling.

## How hard is it to detect

**In our measurements, CipherStitch's payloads were far harder to detect than those of
popular tools such as OpenStego and steghide, and harder than HStego's, at the same size.**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/charts/detectability-dark.svg">
  <img src="assets/charts/detectability-light.svg" width="720" alt="A trained detector's error rate. Image LSB on a PNG: CipherStitch 0.474 at 5% and 0.369 at 20% of the capacity, HStego 0.465 and 0.338, OpenStego 0.273 and 0.135. DCT on a JPEG at quality 75: CipherStitch 0.462 and 0.394, HStego 0.367 and 0.341, steghide 0.109 and 0.009.">
</picture>

We measured it on 3,000 photos per method from the [ALASKA v2](https://alaska.utt.fr/)
dataset (512 × 512 pixels), against a detector trained on CipherStitch's own output, which
knows everything but the password. The table gives its error rate: 0.5 is a coin toss, 0
means it is never wrong. The tools measured are OpenStego 0.8.6, steghide 0.5.1 and HStego
0.6.1.

| Method, cover, payload                | CipherStitch | HStego    | Popular tool, same payload |
| ------------------------------------- | ------------ | --------- | -------------------------- |
| Image LSB, PNG, 5% of the capacity    | **0.474**    | 0.465     | 0.273 (OpenStego)          |
| Image LSB, PNG, 20% of the capacity   | **0.369**    | 0.338     | 0.135 (OpenStego)          |
| DCT, JPEG at quality 75, 5%           | **0.462**    | 0.367     | 0.109 (steghide)           |
| DCT, JPEG at quality 75, 20%          | **0.394**    | 0.341     | 0.009 (steghide)           |

Each payload is the bytes the first version hid at that share of its capacity, about 6% and
25% of image LSB's present one. The detector does find large payloads, so keep to the size
the app advises. Every number here is for Standard mode's methods at their defaults, with a
password.

More in [Detectability](docs/detectability.md): the full study, the tools that found
nothing, hiding while compressing to JPEG, and how the advised size was chosen.

## Limitations

- **Hidden is not invisible.** Steganalysis can detect image and audio embedding, and
  Research mode's document and text methods are visible to anyone who inspects the file
  closely. Encryption protects *what* is hidden. It does not hide the fact *that* something
  is hidden (see [Staying inconspicuous](docs/security.md#staying-inconspicuous)).
- **Lossy processing destroys the payload.** Re-compressing an image, converting audio to
  MP3, AAC or Ogg, or opening a text in an editor that strips zero-width characters is
  enough to lose it.
- **Research mode is not measured** beyond Standard mode's methods at their defaults.
  Its other methods, and any changed parameter, may be much easier to detect.

More in the [Security model](docs/security.md).

## Documentation

Everything else is in [docs/](docs/INDEX.md): the user guide, the embedding methods, the
security model, the detectability study, the architecture, extensions and the stored
format. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup, checks and conventions.
Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes.

## Purpose and disclaimer

CipherStitch is an educational project. Its purpose is scientific and educational: it
shows how steganography, steganalysis and authenticated encryption work in practice, and
publishes its methods, its stored format and its measurements in full. It is not a
commercial product, and neither its code nor its cryptography has been audited
independently.

- **No warranty.** CipherStitch is provided "as is", without warranty of any kind, under
  the [MIT License](LICENSE). Hidden data can be detected or lost, and a forgotten
  password or a lost private key cannot be recovered. Don't rely on it where detection or
  a lost file would put you or anyone else at risk.
- **No liability.** The author is not responsible for how CipherStitch is used, and
  accepts no liability for any damage, loss of data or legal consequences of its use.
- **Lawful use.** You alone are responsible for using it lawfully. Laws on encryption and
  on hiding data differ from country to country. Don't use CipherStitch to break the law,
  to hide illegal content or to harm others, and hide data only in files you have the
  right to use.

## License

[MIT](LICENSE) © 2026 Yurii Kit

This software is based in part on the work of the Independent JPEG Group: the JPEG
compression in `src/cipherstitch/media/precover.py` is a translation of its integer
arithmetic. [Third-party notices](THIRD_PARTY_NOTICES.md) lists the bundled font, icons and
word list with their licenses, the dataset of the detectability study and the licenses of
the dependencies.
