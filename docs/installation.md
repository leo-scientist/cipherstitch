# Installation

CipherStitch needs Python 3.12 or later. It is not on PyPI: install it from a checkout or
straight from GitHub.

## With uv

[uv](https://docs.astral.sh/uv/) installs the commands for your user, in an environment of
their own:

```bash
git clone https://github.com/leo-scientist/cipherstitch.git
cd cipherstitch
uv tool install ".[gui]"                 # CLI and desktop app
uv tool install .                        # CLI only
uv tool install ".[gui,audio,documents]" # with optional extras, see below
make install-app                         # CLI and desktop app with every extra
```

`make install-app EXTRAS=gui,audio` picks the extras instead.

## With pip

```bash
pip install "cipherstitch[gui] @ git+https://github.com/leo-scientist/cipherstitch"
```

## Optional extras

| Extra          | Adds                                                     | Installs             |
| -------------- | -------------------------------------------------------- | -------------------- |
| `gui`          | the desktop app                                          | PySide6 Essentials   |
| `crypto-extra` | XChaCha20-Poly1305                                       | PyNaCl               |
| `audio`        | FLAC carriers                                            | soundfile            |
| `documents`    | PDF carriers and DOCX whitespace padding (Research mode) | pikepdf, python-docx |
| `jpeg`         | the JPEG DCT method                                      | jpeglib              |
| `raw`          | camera RAW carriers for DCT                              | rawpy                |
| `ecc`          | phase coding, echo hiding (Research)                     | reedsolo             |

Everything else works without extras. When a carrier, a method or a cipher needs an extra
that is missing, the error says which one.

## Platform notes

jpeglib has no Linux aarch64 wheel, so the `jpeg` extra builds it from source there, which
needs a C compiler. pikepdf's macOS arm64 wheels need macOS 15 or later.

Making a PQ-ready key and hybrid post-quantum key exchange, both in Research mode, need
ML-KEM, which the `cryptography` wheels from PyPI have. A `cryptography` built against a
system OpenSSL older than 3.5 lacks it, and then only classical key exchange works (see
[Post-quantum keys](user-guide.md#post-quantum-keys)).

## Updating and uninstalling

From an up-to-date checkout (`git pull`), install again over the old version. `--force`
makes a fresh environment, so list the extras you installed with again:

```bash
uv tool install --force ".[gui,jpeg]"    # the extras you use, or make install-app
uv tool uninstall cipherstitch           # remove ciphst and ciphst-gui
```

CipherStitch keeps no settings or history of its own, so uninstalling removes it (see
[What the app keeps](security.md#what-the-app-keeps)).

## Running from a checkout

`make run` starts the desktop app without installing it, `make cli ARGS="capacity
cover.png"` runs the command line, and `make help` lists the other targets. The
development setup is in [CONTRIBUTING.md](../CONTRIBUTING.md).
