"""The command line's public keys: ``keygen``, ``pubkey``, ``hide -r``, ``reveal -k`` and the
public key's line of ``capacity`` (docs/user-guide.md#public-keys)."""

import json
import os
import sys
from pathlib import Path

import pytest

from cipherstitch import cli, cli_keys, extension_loader, payload, service
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.errors import NotAvailableError
from cipherstitch.recipients import keys
from cipherstitch.service import ModeCapacity, PrivateKey, PublicKey, ResearchReveal

from .conftest import ImageFactory

VERY_STRONG = "Correct-Horse-42!"  # very strong, as Standard mode asks
STRONG = "harbour lanterns"  # strong: Research's default minimum, not Standard's
ADVICE = (
    "Read the fingerprint to anyone who sends you files, in person or by phone, so they can "
    "check that the public key they hold is yours"
)
RESEARCH_HINT = "Reveal with --research and the same --method and --cipher"


def _prompts(monkeypatch: pytest.MonkeyPatch, *answers: str) -> list[str]:
    """Answers the hidden prompts in turn and returns the prompts asked, as they come. One
    prompt more than ``answers`` fails the test."""
    asked: list[str] = []
    replies = iter(answers)

    def answer(prompt: str) -> str:
        asked.append(prompt)
        reply = next(replies, None)

        if reply is None:
            raise AssertionError(f"asked {prompt!r}")

        return reply

    monkeypatch.setattr("getpass.getpass", answer)

    return asked


@pytest.fixture
def private_key(tmp_path: Path) -> Path:
    path = tmp_path / "me.cskey"
    service.new_private_key(path, VERY_STRONG)

    return path


@pytest.fixture
def note(tmp_path: Path) -> Path:
    path = tmp_path / "note.txt"
    path.write_bytes(b"meet at noon")

    return path


def _public_key(path: Path) -> PublicKey:
    return service.unlock_private_key(path, VERY_STRONG).public_key()


def _hidden_for(key: PublicKey, cover: Path, note: Path, output: Path) -> Path:
    service.hide_file(cover, note, output, recipient=key.text)

    return output


def test_keygen_prints_the_public_key_on_stdout_and_the_rest_on_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """So that ``ciphst keygen me.cskey > me.pub`` saves the public key alone."""
    path = tmp_path / "me.cskey"
    asked = _prompts(monkeypatch, VERY_STRONG, VERY_STRONG)

    assert cli.main(["keygen", str(path)]) == 0

    key = _public_key(path)
    out, err = capsys.readouterr()

    assert asked == ["Passphrase: ", "Repeat passphrase: "]
    assert out == f"{key.text}\n"
    assert err.splitlines() == [
        f"Saved the private key to {path}",
        f"Fingerprint: {key.fingerprint}",
        ADVICE,
        "Keep me.cskey and its passphrase safe. If you lose either one, files sent to this key "
        "can't be revealed by anyone",
    ]


def test_keygen_saves_the_public_key_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path, public = tmp_path / "me.cskey", tmp_path / "me.cspub"
    _prompts(monkeypatch, VERY_STRONG, VERY_STRONG)

    assert cli.main(["keygen", str(path), "--public", str(public)]) == 0

    key = _public_key(path)
    out, err = capsys.readouterr()

    assert service.read_public_key(public) == key
    assert public.read_text(encoding="ascii") == out == f"{key.text}\n"
    assert err.splitlines()[:3] == [
        f"Saved the private key to {path}",
        f"Saved the public key to {public}",
        f"Fingerprint: {key.fingerprint}",
    ]


def test_keygen_says_the_private_key_is_saved_when_the_public_key_cant_be(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The key text and the private key's line come first, and the error says how to save the
    public key later: a retry would find the private key there."""
    if sys.platform == "win32" or getattr(os, "geteuid", lambda: 1)() == 0:
        pytest.skip("a read-only folder doesn't stop Windows or root")

    path, locked = tmp_path / "me.cskey", tmp_path / "locked"
    locked.mkdir()
    public = locked / "me.cspub"
    _prompts(monkeypatch, VERY_STRONG, VERY_STRONG)
    locked.chmod(0o500)

    try:
        assert cli.main(["keygen", str(path), "--public", str(public)]) == 1
    finally:
        locked.chmod(0o700)

    out, err = capsys.readouterr()

    assert out == f"{_public_key(path).text}\n"
    assert err.splitlines() == [
        f"Saved the private key to {path}",
        f"error: Couldn't save the public key to {public}: Permission denied. The private key "
        f"is saved, and ciphst pubkey {path} --public {public} saves its public key later",
    ]
    assert not public.exists()


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ([], "error: Standard mode needs a very strong passphrase. Try a few uncommon words"),
        (["--research"], None),
    ],
    ids=["standard", "research"],
)
def test_keygen_takes_the_modes_minimum(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    error: str | None,
) -> None:
    path = tmp_path / "me.cskey"
    _prompts(monkeypatch, STRONG, STRONG)

    assert cli.main(["keygen", str(path), *options]) == (0 if error is None else 1)

    err = capsys.readouterr().err

    if error is None:
        assert service.unlock_private_key(path, STRONG)
    else:
        assert err.startswith(error)
        assert err.endswith("hint: ciphst passphrase suggests a passphrase that qualifies\n")
        assert not path.exists()


@pytest.mark.parametrize(
    ("answers", "error"),
    [
        (("",), "error: Passphrase must not be empty"),
        ((VERY_STRONG, "other"), "error: Passphrases do not match"),
    ],
    ids=["empty", "mismatch"],
)
def test_keygen_refuses_bad_passphrase_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answers: tuple[str, ...],
    error: str,
) -> None:
    path = tmp_path / "me.cskey"
    _prompts(monkeypatch, *answers)

    assert cli.main(["keygen", str(path)]) == 1
    assert capsys.readouterr().err.strip() == error
    assert not path.exists()


@pytest.mark.parametrize(
    ("private", "public", "error"),
    [
        ("taken.txt", None, "taken.txt already exists"),
        ("me.cskey", "taken.txt", "taken.txt already exists"),
        ("me.cskey", "me.cskey", "--public needs a path other than the private key's"),
        ("me.cskey", "nodir/me.cspub", "Can't save in {tmp}/nodir: there is no such folder"),
    ],
    ids=["private-exists", "public-exists", "same-path", "no-folder"],
)
def test_keygen_never_replaces_a_file_and_says_so_before_asking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    private: str,
    public: str | None,
    error: str,
) -> None:
    taken = tmp_path / "taken.txt"
    taken.write_text("keep me", encoding="utf-8")
    _prompts(monkeypatch)
    options = [] if public is None else ["--public", str(tmp_path / public)]

    assert cli.main(["keygen", str(tmp_path / private), *options]) == 1
    assert capsys.readouterr().err == f"error: {error.format(tmp=tmp_path)}\n"
    assert taken.read_text(encoding="utf-8") == "keep me"
    assert not (tmp_path / "me.cskey").exists()


def test_keygen_never_follows_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    link = tmp_path / "me.cskey"
    link.symlink_to(tmp_path / "elsewhere.cskey")
    _prompts(monkeypatch)

    assert cli.main(["keygen", str(link)]) == 1
    assert capsys.readouterr().err == "error: me.cskey already exists\n"
    assert not (tmp_path / "elsewhere.cskey").exists()


def test_pubkey_prints_the_public_key_again(
    private_key: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key, public = _public_key(private_key), tmp_path / "again.cspub"
    asked = _prompts(monkeypatch, VERY_STRONG, VERY_STRONG)

    assert cli.main(["pubkey", str(private_key)]) == 0
    assert capsys.readouterr() == (f"{key.text}\n", f"Fingerprint: {key.fingerprint}\n{ADVICE}\n")
    assert cli.main(["pubkey", str(private_key), "--public", str(public)]) == 0
    assert asked == ["Passphrase for me.cskey: "] * 2
    assert service.read_public_key(public) == key
    assert capsys.readouterr().err.splitlines()[0] == f"Saved the public key to {public}"


def test_pubkey_refuses_a_wrong_passphrase_and_an_existing_file_first(
    private_key: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _prompts(monkeypatch, "not the passphrase")
    public = tmp_path / "me.cspub"

    assert cli.main(["pubkey", str(private_key), "--public", str(public)]) == 1
    assert capsys.readouterr() == (
        "",
        "error: Couldn't unlock me.cskey. The passphrase is wrong, or this isn't a "
        "CipherStitch private key\n",
    )
    assert not public.exists()
    assert cli.main(["pubkey", str(private_key), "--public", str(private_key)]) == 1
    assert capsys.readouterr().err == "error: me.cskey already exists\n"


@pytest.mark.parametrize("command", ["pubkey", "reveal"])
def test_a_private_key_that_cant_be_read_is_named_before_its_passphrase(
    make_image: ImageFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    folder = tmp_path / "keys"
    folder.mkdir()
    _prompts(monkeypatch)

    def run(path: Path) -> int:
        if command == "pubkey":
            return cli.main(["pubkey", str(path)])

        return cli.main(["reveal", str(make_image()), "-d", str(tmp_path), "-k", str(path)])

    assert run(tmp_path / "missing.cskey") == 1
    assert "missing.cskey" in capsys.readouterr().err
    assert run(folder) == 1
    assert capsys.readouterr().err == "error: Private key keys is a folder, not a file\n"

    photo = make_image("photo.png")  # chosen by mistake: no passphrase asked for

    assert run(photo) == 1
    assert capsys.readouterr().err == "error: photo.png isn't a CipherStitch private key\n"


@pytest.mark.parametrize("source", ["text", "file", "pasted"])
def test_hide_for_a_public_key_and_reveal_with_the_private_key(
    make_image: ImageFactory,
    private_key: Path,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    source: str,
) -> None:
    """A recipient is key text, a .cspub file, or text as a chat may pass it on."""
    key, embedded, out_dir = _public_key(private_key), tmp_path / "out.png", tmp_path / "out"
    public = tmp_path / "me.cspub"
    service.save_public_key(public, key)
    recipient = {
        "text": key.text,
        "file": str(public),
        "pasted": f"  {key.text[:30].capitalize()}\n{key.text[30:]} ",
    }[source]
    _prompts(monkeypatch)  # a public key takes no password

    assert (
        cli.main(["hide", str(make_image()), str(note), "-o", str(embedded), "-r", recipient]) == 0
    )
    assert capsys.readouterr() == (
        f"Hidden note.txt in {embedded}\n",
        f"Hiding for the public key with the fingerprint {key.fingerprint}. Check it with the "
        "recipient, in person or by phone\n",
    )

    asked = _prompts(monkeypatch, VERY_STRONG)

    assert cli.main(["reveal", str(embedded), "-d", str(out_dir), "-k", str(private_key)]) == 0
    assert asked == ["Passphrase for me.cskey: "]
    assert (out_dir / "note.txt").read_bytes() == b"meet at noon"


@pytest.mark.parametrize(
    ("options", "error"),
    [
        (
            ["-e"],
            "--recipient and --encrypt don't go together. Hide with a password or a public "
            "key, not both",
        ),
        (
            ["--keyfile", "key.bin"],
            "--recipient and --keyfile don't go together. A keyfile goes with a password, not "
            "a public key",
        ),
        (["--research", "--cipher", "none"], "--recipient needs a cipher other than none"),
    ],
    ids=["password", "keyfile", "no-cipher"],
)
def test_a_public_key_takes_no_password_no_keyfile_and_always_encrypts(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    error: str,
) -> None:
    key = PrivateKey(service.KeyKind.CLASSICAL, bytes(range(32))).public_key()
    output = tmp_path / "out.png"
    _prompts(monkeypatch)
    args = ["hide", str(make_image()), str(note), "-o", str(output), "-r", key.text]

    assert cli.main([*args, *options]) == 1
    assert capsys.readouterr().err == f"error: {error}\n"
    assert not output.exists()


@pytest.mark.parametrize(
    ("recipient", "error"),
    [
        (
            "nope.cspub",
            "nope.cspub is not a public key or a file. A public key starts with ciphst1 or "
            "ciphstpq1",
        ),
        ("cover.png", "cover.png isn't a CipherStitch public key"),
        ("damaged", keys.DAMAGED),
    ],
)
def test_hide_says_why_a_recipient_isnt_a_public_key(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    recipient: str,
    error: str,
) -> None:
    cover, output = make_image(), tmp_path / "out.png"
    text = PrivateKey(service.KeyKind.CLASSICAL, bytes(range(32))).public_key().text
    value = {"damaged": f"{text[:-1]}{'q' if text[-1] != 'q' else 'p'}"}.get(recipient, recipient)
    monkeypatch.chdir(tmp_path)

    assert cli.main(["hide", str(cover), str(note), "-o", str(output), "-r", value]) == 1
    assert capsys.readouterr().err == f"error: {error}\n"
    assert not output.exists()


def test_the_research_hint_needs_no_e_with_a_public_key(
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """-e would clash with -r, and Research mode encrypts for a public key anyway."""
    cover = tmp_path / "cover.txt"
    cover.write_text("Every word here can carry two bits. " * 400, encoding="utf-8")
    key = PrivateKey(service.KeyKind.CLASSICAL, bytes(range(32))).public_key()
    _prompts(monkeypatch)
    args = ["hide", str(cover), str(note), "-o", str(tmp_path / "s.txt"), "-r", key.text]

    assert cli.main(args) == 1
    assert capsys.readouterr().err.splitlines()[1:] == [
        "hint: Research mode allows this. Add --research"
    ]


def test_a_public_key_counts_in_the_advised_size(
    make_image: ImageFactory,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Its frame takes 16 bytes more than a password's: 7977 bytes over with a password."""
    large = tmp_path / "large.bin"
    large.write_bytes(bytes(10_000))  # the 256 × 256 cover is advised 2.0 KiB
    key = PrivateKey(service.KeyKind.CLASSICAL, bytes(range(32))).public_key()
    args = ["hide", str(make_image(size=(256, 256))), str(large), "-o", str(tmp_path / "s.png")]

    assert cli.main([*args, "-r", key.text]) == 1
    assert capsys.readouterr().err == (
        "error: Payload is 7993 bytes over the advised 2.0 KiB for this carrier\n"
    )


def test_a_public_key_turns_a_profiles_none_into_the_default_cipher(
    make_image: ImageFactory,
    private_key: Path,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """As -e and --keyfile do: profiles never carry keys, and a public key always encrypts."""
    plain = tmp_path / "plain.csprofile"
    document = {"format": "cipherstitch-profile", "version": 1, "defaults": 1, "cipher": "none"}
    plain.write_text(json.dumps({**document, "method": "lsb"}), encoding="utf-8")
    embedded, key = tmp_path / "out.png", _public_key(private_key)
    _prompts(monkeypatch)
    hide = ["hide", str(make_image()), str(note), "-o", str(embedded), "--profile", str(plain)]

    assert cli.main([*hide, "-r", key.text]) == 0

    research = ResearchReveal(MethodId.LSB, CipherId.AES_GCM)
    unlocked = service.unlock_private_key(private_key, VERY_STRONG)
    revealed = service.reveal(embedded, tmp_path / "out", research=research, private_key=unlocked)

    assert revealed.key_exchange == service.KeyExchange.CLASSICAL


@pytest.mark.parametrize("hidden_with", ["password", "key"])
def test_a_reveal_with_a_private_key_and_a_password_tries_both(
    make_image: ImageFactory,
    private_key: Path,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    hidden_with: str,
) -> None:
    cover, embedded = make_image(), tmp_path / "out.png"

    if hidden_with == "key":
        _hidden_for(_public_key(private_key), cover, note, embedded)
    else:
        service.hide_file(cover, note, embedded, VERY_STRONG)

    asked = _prompts(monkeypatch, VERY_STRONG, VERY_STRONG)
    reveal = ["reveal", str(embedded), "-d", str(tmp_path / "out"), "-k", str(private_key), "-e"]

    assert cli.main(reveal) == 0
    assert asked == ["Passphrase for me.cskey: ", "Password: "]
    assert (tmp_path / "out" / "note.txt").read_bytes() == b"meet at noon"


def test_a_plain_payload_found_with_the_key_is_warned_about(
    make_image: ImageFactory,
    private_key: Path,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """reveal -k tries plain frames first, and "Revealed" alone would read as if the key had
    opened the file."""
    plain = tmp_path / "plain.png"
    service.hide_file(make_image(), note, plain, research=True)
    _prompts(monkeypatch, VERY_STRONG)
    out = tmp_path / "out"

    assert cli.main(["reveal", str(plain), "-d", str(out), "-k", str(private_key)]) == 0
    assert capsys.readouterr() == (
        f"Revealed {out / note.name}\n",
        f"warning: {cli_keys.PLAIN_NOT_FOR_THE_KEY}\n",
    )
    assert cli_keys.PLAIN_NOT_FOR_THE_KEY == (
        "the file was hidden without encryption, not for your key, so nothing proves who hid "
        "it or that it is unchanged"
    )


def test_a_wrong_passphrase_stops_the_reveal_before_the_password(
    make_image: ImageFactory,
    private_key: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    asked = _prompts(monkeypatch, "not the passphrase")
    reveal = ["reveal", str(make_image()), "-d", str(tmp_path), "-k", str(private_key), "-e"]

    assert cli.main(reveal) == 1
    assert asked == ["Passphrase for me.cskey: "]
    assert capsys.readouterr().err.startswith("error: Couldn't unlock me.cskey.")


@pytest.mark.parametrize(
    ("options", "answers", "message", "last_hint"),
    [
        (
            [],
            (VERY_STRONG,),
            payload.KEY_NOT_FOUND_MESSAGE,
            f"hidden with a password? Add -e to type it. Hidden in Research mode? {RESEARCH_HINT}",
        ),
        (
            ["-e"],
            (VERY_STRONG, VERY_STRONG),
            payload.NOT_FOUND_MESSAGE,
            f"hidden in Research mode? {RESEARCH_HINT}",
        ),
        (
            ["--research", "--method", "lsb", "--cipher", "aes-256-gcm"],
            (VERY_STRONG,),  # a cipher asks for no password with a key
            payload.KEY_NOT_FOUND_MESSAGE,
            "the method, cipher and parameters must be the ones used for hiding. Give "
            "parameters other than the defaults with --profile",
        ),
    ],
    ids=["key", "key-and-password", "research"],
)
def test_a_reveal_with_another_key_names_this_keys_fingerprint(
    make_image: ImageFactory,
    private_key: Path,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    answers: tuple[str, ...],
    message: str,
    last_hint: str,
) -> None:
    other = PrivateKey(service.KeyKind.CLASSICAL, bytes(range(32))).public_key()
    embedded = _hidden_for(other, make_image(), note, tmp_path / "out.png")
    _prompts(monkeypatch, *answers)
    reveal = ["reveal", str(embedded), "-d", str(tmp_path / "out"), "-k", str(private_key)]

    assert cli.main([*reveal, *options]) == 1

    lines = capsys.readouterr().err.splitlines()

    # A core-only install adds the install hint of the ciphers it couldn't try.
    assert lines[0].startswith(f"error: {message}")
    assert lines[1:] == [
        "hint: ask the sender which fingerprint they hid it for. This key's is "
        f"{_public_key(private_key).fingerprint}",
        f"hint: {last_hint}",
    ]


def test_a_private_key_needs_a_cipher(
    make_image: ImageFactory,
    private_key: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _prompts(monkeypatch)
    research = ["--research", "--method", "lsb", "--cipher", "none"]

    assert cli.main(["reveal", str(make_image()), "-k", str(private_key), *research]) == 1
    assert capsys.readouterr().err == "error: --private-key needs a cipher other than none\n"


@pytest.mark.parametrize(
    ("command", "answers"),
    [("keygen", ()), ("keygen", (VERY_STRONG,)), ("reveal", ()), ("pubkey", ())],
    ids=["keygen", "keygen-repeat", "reveal", "pubkey"],
)
@pytest.mark.parametrize(
    ("error", "code", "message"),
    [(EOFError, 1, "error: no passphrase given\n"), (KeyboardInterrupt, 130, "\n")],
    ids=["input-closed", "ctrl-c"],
)
def test_an_abandoned_passphrase_prompt_ends_without_a_traceback(
    make_image: ImageFactory,
    private_key: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
    answers: tuple[str, ...],
    error: type[BaseException],
    code: int,
    message: str,
) -> None:
    replies = iter(answers)

    def abandon(_prompt: str) -> str:
        reply = next(replies, None)

        if reply is None:
            raise error

        return reply

    monkeypatch.setattr("getpass.getpass", abandon)
    args = {
        "keygen": ["keygen", str(tmp_path / "new.cskey")],
        "reveal": ["reveal", str(make_image()), "-d", str(tmp_path), "-k", str(private_key)],
        "pubkey": ["pubkey", str(private_key)],
    }[command]

    assert cli.main(args) == code
    assert capsys.readouterr().err == message
    assert not (tmp_path / "new.cskey").exists()


def test_the_key_commands_never_load_the_extensions(
    make_image: ImageFactory,
    note: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Standard mode, as every command without --research."""

    def load() -> extension_loader.Loaded:
        raise AssertionError("Standard mode loaded the extensions")

    monkeypatch.setattr(extension_loader, "load", load)
    path, public, embedded = tmp_path / "me.cskey", tmp_path / "me.cspub", tmp_path / "out.png"
    cover = make_image()
    _prompts(monkeypatch, VERY_STRONG, VERY_STRONG, VERY_STRONG, VERY_STRONG)

    assert cli.main(["keygen", str(path), "--public", str(public)]) == 0
    assert cli.main(["pubkey", str(path)]) == 0
    assert cli.main(["hide", str(cover), str(note), "-o", str(embedded), "-r", str(public)]) == 0
    assert cli.main(["reveal", str(embedded), "-d", str(tmp_path / "out"), "-k", str(path)]) == 0
    assert cli.main(["capacity", str(cover)]) == 0
    assert capsys.readouterr().out.splitlines()[-1].startswith("For a public key: ")


def test_the_capacity_line_names_another_method_and_a_refusal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A public key's frame takes a wider lead, which the cover rules may weigh otherwise."""
    cover = tmp_path / "cover.png"

    def mode_capacity(
        path: Path, *, research: bool, with_extensions: bool, key_exchange: object
    ) -> ModeCapacity:
        assert (path, with_extensions, key_exchange) == (
            cover,
            False,
            service.KeyExchange.CLASSICAL,
        )

        if not research:
            raise NotAvailableError("Off in Standard mode: too flat")

        return ModeCapacity(MethodId.LSB_REPLACEMENT, 90)

    monkeypatch.setattr(service, "mode_capacity", mode_capacity)
    standard, research = ModeCapacity(MethodId.LSB, 50), ModeCapacity(MethodId.LSB, 100)

    assert cli_keys.key_room(cover, standard, research, with_extensions=False) == (
        "For a public key: 90 bytes in Research mode with Sequential LSB replacement. "
        "Off in Standard mode: too flat"
    )


@pytest.mark.parametrize(
    ("command", "phrases"),
    [
        ("keygen", ["--public PATH", "Standard mode's (very strong)"]),
        ("pubkey", ["--public PATH", "private key file"]),
        ("hide", ["--recipient KEY", "its text (ciphst1...) or its .cspub file"]),
        ("reveal", ["--private-key PRIVATE_KEY", "Asks for its passphrase"]),
    ],
)
def test_the_help_explains_the_key_options(
    capsys: pytest.CaptureFixture[str], command: str, phrases: list[str]
) -> None:
    with pytest.raises(SystemExit):
        cli.main([command, "--help"])

    help_text = " ".join(capsys.readouterr().out.split())

    assert all(phrase in help_text for phrase in phrases)
    assert "``" not in help_text
