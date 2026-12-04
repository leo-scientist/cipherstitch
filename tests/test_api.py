"""The package's own API: ``cipherstitch.capacity``, ``hide_file`` and ``reveal_file``, with
a password or for a public key."""

from pathlib import Path

import pytest

import cipherstitch
from cipherstitch import catalog, service, standard
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.service import HideOptions

from .conftest import ImageFactory

PASSWORD = "quiet harbour 47 lanterns"  # noqa: S105
TEXT = "Every word here can carry two bits. " * 400


def _estimate(cover: Path, method: MethodId) -> service.Estimate:
    options = HideOptions(method=method, cipher=CipherId.AES_GCM, password=PASSWORD)

    return service.estimate(cover, "", 0, options)


def test_capacity_is_standards_advised_size_or_researchs_capacity(
    make_image: ImageFactory,
) -> None:
    """A 512 × 512 PNG holds about 76 000 bytes, while Standard mode takes about 8 400."""
    cover = make_image(size=(320, 240))
    estimate = _estimate(cover, MethodId.LSB)

    assert estimate.advised is not None
    assert estimate.available is not None
    assert estimate.advised < estimate.available
    assert cipherstitch.capacity(cover) == estimate.advised
    assert cipherstitch.capacity(cover, research=True) == estimate.available
    assert service.mode_capacity(cover) == service.ModeCapacity(MethodId.LSB, estimate.advised)


def test_standard_capacity_of_a_jpeg_is_dcts(make_image: ImageFactory) -> None:
    """Both modes refuse a JPEG cover for LSB, so the capacity is DCT's."""
    pytest.importorskip("jpeglib")
    cover = make_image("photo.jpg", size=(320, 240))
    estimate = _estimate(cover, MethodId.DCT)

    assert estimate.advised is not None
    assert estimate.available is not None
    assert service.mode_capacity(cover) == service.ModeCapacity(MethodId.DCT, estimate.advised)
    assert service.mode_capacity(cover, research=True) == service.ModeCapacity(
        MethodId.DCT, estimate.available
    )


@pytest.mark.parametrize("research", [False, True], ids=["standard", "research"])
def test_capacity_names_the_extra_a_jpeg_needs(
    make_image: ImageFactory, monkeypatch: pytest.MonkeyPatch, research: bool
) -> None:
    """On a core-only install, LSB's refusal of a lossy cover would hide that DCT needs only
    the jpeg extra."""
    cover = make_image("photo.jpg", size=(320, 240))
    monkeypatch.setattr(
        catalog.Requirement, "is_installed", property(lambda self: self.module != "jpeglib")
    )

    with pytest.raises(cipherstitch.NotAvailableError, match=r"^DCT .* needs the jpeg extra"):
        cipherstitch.capacity(cover, research=research)


def test_standard_capacity_names_why_standard_mode_cant_hide(tmp_path: Path) -> None:
    cover = tmp_path / "cover.txt"
    cover.write_text(TEXT, encoding="utf-8")

    with pytest.raises(cipherstitch.NotAvailableError, match=f"^{standard.OFF}: no recommended"):
        cipherstitch.capacity(cover)

    assert service.mode_capacity(cover, research=True).method == MethodId.ZERO_WIDTH
    assert cipherstitch.capacity(str(cover), research=True) > 0


def test_standard_capacity_names_a_cover_standard_mode_refuses(make_image: ImageFactory) -> None:
    cover = make_image("grey.bmp", size=(160, 120), mode="L")

    with pytest.raises(cipherstitch.NotAvailableError, match=f"^{standard.OFF}: "):
        cipherstitch.capacity(cover)


def test_paths_may_be_strings(make_image: ImageFactory, secret_file: Path, tmp_path: Path) -> None:
    cover, output = make_image(size=(320, 240)), tmp_path / "cover-2.png"

    assert cipherstitch.capacity(str(cover)) == cipherstitch.capacity(cover)

    cipherstitch.hide_file(str(cover), str(secret_file), str(output), PASSWORD)
    revealed = cipherstitch.reveal_file(str(output), str(tmp_path / "out"), PASSWORD)

    assert revealed.read_bytes() == secret_file.read_bytes()


def test_hide_file_raises_the_exported_error_for_a_standard_refusal(
    secret_file: Path, tmp_path: Path
) -> None:
    cover = tmp_path / "cover.txt"
    cover.write_text(TEXT, encoding="utf-8")

    with pytest.raises(cipherstitch.NotAvailableError, match=standard.OFF):
        cipherstitch.hide_file(cover, secret_file, tmp_path / "cover-2.txt", PASSWORD)


def test_the_api_hides_for_a_public_key(
    make_image: ImageFactory, secret_file: Path, tmp_path: Path
) -> None:
    """The recipient's key as text (whitespace and case aside), or its .cspub file's path as a
    str or a Path. The private key file and its passphrase reveal it, and nothing else does."""
    key_path, cspub = tmp_path / "me.cskey", tmp_path / "me.cspub"
    public = service.new_private_key(key_path, PASSWORD).public_key()
    service.save_public_key(cspub, public)
    cover = make_image(size=(320, 240))

    recipients: tuple[str | Path, ...] = (f" {public.text.upper()}\n", str(cspub), cspub)

    for index, recipient in enumerate(recipients):
        output = tmp_path / f"out-{index}.png"
        cipherstitch.hide_file(cover, secret_file, output, recipient=recipient)

        with pytest.raises(cipherstitch.NoHiddenDataError):
            cipherstitch.reveal_file(output, tmp_path / "wrong", PASSWORD)

        revealed = cipherstitch.reveal_file(
            str(output), tmp_path / f"out-{index}", private_key=str(key_path), passphrase=PASSWORD
        )

        assert revealed.read_bytes() == secret_file.read_bytes()


def test_the_api_raises_the_exported_key_errors(
    make_image: ImageFactory, secret_file: Path, tmp_path: Path
) -> None:
    cover, output, key_path = make_image(size=(320, 240)), tmp_path / "out.png", tmp_path / "k"
    public = service.new_private_key(key_path, PASSWORD).public_key()
    damaged = public.text[:-1] + ("q" if public.text[-1] != "q" else "p")

    not_a_key = tmp_path / "hello.cspub"
    not_a_key.write_text("hello", encoding="utf-8")

    with pytest.raises(cipherstitch.InvalidPublicKeyError, match=r"^hello\.cspub isn't a Ciph"):
        cipherstitch.hide_file(cover, secret_file, output, recipient=str(not_a_key))

    with pytest.raises(FileNotFoundError):  # not key text, so a path
        cipherstitch.hide_file(cover, secret_file, output, recipient="hello")

    with pytest.raises(cipherstitch.DamagedPublicKeyError, match=r"^This public key is damaged"):
        cipherstitch.hide_file(cover, secret_file, output, recipient=damaged)

    with pytest.raises(cipherstitch.NotAvailableError, match=r"^Hide with a password or a public"):
        cipherstitch.hide_file(cover, secret_file, output, PASSWORD, recipient=public.text)

    cipherstitch.hide_file(cover, secret_file, output, recipient=public.text)

    with pytest.raises(cipherstitch.UnlockError, match=r"^Couldn't unlock k\. The passphrase"):
        cipherstitch.reveal_file(
            output, tmp_path, private_key=key_path, passphrase=f"not {PASSWORD}"
        )

    with pytest.raises(cipherstitch.CipherStitchError, match=r"its passphrase go together$"):
        cipherstitch.reveal_file(output, tmp_path, private_key=key_path)
