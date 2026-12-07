# User guide

CipherStitch can be used three ways: the `ciphst` command, the `ciphst-gui` desktop
app, and the `cipherstitch` Python package. All three share the same options and produce
the same files.

## Command line

```text
ciphst hide CARRIER FILE -o OUTPUT [--research] [-e] [--keyfile KEYFILE]
            [-r KEY [--pq | --classical]] [--carrier KIND] [--method METHOD]
            [--cipher CIPHER] [--profile PROFILE]
ciphst reveal CARRIER [-d DIR] [-e] [--keyfile KEYFILE] [-k PRIVATE_KEY]
              [--research --method METHOD --cipher CIPHER] [--profile PROFILE]
ciphst capacity CARRIER [--research]
ciphst extensions
ciphst passphrase
ciphst keyfile PATH
ciphst keygen PATH [--public PATH] [--research [--pq]]
ciphst pubkey PATH [--public PATH]
ciphst --version
```

### `hide`

Hides `FILE` in `CARRIER` and saves the result to `OUTPUT`, in
[Standard mode](#standard-and-research-mode) unless `--research` is given.

| Option                 | Meaning                                                                 |
| ---------------------- | ----------------------------------------------------------------------- |
| `-o`, `--output`       | where to save the result (required), replacing any existing file        |
| `--research`           | [Research mode](#standard-and-research-mode): every carrier type, method and cipher |
| `-e`, `--encrypt`      | with `--research`, ask for a password and encrypt with AES-256-GCM. Standard mode always does |
| `--keyfile KEYFILE`    | a [keyfile](security.md#keyfiles) that joins the password. Encrypts, as `-e` does |
| `-r`, `--recipient KEY` | hide for someone's [public key](#public-keys) instead of a password: its text or its `.cspub` file. Not with `-e`, `--keyfile` or `--cipher none` |
| `--pq`                 | with `-r` and `--research`, [hybrid post-quantum](#post-quantum-keys) key exchange, which needs a PQ-ready key. Research mode's default for one |
| `--classical`          | with `-r`, classical key exchange, also for a PQ-ready key. Standard mode always uses it |
| `--cipher CIPHER`      | the cipher (any cipher but `none` implies `--encrypt`)                  |
| `--method METHOD`      | the embedding method                                                    |
| `--carrier KIND`       | `image`, `audio`, `document` or `text`, checked against the extension   |
| `--profile PROFILE`    | Research parameters from a [profile](#profiles), and its method and cipher unless given. Implies `--research` |

Ciphers: `aes-256-gcm`, `chacha20-poly1305`, `xchacha20-poly1305`, `aes-256-cbc-hmac`,
`fernet`, `none`. Methods: `lsb`, `dct`, `audio-lsb`, `phase-coding`, `echo-hiding`,
`object-stream`, `whitespace`, `zero-width`, and in Research mode the Experimental
`lsb-replacement` (see [Embedding methods](methods.md)). Research mode also takes the ids of
the [extensions](extensions.md) it loads, which `ciphst extensions` lists. Without
`--research`, any other id fails with
`Unknown method x. Extension methods run only in Research mode (--research)`, and an unknown
one in Research mode names the choices.

- **Default method:** the carrier type's first available method that the mode allows for
  the cover and that can write the output's format. A PNG or TIFF with `-o out.jpg` picks
  *DCT coefficients*, which compresses it to JPEG first, and a camera RAW (DNG, CR2, NEF,
  ARW and others, with the `raw` extra) always does. A JPEG cover gets *DCT coefficients*
  and must be saved as `.jpg` or `.jpeg`, because both modes refuse it for LSB.
- **Output format:** image LSB and sequential LSB replacement write `.png`, `.bmp`, `.tif`
  or `.tiff`, and DCT writes `.jpg` or `.jpeg`. Every other method keeps the carrier's
  extension.
- **Checks first:** the options, the output format and, in Standard mode, the advised size
  are checked before you are asked for the password. You type the password twice, and it
  must not be empty. Its strength is checked once you have typed it. With `-r` there is no
  password, and the command prints the fingerprint of the key it hides for. When the key is
  PQ-ready or in Research mode, it also prints the key exchange it uses and what that means
  (see [Post-quantum keys](#post-quantum-keys)).
- **Without encryption** (`--research` without `-e`) the command prints
  `warning: without --encrypt anyone who finds the payload can read it`.
- **An option Standard mode turns off** fails with `Off in Standard mode …`. When Research
  mode's default parameters allow it, a hint names the flags to add: `--research`, and
  `-e` to keep the encryption Standard mode would have used.
- **Detection risks**, such as a payload larger than the size advised for the carrier or
  LSB on a JPEG cover, are printed as `warning: …` lines before you are asked for the
  password. They never stop hiding (see
  [Staying inconspicuous](security.md#staying-inconspicuous)).
- **DOCX printer settings:** `object-stream` stores the payload as the document's
  printer settings, in place of the ones it had, or in a custom property with Research
  mode's `obj.loc`. A write with either document method removes what an earlier one left,
  except Research mode's space and tab padding (see
  [Embedding methods](methods.md#embedded-object-stream-pdf-docx)).

```bash
ciphst hide cover.png report.pdf -o cover-2.png
ciphst hide IMG_0042.CR2 report.pdf -o photo.jpg
ciphst hide scan.png report.pdf -o scan.jpg
ciphst hide cover.png report.pdf -o cover-3.png -r anna.cspub
ciphst hide essay.md key.txt -o essay-2.md --research -e
ciphst hide song.wav key.txt -o song-2.wav --research --method echo-hiding --cipher chacha20-poly1305
ciphst hide cover.png notes.txt -o out.png --research --method lsb --cipher none
```

### `reveal`

Extracts the hidden file from `CARRIER` into a directory, under its original name.

| Option               | Meaning                                                  |
| -------------------- | -------------------------------------------------------- |
| `-d`, `--output-dir` | where to save the file (default: the current directory)  |
| `-e`, `--encrypted`  | ask for the password used to hide                        |
| `--keyfile KEYFILE`  | the keyfile used to hide, if any. Asks for the password, as `-e` does |
| `-k`, `--private-key PRIVATE_KEY` | your [private key](#public-keys), for a file hidden for your public key. Asks for its passphrase. With `-e` too, the password is tried as well |
| `--research`         | try only `--method` and `--cipher`, which it needs        |
| `--method METHOD`    | with `--research`, the method used to hide               |
| `--cipher CIPHER`    | with `--research`, the cipher used to hide. Any but `none` asks for the password |
| `--profile PROFILE`  | the [profile](#profiles) used to hide: its parameters, and its method and cipher unless given. Implies `--research` |

- Without `--research`, the method and the cipher are detected, so only the password is
  needed (see [Standard and Research mode](#standard-and-research-mode)).
- When nothing is revealed, the error is the same whatever the cause. A hint follows: add
  `-e` if the payload was encrypted, or `-k` with your private key, or reveal with
  `--research` and the same `--method` and `--cipher` if it was hidden in Research mode.
  After a Research reveal, the hint says that the method, cipher and parameters must be the
  ones used for hiding, and that `--profile` gives parameters other than the defaults. A
  method the file type may hold that needs a missing extra adds its install hint to the
  error. After a reveal with `-k`, a first hint names your key's fingerprint, so that you
  can ask the sender which key they hid the file for.
- The directory given with `-d` is made if it does not exist.
- Revealing never overwrites a file. It fails with `… already exists in …` instead.
- If you give a password but the payload was not encrypted, a warning says that the
  password was not used and that nothing proves who hid the file or that it is unchanged.
  With `-k` the warning says that the file wasn't hidden for your key.

```bash
ciphst reveal cover-2.png -d ./out -e
ciphst reveal cover-3.png -d ./out -k me.cskey
ciphst reveal song-2.wav --research --method echo-hiding --cipher chacha20-poly1305
ciphst reveal photo-2.png --profile fast.csprofile
```

### `capacity`

Prints how many bytes the carrier has room for in each mode on a first line, and the same
for a file hidden for a public key on a second line. With `--research` a third line gives
the room with hybrid post-quantum key exchange. The 16-byte nonce or salt, the frame, the
file name and any encryption overhead come out of that room, so the file itself must be a
little smaller:

- **Standard mode:** the advised size, which is Standard mode's limit, with its own
  default method for the carrier (*DCT* for a JPEG or a camera RAW).
- **Research mode:** the capacity, with its default method and parameters.

When the two modes pick different methods, each number names its own. When Standard mode
can't use the carrier, its reason takes the place of its number. Research mode's number
counts the built-in methods only. `--research` lets an extension's method count too, for a
file only an extension takes, and loads the extensions to find it, and adds the third line.

The second line is the room for a file hidden for a [public key](#public-keys), whose frame
stores a 32-byte key in place of the 16-byte salt. It counts the modes the first line
counts, each 16 bytes smaller, or 0 with an extension's method that can't hold the key. It
names a mode's method when that differs from the first line's. When a mode can't hide for
a public key in this carrier, which its cover rules may decide for the key's frame alone,
that mode's reason follows the sizes.

```text
$ ciphst capacity cover.png
LSB: 76 bytes in Standard mode (the advised size), 633 bytes in Research mode
For a public key: 60 bytes in Standard mode, 617 bytes in Research mode
$ ciphst capacity notes.md
Zero-width characters: 2700 bytes in Research mode. Off in Standard mode: no recommended method for this carrier
For a public key: 2684 bytes in Research mode
$ ciphst capacity photo.png --research
LSB: 2448 bytes in Standard mode (the advised size), 20144 bytes in Research mode
For a public key: 2432 bytes in Standard mode, 20128 bytes in Research mode
For hybrid post-quantum key exchange: 18876 bytes in Research mode
```

The first is a 60 × 40 picture, and another picture of that size gives nearly the same
numbers (about 630 bytes in Research mode). A 512 × 512 photo is advised about 8 400
bytes of its 76 000 or so. The third line is the Research room less the 1268 bytes a
post-quantum frame takes beyond a password's, or why it can't run: Standard mode never uses
it, and it needs ML-KEM.

### `extensions`

Lists the [extensions](extensions.md) in the package's `extensions` folder
(`src/cipherstitch/extensions/` in a checkout), which only Research mode loads: each module
with its summary, then each method's id, wire id, carrier type and suffixes, each cipher's
id and wire id, each cost function's id and the parameter it is an option of, and the keys
of its parameters, which a [profile](#profiles) sets. An entry whose dependency is missing
says so, with the install hint. Every extension that couldn't load follows on stderr, with
every problem found and the traceback of an exception, and the exit status is then 1.

```text
$ ciphst extensions
line_spaces: An example method: one bit per line of a text file.
  method line-spaces · wire id 128 · text: .txt, .md
  parameters lines.mark
ocb_cipher: An example cipher: AES-256-OCB3 from cryptography.
  cipher aes-256-ocb3 · wire id 128
variance_costs: An example cost function: image LSB by the local variance.
  cost local-variance · limg.cost
```

A Research hide or reveal prints one `warning: extension x couldn't load: …` line for each
extension that failed, then goes on without it.

### `keyfile`

Makes a new [keyfile](security.md#keyfiles) at `PATH`: 32 random bytes that only you can
read. It never replaces a file. Hide and reveal with `--keyfile PATH`. Keep a copy apart
from your carriers, since nothing hidden with the keyfile can be revealed without it, and
keep it unchanged.

```text
$ ciphst keyfile /Volumes/USB/key.bin
Made the keyfile /Volumes/USB/key.bin. Keep a copy apart from your carriers. Files hidden with it can't be revealed without it, or after it changes
```

### `passphrase`

Prints a random passphrase to use as a password: six words drawn from EFF's
[Long Wordlist](https://www.eff.org/dice) of 7776 words, about 77 bits (see
[Choosing a password](security.md#choosing-a-password)). Nothing keeps it, so write it down
or keep it in a password manager before you hide with it.

```text
$ ciphst passphrase
sprinkled overtly anchovy t-shirt quarry unsaid
```

### `keygen`

Makes a key pair for [public keys](#public-keys): it asks for a passphrase twice, saves the
private key at `PATH` locked with it, and prints the public key. The passphrase must be
Very strong, as a password in Standard mode, or Strong with `--research`. It never
replaces a file: an existing `PATH` is refused before the passphrase is asked for.

The public key goes to stdout and everything else to stderr, so
`ciphst keygen me.cskey > me.pub` keeps the key alone in a file. `--public PATH` saves it in
a `.cspub` file too. If that save fails, the private key is already saved, and the error
says so: `ciphst pubkey` saves the public key once the problem is solved.

`--pq`, with `--research`, makes a PQ-ready key instead, whose public key starts with
`ciphstpq1` and is about 2000 characters long (see [Post-quantum keys](#post-quantum-keys)).
Without `--research` it fails with `Off in Standard mode: post-quantum encryption is in
Research mode (--research)` before the passphrase is asked for.

```text
$ ciphst keygen me.cskey --public me.cspub
Passphrase:
Repeat passphrase:
ciphst1qyq5s4q2cmq24qhv5wvp6djvcj7lxc6dg6am0ge5zaluk5fzdua2yrvwrkhq7ad35yy
Saved the private key to me.cskey
Saved the public key to me.cspub
Fingerprint: BD8B C23E CB17 E11E E4B1
Read the fingerprint to anyone who sends you files, in person or by phone, so they can check that the public key they hold is yours
Keep me.cskey and its passphrase safe. If you lose either one, files sent to this key can't be revealed by anyone
```

### `pubkey`

Asks for the passphrase of the private key at `PATH`, then prints its public key and
fingerprint, as `keygen` did. Use it when the public key is lost: the private key holds
everything needed to make it again. `--public PATH` saves it in a `.cspub` file too.

```text
$ ciphst pubkey me.cskey
Passphrase for me.cskey:
ciphst1qyq5s4q2cmq24qhv5wvp6djvcj7lxc6dg6am0ge5zaluk5fzdua2yrvwrkhq7ad35yy
Fingerprint: BD8B C23E CB17 E11E E4B1
Read the fingerprint to anyone who sends you files, in person or by phone, so they can check that the public key they hold is yours
```

### Exit status

| Code | Meaning                                                          |
| ---- | ---------------------------------------------------------------- |
| 0    | success                                                          |
| 1    | the operation failed, and the reason is printed as `error: …`. For `extensions`, an extension couldn't load |
| 2    | invalid arguments                                                |
| 130  | interrupted with Ctrl+C                                          |

## Desktop app

Start it with `ciphst-gui` (needs the `gui` extra). Each page asks a few numbered
questions, and each number turns into a check once it is answered. Everything else sits on
one Options line under them (see **Options** below). The footer always says what to do
next, or why the action can't run yet.

**Hide**

1. **What to hide:** drop a file on the card, or click it to choose one. The file's name is
   hidden too. *Type a message instead* switches to a text box, hidden as `message.txt`,
   and *Choose a file instead* switches back. The button on the file's chip drops it.
2. **Hide it in:** the carrier, the file you will share. The kinds the mode takes are listed
   at the right: photo or audio in Standard mode, also PDF, DOCX and text in Research mode.
   The file decides its kind, and its chip names it first, as in *Photo · 2400 × 1600 ·
   PNG*. A camera RAW, or a PNG or TIFF for *DCT coefficients*, is first compressed to JPEG
   to measure its capacity. On a large picture that takes a few seconds in the background.
   The footer says so meanwhile, and **Hide** waits for it.
3. **Who can open it:** two cards, *Anyone with the password* and *One person, by their
   public key*. Each keeps what you typed or chose while the other shows, until the window
   closes.
   - With the password, type it twice, side by side. The dice button in the first field
     suggests a passphrase of six random words and shows it. Write it down or keep it in a
     password manager, because it can't be recovered. The label under both fields says
     whether they match, what the mode needs, then the strength and the key derivation. The
     strength is a rough guide.
   - For one person, paste their public key, which starts with `ciphst1`, or click *Open
     .cspub…* for their key file. Spaces and line breaks a chat added don't matter. A valid
     key turns into a chip at once, with its fingerprint and where it came from, and the
     field is emptied. Text that isn't a key stays in the field with the reason under it,
     and a key with a typo or a missing part says that its checksum doesn't match. Check the
     fingerprint with them, in person or by phone, before the first file (see [Public
     keys](#public-keys)). The button on the chip clears the key. No password is needed, and
     only their private key reveals the file. A key with a post-quantum part gets the tag
     *PQ-ready* (see [Post-quantum keys](#post-quantum-keys)).
   - With *No encryption* (Research mode only) the cards give way to a line that says anyone
     who finds the payload can open it.

Under the carrier, the capacity bar shows how much room the payload takes, overhead
included. In Standard mode it reads like *24.6 KiB of 31.5 KiB safe size*: the safe size is
the size advised for the carrier, which the bar marks and hatches past. In Research mode the
limit is the whole capacity. With hybrid post-quantum key exchange the bar stripes the
post-quantum part from its left end, and the line adds *(1.2 KiB post-quantum)*. Lines under
the bar say when a choice makes the payload easier to detect. That happens, for example,
with a payload larger than the advised size, with LSB on a JPEG cover or on one so flat that
some changes may land in flat colour, with a document method that anyone can see by
inspecting the file, or with a post-quantum part that takes over a quarter of what a small
carrier holds. In Standard mode a payload over the advised size can't be hidden, and the
line says how much fits. The other lines are only advice, and hiding still works (see
[Staying inconspicuous](security.md#staying-inconspicuous)).

The footer says what is missing, in this order: *Choose what to hide*, *Choose a file to
hide it in*, *Too big for this carrier*, then *Choose a stronger password* and *Enter the
password twice*, or *Add their public key*. It names the reason instead when the options
can't work, for example a missing extra or a method that can't use the carrier. Then it
says *Ready* and **Hide** runs. Once done, it says *Saved as* and the file's name, or for a
public key *Hidden for* and the start of its fingerprint, as in *Hidden for 4F2A 9C1B… ·
harbour-2.png*, with a button that shows the file in Finder (or opens its folder on other
systems).

**Reveal**

1. **File to reveal:** drop the file you received on the card, or click it to choose one.
2. **Unlock with:** two cards, *Password* and *My private key*. Each keeps what you typed or
   chose while the other shows.
   - With the password the sender gave you. Leave it empty if the file was hidden without
     encryption.
   - With *My private key*, for a file hidden for your [public key](#public-keys): click
     *Open…* for your `.cskey` file, or drop it on the window, and type its passphrase. A
     file that can't be a private key, such as a photo or a `.cspub` file, is refused at
     once. Reveal unlocks the key as its first step, *Unlocking the private key*, then
     reveals with it. Once unlocked, the chip shows the key's fingerprint (with the
     *PQ-ready* tag for a key with a post-quantum part) and the passphrase field goes away,
     so the next files don't ask for it again. The unlocked key stays in
     memory only, until you click the chip's clear button, choose *Password*, switch
     Research mode or close the window. Choosing *Password* keeps the key file, locked.

In Standard mode Reveal tries every method and cipher the file type can hold, at Standard's
values, except the Experimental methods. The footer says *Choose the file to reveal*, with
your private key *Open your private key* and *Enter the passphrase of your private key*,
then *Ready*, and *Revealed* once the result card shows. The card shows the revealed file,
*integrity verified* for encrypted payloads, *classical key exchange* or *hybrid
post-quantum* for a file hidden for a public key, and a button that shows it in Finder. When
a password was typed or a private key used but the payload was not encrypted, a warning
under the card says that nothing proves who hid the file or that it is unchanged.

When nothing is revealed, one block under the password says *Nothing found with this
password.* whatever the cause, since CipherStitch can't tell a wrong password from a
changed file or one that holds nothing. Short lines under it say what to check: the
password or your private key if no password was typed, and in Standard mode that a file
hidden in Research mode needs Research mode and the same options. With your private key
the block says *Nothing found for this key.* and names your key's fingerprint, so that you
can ask the sender which key they hid the file for. A wrong passphrase stops the reveal
before anything else is tried, with *Couldn't unlock* and the key file's name, and the key
stays locked. A payload found but damaged says *Hidden data is truncated.* instead. Any
other failure, such as a file of that name already in the folder, shows in the footer.

**Keys**

The *Keys* menu in the header, in both modes, opens the Keys sheet over the window. *Make a
key pair…* in the empty private key chip on Reveal opens it too.

- **New key pair…** makes your [key pair](#public-keys). Type the passphrase for the private
  key twice, side by side. The dice button suggests one, and the label under both fields
  works as for a password: the passphrase must be as strong as a password in the mode, Very
  strong in Standard mode and what Hide's *Minimum password strength* parameter sets in
  Research mode. Nobody can recover it. *Create…* asks where to save the private key
  (`my-key.cskey` in your Documents folder is suggested) and never replaces a file: a name
  that is taken is refused, and *Create…* asks again. Making the key takes a moment, and
  the sheet can't be closed meanwhile. In Research mode the sheet first asks for the
  *Kind*: *Classical*, about 75 characters, or *PQ-ready*, which adds a post-quantum part
  and is about 2000 characters long (see [Post-quantum keys](#post-quantum-keys)). It is
  *Classical* each time the sheet opens.

  The sheet then says where the private key was saved, with *Show in Finder*, and shows
  your public key: its fingerprint, to read to the people who send you files, and its text,
  cut in the middle. *Copy* puts the whole key on the clipboard, the only thing the app
  ever copies. *Save .cspub…* saves it as a file, suggesting the private key's name, and
  never replaces a file either. Lose the private key file or its passphrase, and nobody can
  open the files sent to you.
- **Get a public key back…** is for a lost `.cspub` file: open your `.cskey` file, type its
  passphrase and click *Unlock*. The same card shows the public key, with *Copy* and *Save
  .cspub…*. A wrong passphrase says so, as on Reveal. The private key is used for its
  public key alone, and isn't kept.

Done, Cancel or Esc close the sheet, which forgets the passphrases and the keys it showed.

**Options**

The line under the steps shows the value of every other option as a token, such as *LSB*,
*AES-256-GCM*, *No keyfile* or the output's name. A token tinted in the accent colour is one
to notice, such as *No encryption*.

- Click a token for a popover with that one option and a line on what it does. A change
  shows on the token at once. Esc, a click outside or the close button closes the popover.
- *All options…*, at the end of the line and in every popover, opens the Options sheet over
  the window with every option of the page. *Done* or Esc closes it.
- A popover or the sheet closes when the page starts working, when you switch Research mode
  and when you switch between Hide and Reveal.
- Options last until you close the window. The app keeps nothing between launches (see
  [What the app keeps](security.md#what-the-app-keeps)).

On Hide:

- **Method:** the picker shows each method's tier, pros, cons and capacity. If the method
  shown can't use the chosen file, the first one that can takes its place, so a camera RAW
  gets *DCT coefficients*. Before a carrier is chosen it shows the method for photos.
- **Encryption:** the cipher. The Recommended ones are equally safe, and Reveal finds the
  cipher by itself. For a public key, *No encryption* is greyed out, since a public key
  always encrypts.
- **Keyfile**, while encrypting with a password: optional. Click the chip to choose a file,
  or make a new one with the plus button. Revealing then needs the same file (see
  [Keyfiles](security.md#keyfiles)).
- **Key exchange**, in place of the keyfile for a public key: *Classical*, the X25519
  exchange every public key has, or *Hybrid post-quantum* (Experimental) for a PQ-ready key
  in Research mode, where it is the default each time a key is chosen or Research mode is
  turned on. The token reads *Classical key exchange* or *Hybrid post-quantum*, tinted. The
  line under the choice says what it uses and adds. In Standard mode, for a classical key,
  or without ML-KEM, *Hybrid post-quantum* is greyed out, and hovering over it says why
  (see [Post-quantum keys](#post-quantum-keys)).
- **Research parameters**, in Research mode only (see below).
- **Save as:** by default the cover's own name in your Pictures, Music or Documents folder,
  with `-2`, `-3` and so on when that name is taken. CipherStitch never replaces a file. The
  format next to it is the cover's own when the method can write it. Image LSB and LSB
  replacement can also write PNG, BMP or TIFF, so they offer that choice. The other methods
  write one format only, which is shown but can't be changed. A file name typed in the save
  dialog with another extension, or none, gets the format's own.

In the Method and Encryption pickers, options that can't work with the chosen carrier file
or the other choices are greyed out and can't be picked. Hover over one to see why.

On Reveal, Standard mode has *Finds the method by itself*, whose popover says so, then
**Keyfile** (the one used for hiding, if one was) and **Save to** (your Downloads folder by
default). Research mode replaces the first with **Method**, **Encryption** and **Research
parameters** (see below). With *My private key* there is no Keyfile, since a keyfile goes
with a password only, and Research mode's *No encryption* is greyed out.

**Drag and drop.** Drop a file on the window and choose a zone: *Use as carrier* or *Hide
this file*. While Hide is for one person, a `.cspub` file gets a third zone, *Use as their
key*. On Reveal the file goes to *File to reveal*, and while Reveal is with your private
key, a `.cskey` file gets a third zone, *Use as my private key*.

**Research mode.** The app starts in [Standard mode](#standard-and-research-mode): Method
and Encryption list only what it offers, the capacity bar's limit is the advised size, and
the password must be Very strong. The strength label says so once a password is typed, as
in *Strong. Standard needs very strong*, and hovering over it explains why.

The *Research* switch at the top right, on both pages, lists every carrier kind, method and
cipher. A banner under the header says that Research mode is on, and the window title says
*CipherStitch — Research*. The app doesn't remember the switch: every launch starts in
Standard mode. Switching it off forgets a carrier of a kind Standard mode doesn't take and
moves the method and cipher to ones it offers. Switching it on keeps them.

In Research mode, the **Research parameters** option sums up the parameters that differ
from Standard's for the chosen method. Its token reads *Standard parameters* or the number
changed, tinted when a parameter that changes the stored format differs. On Hide its row
then warns that nothing in the file records it, so revealing needs the same values. *Load
profile…* takes the parameters of a [profile](#profiles) and shows its name until you
change a value. *Clear* then puts Standard's values back.

**Edit…** opens the parameter editor over the window, also over the Options sheet, which it
returns to when it closes:

- The groups the chosen method and encryption read are listed on the left, each with its
  number of parameters or of changes.
- Each parameter shows its kind, the constant it sets, what changing it does and, where
  there is one, a measured result. *Format* means revealing needs the same value.
  *Embedder* affects hiding only. *Guidance* is a rule, not part of the file.
- A row's reset button, or *Reset group*, puts Standard's values back. The one exception
  is the password minimum, `crypto.minpw`, which goes back to Research's Strong, a step
  below Standard's Very strong. The menu at the top offers presets: *Standard values*,
  *Fast STC (h = 4)* and *P-0 · no side information*, and the last eight profiles you
  loaded or exported since the app started, each where the listed groups have its
  parameters. A preset sets only the parameters listed, so changes made for another method
  stay.
- *Export…* saves the listed parameters, the method and the encryption as a
  [profile](#profiles).
- Values that can't work together are refused with the reason, and the row shows its last
  value again.
- *Done* or Esc closes the editor and hands the values to the page that opened it. They
  last until the app quits, also while Research mode is off, which ignores them. The app
  doesn't save them.

In Research mode, Reveal asks for what the hiding used, since files carry no settings. The
Options sheet and the Method popover say so. **Method** lists the methods that can hide in
the chosen file's type, each with its tier. **Encryption** and **Research parameters**
follow, and the parameters and their editor work as on Hide, with values of their own, so
revealing someone's file doesn't change what you hide with. With *No encryption* the
password and the keyfile aren't needed. *Load profile…* also sets the method and the
encryption the profile names. Reveal then tries only those choices, and when it finds
nothing it says to check them.

Opening a profile with the app (`ciphst-gui fast.csprofile`) shows Reveal in Research mode
with the profile loaded. A profile that can't be used opens the Options sheet, where the
Parameters row says why.

**Extensions.** Research mode also lists the methods and ciphers of the
[extensions](extensions.md), after the built-in ones and tagged *Experimental*. They are in
the Method and Encryption pickers, whose detail ends with *From the extension* and the
extension's name, and in Reveal's Method and Encryption options. An extension's method may
have parameters of its own, which the parameter editor shows with the built-in ones that
apply to it. An extension's cost functions follow the built-in ones in the *Cost function*
choices of the *LSB image* and *DCT* groups. A file whose suffix only an extension takes
can be chosen or dropped as a carrier, and the file dialogs and the drop zone list that
suffix. Standard mode drops such a file when you switch to it.

The app loads the extensions the first time you turn Research mode on. A slow extension
holds the window for that long, and a changed one needs a restart. Each extension that
couldn't load gets a line under the Research banner on both pages, for example *Extension x
couldn't load: ModuleNotFoundError: No module named 'scipy'*. Every problem and the
traceback go once to stderr, the terminal you started the app from. When an extension's
code fails while hiding or revealing, the footer shows *The extension x failed: …* and the
traceback goes to stderr too.

**No traces.** The app saves no settings and no history. It starts in Standard mode every
time, and it forgets the options, the parameters and the profiles used lately when it
quits. Its file dialogs leave the folder history Qt keeps as it was. [What the app
keeps](security.md#what-the-app-keeps) has the details and what the operating system may
still record.

**Progress and Cancel.** Each step is shown while an operation runs. Cancel returns to the
form at once. The operation stops at its next step and saves nothing.

## Standard and Research mode

**Standard mode** is the default on the command line and in the Python API. It keeps
only the safest choices and runs every method with its tested defaults. It lowers the risk
of detection, but it does not make hiding undetectable: statistical steganalysis can still
find a payload, only less often.

- **Recommended only:** carriers, methods and ciphers of the *Recommended* tier. Documents
  and text are off. So is *No encryption*, which means a password or a
  [public key](#public-keys) is required. That leaves the methods `lsb`, `dct` and
  `audio-lsb`, and the ciphers `aes-256-gcm`, `chacha20-poly1305` and `xchacha20-poly1305`.
- **Covers that change by the hidden bits alone:**
  - Image LSB needs an 8-bit RGB or RGBA PNG, BMP or TIFF that it does not have to
    convert. That rules out JPEG, WebP and JPEG-compressed TIFF covers, greyscale,
    palette, CMYK and 1-bit images, 16 bits per channel or 15–16 bits per pixel, and any
    colour that stands for transparency.
  - Image LSB also refuses a cover so flat that even a payload of the advised size could
    change some of its flat colour, meaning runs of 16 or more equal values in a row, as
    in blown-out sky, screenshots or graphics. LSB changes stand out there. Only a cover
    that is nearly all flat is refused: a screenshot that is three-quarters flat passes.
  - Audio LSB needs 16- or 24-bit samples, and refuses a recording so silent that even a
    payload of the advised size could change some of its digital silence.
  - DCT accepts every JPEG it can read, because it leaves flat areas untouched. It also
    accepts a RAW, PNG or TIFF that it compresses itself, except a JPEG-compressed TIFF.
- **No more than the advised size,** the one the app's capacity bar marks for the carrier
  (see [Staying inconspicuous](security.md#staying-inconspicuous)).
- **A very strong password:** "Very strong" on the app's strength meter, which
  [estimates](security.md#choosing-a-password) at least 10¹⁰ guesses. Anyone who has the
  file can try passwords offline for years. Common passwords with a digit and a symbol
  added, such as `Password1!`, stay "Weak". So does `пароль123`, because the meter counts
  each word in another script, such as Ukrainian, as a common English word. Four or more
  uncommon words pass, and so does a passphrase from the dice button or
  `ciphst passphrase`.

The format rules are read from the file's header. Finding flat colour or digital silence
decodes the whole carrier, once per version of the file.

**Research mode** (`--research`) is for studying the methods. It offers every carrier,
method and cipher, payloads up to the capacity, and parameters that change how the
methods work. Its output may be easier to detect, so it is not for real secrets.

- It offers the methods and ciphers of the [extensions](extensions.md) too, after the
  built-in ones and tagged *Experimental*. Standard mode never loads them, and its reveal
  never tries them, so a file hidden with one reveals only in Research mode, naming its
  method and cipher, and only while the extension is there.
- Its cover rules and password minimum are parameters. The cover rules start at
  Standard's: `limg.lossy` (JPEG, WebP, greyscale and palette covers for image LSB, off)
  and `laud.depth` (the lowest audio depth, 16 bits). `crypto.minpw` starts at Strong, a
  step below Standard's Very strong, and is checked only when encrypting. A nearly all-flat
  cover and a JPEG-compressed TIFF for DCT are only warnings in Research mode.
- The parameters are not stored in the file. Some of them change the stored format, and a
  payload hidden with them reveals only with the same values.

**Revealing.** Standard mode tries every method and cipher the file type can hold, at the
default parameters, except the Experimental methods. It reveals anything hidden in
Standard mode, and anything hidden in Research mode with a method that is not Experimental
and without changing a parameter. Research mode tries only the method, cipher and
parameters you give, and every unit order, so `frame.order` never has to match. Either
way, a failure gives one error that does not say why, because without the right password
CipherStitch can't tell a wrong password from a changed file or one with nothing hidden.

```bash
ciphst hide photo.png report.pdf -o photo-2.png
ciphst hide photo.png notes.txt -o photo-3.png --research --cipher none
ciphst reveal photo-3.png --research --method lsb --cipher none
```

## Public keys

A file can be hidden for one person's public key instead of a password. Only the holder of
the matching private key can reveal it, so nobody has to pass a password around. The
[security model](security.md#public-keys) says what this protects and what it doesn't.

**Make a key pair** once, as the person who will receive files: in the app with *Keys* →
*New key pair…* (see [Desktop app](#desktop-app)), or with
`ciphst keygen me.cskey --public me.cspub` (see [`keygen`](#keygen)).

- `me.cskey` is your **private key**. It is locked with the passphrase you type twice, which
  must be Very strong in Standard mode, as a password must. `ciphst passphrase` suggests
  one.
- `me.cspub` holds your **public key**, one line of text that starts with `ciphst1`. The
  same line is printed, so you can also paste it. If you lose it, `ciphst pubkey me.cskey`
  prints it again, and the app's *Keys* → *Get a public key back…* shows it.

**Share the public key** with anyone who should send you files: by email, in a chat or on a
web page. It is no secret.

**Check the fingerprint.** `keygen` and the app's Keys sheet show a fingerprint of five
groups of four hex digits, such as `BD8B C23E CB17 E11E E4B1`, and `hide -r` and the app's
public key chip show the fingerprint of the key a file is hidden for. Before the first
file, compare the two with the sender, in person or by phone. Whoever swaps the public key
on its way to the sender can read every file hidden for it, and a matching fingerprint
shows that the key is really yours.

**Hide for someone** in the app with *One person, by their public key* under *Who can open
it* (see [Desktop app](#desktop-app)), or with `-r` and their public key, as text or as
their `.cspub` file. No password is asked for:

```bash
ciphst hide cover.png report.pdf -o cover-3.png -r anna.cspub
ciphst hide cover.png report.pdf -o cover-3.png -r ciphst1qyq5s4q2cmq24qhv5wvp6djvcj7lxc6dg6am0ge5zaluk5fzdua2yrvwrkhq7ad35yy
```

- `-r` doesn't go with `-e`, `--keyfile` or `--cipher none`. A public key always encrypts,
  with the same ciphers as a password, and in Standard mode with the same rules.
- The frame takes 16 bytes more than a password's, as the second line of
  [`capacity`](#capacity) shows.
- One file has one recipient, and you can't reveal it yourself, so keep the original.
- The file doesn't show who hid it. Anyone who has a public key can hide a file for it.
- A `--profile` works as with a password, and its cipher `none` gives way to the default
  cipher, as with `-e`. Profiles never hold keys.

**Reveal with your private key** in the app with *My private key* under *Unlock with* (see
[Desktop app](#desktop-app)), or with `-k`, which asks for its passphrase:

```text
$ ciphst reveal cover-3.png -d ./out -k me.cskey
Passphrase for me.cskey:
Revealed out/report.pdf
```

- A wrong passphrase stops with `Couldn't unlock me.cskey. The passphrase is wrong, or this
  isn't a CipherStitch private key`, before anything else is tried. A file of another size
  than a private key file, such as a photo, is refused before the passphrase is asked for.
- When nothing is found, a hint names your key's fingerprint, so that you can ask the sender
  which key they hid the file for.
- Add `-e` when a file may have been hidden either for your key or with a password: both
  are tried. A Research reveal (`--research --method … --cipher …`) with `-k` asks for no
  password unless `-e` is given, and its cipher can't be `none`.

**Keep the private key safe.** Nobody can recover a lost `.cskey` file or a forgotten
passphrase, CipherStitch included, and every file hidden for that key is then lost. Keep a
copy of the file somewhere safe, and keep it to yourself: whoever has it can try passphrases
offline.

### Post-quantum keys

A classical key's exchange is X25519, which a large quantum computer could one day break.
Research mode also makes **PQ-ready** keys, which add a post-quantum part, and hides for
them with **hybrid post-quantum** key exchange, X25519 and ML-KEM-768 together. A file
hidden that way stays unreadable as long as either one holds. The way they are joined
(X-Wing) and the encoding that makes the ML-KEM ciphertext look random (Kemeleon) are IETF
drafts, which is why they are in Research mode only. The
[security model](security.md#post-quantum-keys) says what this protects and what it doesn't.

**Make a PQ-ready key** with `--pq` and `--research`, or in the app's Keys sheet in
Research mode with *Kind: PQ-ready*. Its public key starts with `ciphstpq1` and is about
2000 characters long. The private key file is the same as a classical one's.

```bash
ciphst keygen me.cskey --public me.cspub --research --pq
```

**Hide for a PQ-ready key** in Research mode, where hybrid post-quantum key exchange is the
default. In the app, the *Key exchange* option shows it, and *Classical* can be chosen
instead (see [Desktop app](#desktop-app)). The command says which key exchange it used:

```text
$ ciphst hide photo.png report.pdf -o photo-2.png -r anna.cspub --research
Hiding for the public key with the fingerprint AAC7 FE79 99E3 7D3C 1B39. Check it with the recipient, in person or by phone
Key exchange: hybrid post-quantum. Uses both parts of their PQ-ready key. Adds 1.2 KiB, built on IETF drafts.
Hidden report.pdf in photo-2.png
```

- `--classical` uses only the key's classical part, which adds 16 bytes as for any public
  key. `--pq` asks for hybrid post-quantum, and fails for a classical key with `Their public
  key is classical, so it has no post-quantum part to use`.
- The post-quantum part takes 1252 bytes of the carrier, 1268 more than a password in all.
  When that is more than a quarter of what the carrier holds, under about 5 KiB, a
  `warning: The post-quantum part takes 1.2 KiB, over a quarter of what this file holds.
  Classical key exchange takes 16 B.` comes first. It never stops the hide. A payload too
  large with the post-quantum part fails as any payload too large does, and
  `ciphst capacity --research` shows the room.
- In Standard mode a PQ-ready key works as a classical key, through its classical part, and
  the command and the app's *Key exchange* option say so: `Key exchange: classical. Their
  key is PQ-ready, but Standard uses its classical part. Turn Research on to try the
  post-quantum part.` Standard mode refuses `--pq`, with a hint to add `--research`.

**Reveal** as with any private key, `-k me.cskey`, in either mode: the reveal tries both key
exchanges a PQ-ready key allows, so it doesn't matter which one the sender used.

Post-quantum key exchange needs ML-KEM, which the `cryptography` package has when it is
built with OpenSSL 3.5 or later, as its published wheels are. Without it, a PQ-ready key
still works through its classical part, and `keygen --pq`, `hide --pq` and Research mode's
default for a PQ-ready key fail with `Post-quantum encryption needs ML-KEM, …`. Add
`--classical` to hide for the key's classical part. The app greys out *Hybrid
post-quantum* and *Kind: PQ-ready* with that reason, and hides classically. An unlocked
PQ-ready private key then shows no fingerprint, since its fingerprint covers the
post-quantum part.

## Profiles

A hidden file never carries its settings, since anything in it would show that a payload is
there. A payload hidden with changed parameters that change the stored format reveals only
with the same values. A profile keeps them: a `.csprofile` file, UTF-8 JSON, that the app
exports from the parameter editor and that `--profile` reads.

```json
{
  "format": "cipherstitch-profile",
  "version": 1,
  "name": "Fast STC",
  "created": "2026-11-02T15:40:00Z",
  "app": "CipherStitch 0.1.0",
  "defaults": 1,
  "method": "lsb",
  "cipher": "aes-256-gcm",
  "params": { "stc.h": 4, "stc.kept": 6 }
}
```

- `params` holds only the values that differ from Standard's, by their `group.param` key
  as the editor shows it. `defaults` numbers the built-in defaults they differ from. If a
  later release changes a default, it keeps the old ones under their number, so an old
  profile still gives the same settings.
- `method` and `cipher` are optional. Reveal starts from them, and `--method` and
  `--cipher` override them. They may name an extension's entries. A profile that names one
  this CipherStitch doesn't know is refused with
  `… doesn't know, 'x' (an extension that isn't installed?)`.
- `name` and `note` are optional, and the app shows them as they are: a name of at most 80
  characters, a note of at most 2000, neither with a control or format character. A
  profile that repeats a key is refused rather than read with the last value.
- A profile never holds a password, a key, a salt or a nonce. It does name the method,
  cipher and parameters a file was hidden with, so keep it apart from the files if that
  matters.
- A profile from a newer CipherStitch is refused with the advice to update. Parameters this
  version doesn't know are left out when hiding, with a warning. Revealing refuses them,
  because it would find nothing without them. An extension's parameters are known while it
  is loaded. For a key in a group no built-in has, the warning and the refusal add that an
  extension may be missing. Hiding refuses a cost function no loaded extension has, with
  `… to a cost function this CipherStitch doesn't know, 'x' (an extension that isn't
  installed?)`. Revealing doesn't need it and goes on.

## Python API

```python
from pathlib import Path

from cipherstitch import capacity, hide_file, reveal_file

print(capacity("cover.png"), capacity("cover.png", research=True))
password = "quiet harbour 47 lanterns"
hide_file("cover.png", "report.pdf", Path("cover-2.png"), password=password)
revealed = reveal_file("cover-2.png", Path("out"), password=password)
```

Paths may be strings or `pathlib.Path` objects.

- `hide_file(carrier_path, secret_path, output_path, password=None, *, research=False,
  keyfile=None, recipient=None, post_quantum=None)` hides in Standard mode, which encrypts
  with AES-256-GCM and needs a very strong password. A [keyfile](security.md#keyfiles) joins
  the password. A `recipient` hides the file for that [public key](#public-keys) instead of
  a password: its text (a string starting `ciphst1` or `ciphstpq1`) or the path of its
  `.cspub` file. Its key exchange follows the mode, classical in Standard mode and
  [hybrid post-quantum](#post-quantum-keys) for a PQ-ready key with `research=True`.
  `post_quantum=False` keeps it classical, and `post_quantum=True` asks for post-quantum,
  which Standard mode and a classical key refuse with `NotAvailableError`. `post_quantum`
  goes only with a `recipient`: without one it is refused with `Key exchange applies only to
  a public key`. With `research=True`, it encrypts when a password is given and stores a
  masked plain frame otherwise (see [Stored format](format.md#unencrypted)). The password
  must still be strong, as Research mode's `crypto.minpw` parameter asks by default. Pass
  other settings to `service.hide_options` to lower it. The method is chosen as on the
  command line.
- `reveal_file(carrier_path, output_dir, password=None, *, keyfile=None,
  private_key=None, passphrase=None)` saves the file in `output_dir`, made if missing, and
  returns its path. Give the keyfile used to hide, if any. A file hidden for a public key
  reveals with the `private_key` file's path and its `passphrase`, which go together.
- `capacity(carrier_path, *, research=False)` is a number `ciphst capacity` prints:
  Standard mode's advised size, or with `research=True` the capacity. The nonce or salt,
  the frame, the file name and the encryption overhead come out of it, so the file must
  be a little smaller (see [`capacity`](#capacity)). When Standard mode can't use the
  carrier, it raises `NotAvailableError` with the reason.

A carrier, payload or folder that can't be read or written raises the usual `OSError`,
such as `FileNotFoundError` or `PermissionError`. Every other error derives from
`cipherstitch.CipherStitchError`. The package also exports `CapacityError`,
`NoHiddenDataError`, `NotAvailableError` (an option, carrier or cover the mode turns off,
or a missing extra), `UnsupportedFormatError`, `InvalidFileNameError`,
`InvalidPublicKeyError` (text or a file that isn't a public key), its subclass
`DamagedPublicKeyError` (a key whose checksum doesn't match) and `UnlockError` (a wrong
passphrase, or a file that isn't a private key).

For full control (method, cipher, progress, detection, mode, parameters), use
`cipherstitch.service`, the API the CLI and the app are built on. `service.hide_options`
and `service.HideOptions` default to [Standard mode](#standard-and-research-mode), and
`service.hide` then enforces every rule. Pass `is_research=True` for Research mode, and
`settings` (a `cipherstitch.params.settings.Settings`) to change its parameters, which
`service.hide_options` then checks the method and the cover against.
`service.reveal` takes a `service.ResearchReveal(method, cipher, settings)` to reveal in
Research mode.

```python
from dataclasses import replace
from pathlib import Path

from cipherstitch import service
from cipherstitch.catalog import CipherId, MethodId
from cipherstitch.params.settings import Settings
from cipherstitch.payload import HiddenFile

carrier, output = Path("song.wav"), Path("song-2.wav")
method, cipher = MethodId.ECHO_HIDING, CipherId.CHACHA20
settings = Settings.of({"echo.seg": 40})  # it changes the stored format: reveal needs it too
options = service.hide_options(
    carrier, output, cipher, method=method, is_research=True, settings=settings
)
options = replace(options, password="quiet harbour 47 lanterns")
service.hide(carrier, HiddenFile("key.txt", b"..."), output, options)

research = service.ResearchReveal(method, cipher, settings)
result = service.reveal(output, Path("out"), "quiet harbour 47 lanterns", research=research)
print(result.path, result.method, result.cipher)
```

## Troubleshooting

| Message                                                       | What to do                                                      |
| ------------------------------------------------------------- | --------------------------------------------------------------- |
| `… needs the X extra, see Installation in README.md`          | install the extra (see [Installation](installation.md#optional-extras)) |
| `Couldn't reveal anything. …`                                 | check the password and `-e`, and for Research mode the method, cipher and parameters. The carrier may also have been re-compressed, converted or edited |
| `Payload is N bytes, this carrier can hide at most M`         | use a larger carrier, a higher-capacity method or a smaller payload |
| `… is too small to hide a file with …`                        | use a larger carrier or a higher-capacity method                |
| `… can't hold this payload reliably with …`                   | try another method or carrier. For phase coding and echo hiding, try a louder recording |
| `Output must be one of: …`                                    | give the output one of the listed extensions                    |
| `Off in Standard mode …`                                      | choose an allowed option or cover, or use Research mode        |
| `Off in the Research parameters …`                            | choose another cover, or allow it with the `limg.lossy` or `laud.depth` parameter |
| `Payload is … over the advised … for this carrier`            | use a larger carrier or a smaller payload                       |
| `Standard mode needs a very strong password …`                | use a few more uncommon words, or a passphrase from `ciphst passphrase` or the dice button |
| `Couldn't reveal anything. It may be hidden for another key …` | ask the sender which fingerprint they hid it for, or add `-e` if it may have been hidden with a password |
| `Couldn't unlock … The passphrase is wrong, …`                | type the private key's passphrase again, and check that the file is your `.cskey` |
| `This isn't a CipherStitch public key …`, `… isn't a CipherStitch public key`, `… is not a public key or a file` | give the text that starts `ciphst1` or `ciphstpq1`, or the `.cspub` file |
| `… is damaged and its checksum doesn't match`                 | a character changed or went missing. Ask the recipient to send the key again, or use their `.cspub` file |
| `Post-quantum encryption needs ML-KEM, …`                     | add `--classical` to hide for the key's classical part, or install `cryptography` from its published wheels, which have ML-KEM |
| `Their public key is classical, so it has no post-quantum part to use` | leave out `--pq`, or ask the recipient for a PQ-ready key   |
| `warning: The post-quantum part takes 1.2 KiB, …`             | use a larger carrier, or `--classical` if the recipient doesn't need post-quantum protection |
| `… already contains zero-width characters`                    | use another text as the carrier                                 |
| `… uses an unsupported package layout`                        | save the DOCX again from a word processor, or use `--method whitespace` |
| `… already exists in …`                                       | reveal into another directory, or move the existing file        |
| `… is too large to read`, `… is too long to read`             | use a smaller carrier. Pictures are read up to about 89 megapixels and recordings up to about 3 hours of stereo |
| `… decodes to far more than a recording would`                | the FLAC is nearly all silence, which holds nothing. Use a louder recording |
| `Hidden data is truncated`                                    | the carrier lost the end of the payload, for example when it was cut or edited |
| `Unknown method x. Extension methods run only in Research mode` | add `--research` to use an extension's method or cipher      |
| `warning: extension x couldn't load: …`, in the app `Extension x couldn't load: …` | run `ciphst extensions` for every problem and the traceback, then see [Load errors](extensions.md#load-errors) |
| `The extension x failed: …`                                   | the extension's code failed. The traceback follows on stderr for its author |
