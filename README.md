# TwoLok - two-person file lock

TwoLok locks a file or a whole folder into a single program (an `.exe`). To open it you need **two different
passphrases**, typed by two different people, or **two key files**. One alone gets nobody anywhere. The locked
program carries its own small unlock window, so whoever opens it doesn't need TwoLok. Windows only, written in
Delphi 12 (VCL).

I built it for myself as a novelty. I liked the idea of a file that one person can't open alone, and somewhere
along the way I decided it might actually be useful: a shared archive between two family members or partners,
or a file that goes by one route while the second key goes by another.

**Download:** TwoLok-1.1.zip on the [Releases](../../releases) page (TwoLok.exe and the licence files; no
installer, the user guide is built in). More about it on [level103.com](https://www.level103.com).

| Locking | Unlocking |
|---|---|
| ![Main window, passphrases](screenshots/1.1/main-passphrases.png) | ![Unlock window, passphrases](screenshots/1.1/unlock-passphrases.png) |
| ![Main window, key files](screenshots/1.1/main-keyfiles.png) | ![Unlock window, key files](screenshots/1.1/unlock-keyfiles.png) |

## What it does
- **Two passphrases**: each person types theirs and presses Lock, then types it again to catch typos. They must
  be different and at least 8 characters.
- **Or two key files**: TwoLok makes two random `.2key` files. Keep one, give the other to the second person
  (a USB stick works). Either key fits either box; one alone is useless.
- **Self-extracting `.exe`** with the name and icon you choose. Opening it: both people enter their part, the
  pair is checked straight away, then Extract.
- **Compression** before encryption: Normal (fast) or Maximum (Windows' LZMS, about 10-15% smaller on programs
  and documents, several times slower to lock).
- **AES-256-GCM or ChaCha20-Poly1305** from the encryption built into Windows (CNG). I didn't write any cipher code.
- **Argon2id** (64 MiB, 3 passes) stretches each passphrase so guessing is slow.
- **Tamper checks**: every 64 KB block is authenticated and tied to its position.
- **F1 help**: a small user guide built into the exe, opened in your browser.

## How safe is it, honestly
With long passphrases or key files, cracking the encryption should be very hard. The limits:
- Weak passphrases are still the weak point. Argon2id slows guessing down, it doesn't stop it.
- Nobody has audited it. It has a test suite (round trips, wrong keys, tampering, damaged files, unsafe paths, the
  RFC 9106 Argon2id test vector), but I'm a hobbyist, not a cryptographer. For anything where a leak would really
  hurt, use something audited, like VeraCrypt or GnuPG.
- The `.exe` isn't code-signed, so Windows or your antivirus may warn about it.
- A compromised PC defeats everything, and lost passphrases or key files can't be recovered by anyone.

The [user guide](help/index.html) has the details.

## Building
Delphi 12 (command-line compiler, no .dproj):

```
build.bat release      builds dist\TwoLok.exe (stub and user guide embedded) and the test tools
tools\LokTest.exe      engine tests
package.cmd 1.1        makes dist\TwoLok-1.1.zip
```

`src` holds the engine (`Lok.Core`, `Lok.Sfx`, `Lok.Argon2`, `Lok.Lzms`, `Lok.Icon`, and the `Ean.*` CNG wrappers), `app` the
main window, `stub` the unlock window that goes inside every locked file, `help` the user guide (built into the exe as resources).

## Licence
Source-available, free for noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). The lock
pictures and the default icon are mine and not part of that licence ([ART-LICENSE.md](ART-LICENSE.md)). The
`Ean.*` crypto units are also available under MIT, and the small Material icons are Apache 2.0; see
[NOTICE.txt](NOTICE.txt).

Copyright (c) 2026 Brian Hoffman (Level103)
