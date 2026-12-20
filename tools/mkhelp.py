import sys, os
out = sys.argv[1]
NAV = [('index','Contents'),('lock','Locking a file'),('unlock','Opening a locked file'),('security','How safe is it'),('questions','Questions')]
def page(name, title, body):
    nav = '\n'.join('<a href="%s.html"%s>%s</a>' % (n, ' class="here"' if n == name else '', t) for n, t in NAV)
    html = f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - TwoLok User Guide</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<header><a class="home" href="index.html">TwoLok</a><span class="tag">User Guide</span></header>
<nav>{nav}</nav>
<main>
{body.strip()}
</main>
<footer>TwoLok 1.1 - two-person file lock by Level103. Free for noncommercial use (PolyForm Noncommercial); source-available.</footer>
</body>
</html>
'''
    with open(os.path.join(out, name + '.html'), 'w', encoding='utf-8', newline='\r\n') as f:
        f.write(html)

page('index', 'Contents', '''
<h1>TwoLok User Guide</h1>
<p class="lead">TwoLok locks a file or a whole folder into a single program (an <code>.exe</code>). To open it you
need <b>two different passphrases</b>, typed by two different people, or <b>two key files</b>. One alone gets
nobody anywhere. The locked program carries its own small unlock window, so whoever opens it doesn't need
TwoLok.</p>

<p>I built TwoLok for myself, mostly because I liked the idea of a file that one person can't open alone. It's a
hobby project: I've tested it a lot, but nobody has audited it. The <a href="security.html">How safe is it</a> page
is honest about what that means.</p>

<h2>Contents</h2>
<ul class="toc">
  <li><a href="lock.html">Locking a file</a>: the main window, passphrases, key files and the options</li>
  <li><a href="unlock.html">Opening a locked file</a>: the unlock window and what its marks mean</li>
  <li><a href="security.html">How safe is it</a>: what protects your files, and the limits</li>
  <li><a href="questions.html">Questions and problems</a>: error messages and what to do</li>
</ul>

<h2>Quick start</h2>
<ol>
  <li>Drag a file or folder onto the TwoLok window, or press <span class="ui">Select file...</span> or
    <span class="ui">Select folder...</span>.</li>
  <li>Person one types the first passphrase and presses <span class="ui">Lock 1</span>, then types it again when
    asked. Person two does the same with <span class="ui">Lock 2</span>.<br>
    Or tick <span class="ui">Use two key files instead of passphrases</span> and press <span class="ui">Key 1</span>
    and <span class="ui">Key 2</span> to make the two key files.</li>
  <li>Give the locked program a name and press <span class="ui">Encrypt and create the locked program</span>.</li>
</ol>
<p>To open it, double-click the locked <code>.exe</code>, both people enter their part, and you press
<span class="ui">Extract</span>.</p>

<h2>About these pages</h2>
<p>This guide is built into <code>TwoLok.exe</code>, so the program is still a single file. Press <kbd>F1</kbd> in
TwoLok and it puts the pages in your temp folder (<code>%TEMP%\\TwoLok-Help</code>) and opens the page for the
window you're in, in your browser. It works without an internet connection. It describes TwoLok 1.1.</p>
''')

page('lock', 'Locking a file', '''
<h1>Locking a file</h1>
<p class="lead">Everything happens in the main window, from top to bottom: the two passphrases (or two key files),
what to lock, and how the locked program should look.</p>

<h2 id="source">1. Choose what to lock</h2>
<p>Press <span class="ui">Select file...</span> or <span class="ui">Select folder...</span>, type a path into
<span class="ui">Source</span>, or drag a file or folder onto the window. The list shows every file that will go
in, and the line under it shows the count and total size. A folder goes in with everything inside it, sub-folders
included.</p>

<h2 id="passphrases">2a. Two passphrases</h2>
<ol>
  <li>Person one types the first passphrase and presses <span class="ui">Lock 1</span>.</li>
  <li>A small box asks them to type it again. That's only there to catch typos. If both match, the row turns to
    <span class="ok">Validated</span> and the button reads <span class="ui">Locked</span>.</li>
  <li>Person two does the same with the second passphrase and <span class="ui">Lock 2</span>.</li>
</ol>
<p>Each passphrase needs at least 8 characters, and the two have to be different. Otherwise one person could open
the file alone. Once a passphrase is locked it can't be edited; if you made a mistake, close TwoLok and start
again.</p>
<p class="note">Each person should type their own passphrase while the other looks away. If one person knows both,
the two-person lock is gone.</p>

<h2 id="keyfiles">2b. Two key files</h2>
<p>A key file is a small file of 64 random bytes. It can't be guessed. Key files are handy when the same person
locks the file but two people should open it: you make both keys, keep one, and give the other to the second
person, on a USB stick for example.</p>
<ol>
  <li>Tick <span class="ui">Use two key files instead of passphrases</span>. The passphrase boxes switch off.</li>
  <li>Press <span class="ui">Key 1</span> and choose where to save the first key file (it ends in
    <code>.2key</code>).</li>
  <li>Press <span class="ui">Key 2</span> and save the second one.</li>
  <li>Lock the file as usual.</li>
</ol>
<p>Both key files are needed to open the locked program; it doesn't matter which one goes in which box.</p>
<p class="warn">Keep the two key files apart, and away from the locked program. Anyone who has the program and both
key files can open it. TwoLok never overwrites an existing key file, because replacing it would make whatever was
locked with it impossible to open. If a key file is lost, the data is gone.</p>

<h2 id="options">3. The locked program</h2>
<table>
  <tr><th>Setting</th><th>What it does</th></tr>
  <tr><td class="ui">Algorithm</td><td>AES-256-GCM (the default) or ChaCha20-Poly1305. Both are strong. I'd leave
    the default unless you have a reason to change it.</td></tr>
  <tr><td class="ui">Compression</td><td><b>Normal</b> (the default) is fast. <b>Maximum</b> uses LZMS, a
    compressor built into Windows: in my tests programs and documents came out about 10-15% smaller, but locking
    took about five times as long. Opening is quick either way. Photos, video and zip files hardly shrink with
    either, and on some very repetitive files Maximum can even come out a bit bigger, so it's worth a try rather
    than a sure thing. Maximum needs Windows 8 or newer on both ends.</td></tr>
  <tr><td class="ui">Name</td><td>The file name of the locked program. TwoLok suggests one from what you're
    locking.</td></tr>
  <tr><td class="ui">Choose Icon</td><td>Gives the locked program any <code>.ico</code> icon you like.
    Double-click the icon picture to go back to the default one.</td></tr>
  <tr><td class="ui">Create ini file</td><td>Writes an <code>autorun.inf</code> next to the locked program, for a USB
    drive. It only sets the drive's icon and label: Windows 7 and newer don't run programs from USB sticks on their
    own, so the person still has to double-click the <code>.exe</code>. If there's already an
    <code>autorun.inf</code> in that folder, TwoLok leaves it alone.</td></tr>
</table>
<p>Press <span class="ui">Encrypt and create the locked program</span>, pick where to save it and wait for "Done".
It takes a second or two before the progress bar moves: that's the passphrases being stretched, on purpose (see
<a href="security.html">How safe is it</a>). The locked program can't be saved inside the folder it's locking.</p>
<p>Files are always compressed before they're encrypted. Programs, documents and text usually shrink a lot;
photos, video and zip files are already compressed and stay about the same size. When it's done, both passphrase
boxes are cleared.</p>
''')

page('unlock', 'Opening a locked file', '''
<h1>Opening a locked file</h1>
<p class="lead">Double-click the locked <code>.exe</code>. Its unlock window opens; TwoLok itself doesn't need to be
on that PC.</p>

<h2 id="passphrases">Locked with two passphrases</h2>
<ol>
  <li>Person one types their passphrase and presses <span class="ui">Unlock 1</span>. It shows
    <span class="wait">(Pending)</span>.</li>
  <li>Person two types theirs and presses <span class="ui">Unlock 2</span>. The pair is checked straight away.</li>
  <li>If both show <span class="ok">Accepted &#x2713;</span>, choose a folder under
    <span class="ui">Extract to folder</span> and press <span class="ui">Extract</span>. The folder opens when it's
    done.</li>
</ol>
<table>
  <tr><th>The window shows</th><th>Meaning</th></tr>
  <tr><td class="wait">(Pending)</td><td>One passphrase is in. A single passphrase can't be checked on its own, so it
    waits for the other.</td></tr>
  <tr><td class="ok">Accepted &#x2713; on both</td><td>The two passphrases together open this file.
    <span class="ui">Extract</span> is now available.</td></tr>
  <tr><td class="bad">Failed &#x2717; on both</td><td>The pair doesn't open this file. Both boxes are cleared; both
    people type theirs again.</td></tr>
</table>
<p class="note">Why both turn red and not just the wrong one: the key only exists once both passphrases are
combined. To tell them apart, the file would have to store a check for each passphrase, and then an attacker could
guess each one separately. That would defeat the whole point.</p>
<p>The order matters: the first passphrase goes in the first box.</p>

<h2 id="keyfiles">Locked with two key files</h2>
<ol>
  <li>Press the first <span class="ui">Browse...</span> and pick one of the <code>.2key</code> files.</li>
  <li>Press the second <span class="ui">Browse...</span> and pick the other one. Either key can go in either box.</li>
  <li>Choose a folder under <span class="ui">Extract to folder</span> and press <span class="ui">Extract</span>.</li>
</ol>
<p>Files locked with a single key file by TwoLok 1.0 still open the same way they always did: their own unlock
window has one key file box.</p>

<h2 id="extract">Extracting</h2>
<p>TwoLok never overwrites files that are already in the target folder. If something is in the way, it stops and
says which file. Pick an empty folder, or move the old files out first. Every block of the locked file is checked
as it's read, so a damaged or tampered file stops with an error instead of handing you garbage.</p>
<p class="warn">After extracting, the files are ordinary files on the disk. If they should stay secret, delete them
when you're done and keep only the locked program.</p>
''')

page('security', 'How safe is it', '''
<h1>How safe is it</h1>
<p class="lead">With long passphrases (or key files), getting at the data by cracking the encryption should be very
hard. But I'm a hobbyist, not a cryptographer, so here are the details and the limits.</p>

<h2 id="what">What protects the files</h2>
<ul>
  <li><b>Two parts, one key.</b> The two passphrases (or the two key files) are combined into one 256-bit key.
    Knowing one tells you nothing about the other, and there is no separate check for either.</li>
  <li><b>Slow to guess.</b> Each passphrase goes through Argon2id with 64 MiB of memory and 3 passes. That makes
    every guess cost real time and memory, which is what slows down graphics-card cracking. On my PC it takes
    about a second per passphrase. That's why locking and unlocking pause briefly.</li>
  <li><b>Strong ciphers.</b> AES-256-GCM or ChaCha20-Poly1305, from the encryption built into Windows. I didn't
    write any cipher code myself.</li>
  <li><b>Tamper checks.</b> The data is sealed in 64 KB blocks, and each block is tied to its position, so blocks
    can't be swapped, cut off or changed without the file refusing to open.</li>
  <li><b>Names hidden.</b> File names and the folder layout are inside the encrypted part.</li>
  <li><b>Safe extraction.</b> Paths inside the locked file are checked; anything that tries to escape the chosen
    folder is refused.</li>
</ul>

<h2 id="limits">The honest limits</h2>
<ul>
  <li><b>Weak passphrases are still the weak point.</b> Argon2id slows guessing down, it doesn't stop it. Five or
    more random words is a good start. Don't use names, birthdays, song lines or anything that's written about you
    online.</li>
  <li><b>Nobody has audited it.</b> It uses standard parts in a standard way and has a test suite (round trips,
    wrong passphrases, tampering, damaged files, unsafe paths, the official Argon2id test vector), but no specialist
    has reviewed it. For anything where a leak would really hurt, use something audited, like VeraCrypt or
    GnuPG.</li>
  <li><b>The program isn't code-signed.</b> Windows or your antivirus may warn about it. It also means someone who
    could swap the locked <code>.exe</code> for a fake could trick you into typing your passphrases into it. Only
    open locked programs from a source you trust.</li>
  <li><b>A compromised PC defeats everything.</b> A keylogger sees the passphrases, and extracted files are plain
    files on the disk.</li>
  <li><b>No recovery.</b> Lost passphrases or a lost key file mean the data is gone for good. I can't help and
    neither can anyone else.</li>
</ul>

<h2 id="details">Technical details</h2>
<table>
  <tr><th>Part</th><th>How</th></tr>
  <tr><td>Passphrases</td><td>Argon2id (RFC 9106, version 0x13): 64 MiB, 3 passes, 4 lanes, own random 16-byte salt
    each, UTF-8. The two 32-byte results are combined with HMAC-SHA256 together with the file header.</td></tr>
  <tr><td>Key files</td><td>64 random bytes each, from Windows' random number generator. Each is run through
    HMAC-SHA256 with the file header; the two results are combined the same way, in a fixed order so either key
    fits either box.</td></tr>
  <tr><td>Encryption</td><td>AES-256-GCM or ChaCha20-Poly1305 (Windows CNG), 64 KB blocks, nonce and authenticated
    data tied to the block number and a last-block flag.</td></tr>
  <tr><td>Compression</td><td>Before encryption. Normal: deflate (zlib). Maximum: LZMS from the Windows Compression
    API (<code>cabinet.dll</code>), in 4 MB blocks.</td></tr>
  <tr><td>Older files</td><td>Files from TwoLok 1.0 used PBKDF2-HMAC-SHA256 with 600,000 rounds and could use one key
    file. Each locked program carries its own unlock window, so those keep working exactly as before.</td></tr>
</table>
<p>The Argon2id code is my own plain-Pascal version so that TwoLok stays a single <code>.exe</code> with nothing to
install. It gives the same result as the reference test vector in RFC 9106, and the test suite checks that on
every build.</p>
''')

page('questions', 'Questions', '''
<h1>Questions and problems</h1>
<table>
  <tr><th>Problem</th><th>What to do</th></tr>
  <tr><td>Windows SmartScreen or antivirus warns about the program</td><td>That's normal for small unsigned
    programs. Check where the file came from. If you downloaded TwoLok, you can compare its SHA-256 with the one on
    the download page.</td></tr>
  <tr><td>"These two passphrases do not open this file"</td><td>One or both are wrong, or they went into the wrong
    boxes (first and second matter). Try again carefully, and check Caps Lock.</td></tr>
  <tr><td>"These two key files do not open this file"</td><td>At least one of the key files belongs to a different
    locked program. Find the pair that was made with this one.</td></tr>
  <tr><td>"Both boxes hold the same keyfile"</td><td>The same <code>.2key</code> file was picked twice. Pick the other
    key in the second box.</td></tr>
  <tr><td>"This file needs two keyfiles" (or passphrases)</td><td>The file was locked the other way. Use the
    matching method.</td></tr>
  <tr><td>"Already exists (not overwritten)"</td><td>Extract to an empty folder, or move the existing files out of the
    way first.</td></tr>
  <tr><td>"The locked program cannot be saved inside the folder it is locking"</td><td>Save it somewhere outside the
    folder you're locking.</td></tr>
  <tr><td>The Lock button says Locked and I made a typo</td><td>Close and reopen TwoLok to start again. The re-enter
    step usually catches typos before this.</td></tr>
  <tr><td>"That key file already exists"</td><td>TwoLok won't overwrite a key file. Choose a new name.</td></tr>
  <tr><td>Nothing happens when I plug in the USB drive</td><td>Expected: Windows no longer runs programs from USB
    drives on its own. Double-click the <code>.exe</code>.</td></tr>
  <tr><td>"Damaged data" or "truncated or damaged"</td><td>The locked file was changed or not copied completely. Copy
    it again from the original.</td></tr>
  <tr><td>Locking or unlocking pauses for a second or two</td><td>That's Argon2id stretching the passphrases. It's
    meant to be slow, so guessing is slow too.</td></tr>
  <tr><td>Locking with Maximum compression takes a long time</td><td>That's normal: it's about five times slower than
    Normal. For big folders of photos or video, use Normal; they don't get smaller anyway.</td></tr>
  <tr><td>"Maximum compression needs the Windows Compression API"</td><td>That Windows is older than Windows 8. Lock
    it again with Normal.</td></tr>
  <tr><td>F1 says it could not unpack the user guide</td><td>TwoLok writes the pages to your temp folder before
    opening them. Check that the temp folder isn't full or read-only.</td></tr>
</table>
''')
