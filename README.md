# False Bottom Encrypting Engine

A lightweight, cross-platform Python cybersecurity tool implementing **Plausible Deniability** combined with **MP4 Polyglot Steganography**, with no kernel drivers, no OS registry footprint, and File Explorer / Finder / file-manager workflow.

One container file holds **two completely independent encrypted folders** inside a fixed-size block of uniform random bytes:
* Enter the **Decoy password** → opens an ordinary folder (e.g., Hitler nude pics, Hashirama x Madara BL,...).
* Enter the **Real password** → opens your hidden sensitive files (e.g., study notes).
* Optionally embed the entire vault inside a **playable `.mp4` video**.

> For the full cryptographic specification, binary layout, timing/entropy analysis, and threat model limitations, see **[REPORT.md](./REPORT.md)**.

---

## Layers of defense

```text
Layer 1 — Steganography (Playable MP4)
  Double-click `lecture_video.mp4` ──► Plays a normal video in VLC / Media Player.

Layer 2 — Plausible Deniability (Decoy / Outer Volume)
  If an adversary inspects file size/boxes and demands the password:
  Open with FalseBottom + Decoy password ──► Opens ordinary Folder B (which explains the extra size).

Layer 3 — Hidden Volume (Real Volume)
  Open with FalseBottom + Real password ──► Opens secret Folder A hidden inside random slack bytes.
```

---

## Project Structure

```text
false-bottom/
├── vault.py                # CLI: pack, open, resize, analyze
├── requirements.txt        # Single dependency: cryptography>=44.0.0
├── REPORT.md               # Cryptographic design, binary format & Threat Model
└── src/
    ├── crypto.py           # Argon2id KDF, AES-256-GCM AEAD, CSPRNG helpers
    ├── archive.py          # In-memory tar.gz + anti-Zip-Slip & metadata sanitization
    ├── mp4_carrier.py      # ISO BMFF MP4 box parser & trailing 'free' box handler
    ├── container.py        # Fixed-size Deniable Container engine (pack/unlock/save/resize)
    └── workspace.py        # Temp workspace, PID lock, file manager launcher & secure wipe
```

---

## How to run

### Install dependencies

Requires **Python 3.11+** (tested on Python 3.14) and one package:

```powershell
pip install -r requirements.txt
```

### 1. Create a Vault (CLI)

**Option with MP4 Polyglot Mode (Playable video + Hidden Dual Vault):**
```powershell
python vault.py pack --decoy .\FolderB_Study --real .\FolderA_Secret --carrier .\rickroll.mp4 --out .\lecture_video.mp4 --size 100M
```
* Double-clicking `lecture_video.mp4` (or whatever name u make) plays the video normally.
* Running `python vault.py open lecture_video.mp4` prompts for a password in the CLI and opens the unlocked folder in File Explorer / Finder.

**Option with standalone `.vault` Container:**
```powershell
python vault.py pack --decoy .\FolderB_Study --real .\FolderA_Secret --out .\notes.vault --size 100M
```
*(Omit `--size` to auto-select a clean fixed bucket such as `16M`, `32M`, `64M`, `128M`, etc. Omit `--real` to create a single-volume vault with identical structure and entropy.)*

### 2. Open, Edit, and Lock

```powershell
python vault.py open .\lecture.mp4
```
* Enter either password in the CLI; the corresponding folder opens automatically in File Explorer / Finder.
* Edit, add, or delete files normally.
* Press `S` (Save & Lock) in the CLI to re-encrypt back into the container and securely wipe the temporary folder.
* To safely add large files to the **Decoy** folder at home without risking overwriting the **Real** folder, pass `--protect` and enter the Real password as the protection key.

### 3. Resize a Full Vault

```powershell
python vault.py resize .\lecture_video.mp4 --size 500M
```
Migrates both Decoy and Real volumes into a larger fixed-size container while keeping the MP4 carrier video bit-for-bit intact.

### 4. Inspect Entropy & MP4 Structure

```powershell
python vault.py analyze .\lecture_video.mp4
```

---

## Disclaimer

**This project is non-commercial.**

**Tribute to the younger me.** 
<details>
<summary>Origin story (2020–2022)</summary>

It happened in like, 2020-2022, the COVID pandemic period. He had a hard time dealing with his parents. Yeah, average Asian parents. One of their behaviors was secretly checking his laptop. If he put a password, they forced him to open the laptop for them to check. 

As a solution for this issue, he put a folder containing some WW2 content, some astronomy research, etc. and hid the folder containing manga, games, etc. in a safe place (C:\Program Files (x86)). He did this with the purpose of baiting his parents to blame him for wasting time on "nonsense hobbies" instead of studying for the high school entrance exam. Thus, he got away from getting caught wasting time on "absolutely unacceptable and toxic hobbies" aka reading Naruto and playing Minecraft lol. May sound stupid but istg if I got caught playing games I would be grounded for like 2-3 hours straight + get beaten up + threatened to starve me + threatened to block me from going to school.

Those were the days. It's hard having such controlling parents, but at least I got the idea for building this shit.

So, if mom and dad are reading this, I don't blame you, or hate you, that wouldn't solve anything anymore. It's your way to take care of me, I get it, fair enough. But, that is not a valid reason to keep that a secret. Don't tell me that I'm ungrateful or anything. I have my full rights with my past.

</details>

