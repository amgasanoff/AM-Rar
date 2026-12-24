**English** | [Русский](README.ru.md)

# AM-Rar (v1.0.3)

![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-0078D6?style=flat-square)
![Engines](https://img.shields.io/badge/Engines-Hashcat%20GPU%20%7C%20John%20%7C%20unrar-D97706?style=flat-square)
![UI](https://img.shields.io/badge/UI-PyQt6-41CD52?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-6B7280?style=flat-square)

**AM-Rar** is a cross-platform desktop GUI utility for **Linux** and **Windows** designed for high-speed recovery of forgotten **RAR** archive passwords (RAR3 / RAR5) using custom wordlists, combinatorial rules, keyboard layout translation, and GPU/CPU mask brute-force.

![AM-Rar Screenshot](screenshot.png)

## Key Features (v1.0.3)

* **Multi-Engine Architecture (GPU & CPU):**
  * **Hashcat (GPU):** Hardware-accelerated cracking on AMD/NVIDIA GPUs for RAR5 and RAR3-hp archives.
  * **John the Ripper (CPU):** High-speed multi-core CPU engine via `rar2john` and `--stdin` / `--mask` modes.
  * **unrar (Standard):** Fallback multi-process engine using RAM-disk (`/dev/shm`) with zero external tool dependencies beyond `unrar`.
* **Two Recovery Modes:**
  * **Wordlist & Phrases:** Combines base words by count, supports joined/space-separated formatting, capitalization, word repetition, and Cyrillic-to-English (`qwerty`) keyboard layout translation.
  * **Brute-Force / Mask:** Character set builder (`a-z`, `A-Z`, `0-9`, special chars) and custom mask support (e.g., `Ivan?d?d?d?d`).
* **Pause, Session Persistence & Candidate Caching:**
  * Pause recovery anytime to save exact progress, selected engine, and generated candidate lists to disk for instant resume after restart.
* **Bilingual Native Desktop UI (EN / RU) & Built-in Help:**
  * Built with **PyQt6**, featuring instant `EN / RU` language switching and an integrated Help dialog with dependency setup guides.

## Download & Installation

Ready-to-install packages for Linux (`.deb`, `.rpm`) and a standalone Windows executable (`.exe` with bundled `UnRAR.exe`) are available on the [Releases](https://https://github.com/releases) page.

* **Ubuntu / Kubuntu / Debian:**
  ```bash
  sudo apt install ./am-rar_1.0.3_all.deb
  ```
* **Fedora / openSUSE / ALT Linux:**
  ```bash
  sudo dnf install ./am-rar-1.0.3-1.noarch.rpm
  ```
* **Windows (x64):**
  Download `AM-Rar-windows-x64.exe` from Releases and run it directly. *(Optional: place `hashcat` or `john` binaries in the same folder for GPU/CPU acceleration).*

## Optional Acceleration Dependencies (Linux)

* **Ubuntu / Kubuntu / Debian:**
  ```bash
  sudo apt update && sudo apt install -y hashcat
  sudo snap install john-the-ripper
  ```
* **Fedora / openSUSE / ALT Linux:**
  ```bash
  sudo dnf install -y hashcat john
  ```

## Legal Disclaimer

This software is intended **solely for recovering access to your own archives** when a password has been forgotten. The author is not responsible for any misuse of this utility.
