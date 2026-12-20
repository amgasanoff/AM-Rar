import os
import re
import sys
import time
import shutil
import subprocess
from PyQt6.QtCore import QThread, pyqtSignal

from john_engine import extract_rar_hash

IS_WINDOWS = sys.platform.startswith("win")


def find_hashcat_binary() -> str | None:
    """Ищет исполняемый файл hashcat в системе или рядом с программой."""
    names = ("hashcat.exe",) if IS_WINDOWS else ("hashcat",)
    dirs = []
    if hasattr(sys, "_MEIPASS"):
        dirs.append(sys._MEIPASS)
    if getattr(sys, "frozen", False):
        dirs.append(os.path.dirname(os.path.abspath(sys.executable)))
    else:
        dirs.append(os.path.dirname(os.path.abspath(__file__)))
    if not IS_WINDOWS:
        dirs.extend(["/usr/bin", "/usr/local/bin", "/snap/bin"])

    for d in dirs:
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    return None


def prepare_hashcat_target(raw_hash_line: str) -> tuple[str, int]:
    """Определяет точный режим Hashcat: 13000 (RAR5), 12500 (RAR3-hp), 23700 (RAR3-p Store)."""
    clean_hash = raw_hash_line.strip()
    for tag in ("$rar5$", "$rar3$", "$RAR3$"):
        idx = clean_hash.find(tag)
        if idx != -1:
            sub = clean_hash[idx:]
            if ":" in sub:
                sub = sub.split(":", 1)[0]
            sub = sub.strip()

            if sub.startswith("$rar5$"):
                return sub, 13000

            parts = sub.split("*")
            # $RAR3$*0*... -> RAR3-hp (режим 12500)
            if len(parts) >= 4 and parts[1] == "0":
                return "*".join(parts[:4]), 12500
            # $RAR3$*1*... -> RAR3-p (режим 23700 для несжатых, 23800 для сжатых)
            if len(parts) >= 8 and parts[1] == "1":
                core = "*".join(parts[:8])
                mode = 23700 if parts[6] == "0" else 23800
                return core, mode
            return sub, 12500

    if ":" in clean_hash:
        clean_hash = clean_hash.split(":", 1)[1]
    return clean_hash.strip(), 12500

class HashcatWorker(QThread):
    """Фоновый поток для GPU-перебора через Hashcat (-m 12500 RAR3 / -m 13000 RAR5)."""
    progress = pyqtSignal(int, int, int, int, str)
    finished = pyqtSignal(object, str, int)
    error = pyqtSignal(str)

    def __init__(
        self,
        hashcat_bin: str,
        r2j_bin: str,
        archive: str,
        work_dir: str,
        mode: str = "wordlist",
        candidates: list[str] | None = None,
        start_offset: int = 0,
        mask_pattern: str = "?l?d",
        min_len: int = 4,
        max_len: int = 8,
        resume_session: bool = False,
    ):
        super().__init__()
        self.hashcat_bin = hashcat_bin
        self.r2j_bin = r2j_bin
        self.archive = archive
        self.work_dir = work_dir
        self.mode = mode
        self.candidates = candidates or []
        self.start_offset = start_offset
        self.mask_pattern = mask_pattern
        self.min_len = min_len
        self.max_len = max_len
        self.resume_session = resume_session

        self.stop_mode = None
        self.proc = None

        os.makedirs(self.work_dir, exist_ok=True)
        self.hash_file = os.path.join(self.work_dir, "hc_target.hash")
        self.wordlist_file = os.path.join(self.work_dir, "hc_wordlist.txt")
        self.pot_file = os.path.join(self.work_dir, "hc_found.pot")
        self.session_name = "am_rar_hc"

    def request_stop(self, mode: str):
        self.stop_mode = mode
        if self.proc and self.proc.poll() is None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.write("q\n")
                    self.proc.stdin.flush()
            except Exception:
                pass
            try:
                self.proc.terminate()
            except Exception:
                pass

    def _read_cracked_password(self) -> str | None:
        if os.path.exists(self.pot_file):
            try:
                with open(self.pot_file, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.rstrip("\r\n")
                        if ":" in line:
                            _, pwd = line.rsplit(":", 1)
                            if pwd:
                                return pwd
            except Exception:
                pass
        return None

    def _parse_speed_to_int(self, speed_str: str) -> int:
        m = re.search(r"([\d.]+)\s*(H/s|kH/s|MH/s|GH/s)", speed_str)
        if not m:
            return 0
        val = float(m.group(1))
        unit = m.group(2)
        mult = {"H/s": 1, "kH/s": 1_000, "MH/s": 1_000_000, "GH/s": 1_000_000_000}.get(unit, 1)
        return int(val * mult)

    def run(self):
        if os.path.exists(self.pot_file):
            try:
                os.remove(self.pot_file)
            except OSError:
                pass

        raw_hash, err = extract_rar_hash(self.r2j_bin, self.archive)
        if not raw_hash:
            self.error.emit(f"rar2john error: {err}")
            return

        hc_hash, hash_mode = prepare_hashcat_target(raw_hash)
        with open(self.hash_file, "w", encoding="utf-8") as f:
            f.write(hc_hash + "\n")

        total_cands = len(self.candidates)
        if self.mode == "wordlist":
            slice_cands = self.candidates[self.start_offset:]
            with open(self.wordlist_file, "w", encoding="utf-8") as f:
                f.write("\n".join(slice_cands) + "\n")

            cmd = [
                self.hashcat_bin,
                "-m", str(hash_mode),
                "-a", "0",
                "--potfile-path", self.pot_file,
                "--status",
                "--status-timer", "1",
                "--machine-readable",
                "-O",
                self.hash_file,
                self.wordlist_file,
            ]
        else:
            if self.resume_session:
                cmd = [
                    self.hashcat_bin,
                    "--session", self.session_name,
                    "--restore",
                ]
            else:
                is_single_token = self.mask_pattern in ("?l", "?u", "?d", "?s", "?a") or (
                    self.mask_pattern.startswith("[") and self.mask_pattern.endswith("]")
                )
                # В Hashcat комбинированный класс пишется через -1 ?l?d и ?1
                if self.mask_pattern.startswith("[") and self.mask_pattern.endswith("]"):
                    charset = self.mask_pattern[1:-1]
                    full_mask = "?1" * self.max_len
                    cmd = [
                        self.hashcat_bin,
                        "-m", str(hash_mode),
                        "-a", "3",
                        "--session", self.session_name,
                        "--potfile-path", self.pot_file,
                        "--status",
                        "--status-timer", "1",
                        "--machine-readable",
                        "-O",
                        "--increment",
                        "--increment-min", str(self.min_len),
                        "--increment-max", str(self.max_len),
                        "-1", charset,
                        self.hash_file,
                        full_mask,
                    ]
                elif is_single_token:
                    full_mask = self.mask_pattern * self.max_len
                    cmd = [
                        self.hashcat_bin,
                        "-m", str(hash_mode),
                        "-a", "3",
                        "--session", self.session_name,
                        "--potfile-path", self.pot_file,
                        "--status",
                        "--status-timer", "1",
                        "--machine-readable",
                        "-O",
                        "--increment",
                        "--increment-min", str(self.min_len),
                        "--increment-max", str(self.max_len),
                        self.hash_file,
                        full_mask,
                    ]
                else:
                    cmd = [
                        self.hashcat_bin,
                        "-m", str(hash_mode),
                        "-a", "3",
                        "--session", self.session_name,
                        "--potfile-path", self.pot_file,
                        "--status",
                        "--status-timer", "1",
                        "--machine-readable",
                        "-O",
                        self.hash_file,
                        self.mask_pattern,
                    ]

        env = os.environ.copy()
        if not IS_WINDOWS and "RUSTICL_ENABLE" not in env:
            env["RUSTICL_ENABLE"] = "radeonsi"

        popen_kwargs = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": env,
        }
        if IS_WINDOWS:
            popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

        try:
            self.proc = subprocess.Popen(cmd, **popen_kwargs)
        except Exception as e:
            self.error.emit(str(e))
            return

        done_count = self.start_offset
        last_err_lines = []
        try:
            for raw_line in self.proc.stdout:
                if self.stop_mode is not None:
                    break
                line = raw_line.strip()
                if not line:
                    continue

                # Парсинг машинного вывода Hashcat (STATUS ...)
                if line.startswith("STATUS"):
                    parts = line.split("\t")
                    speed_val = 0
                    cur_prog = 0
                    tot_prog = 0
                    for i, token in enumerate(parts):
                        if token == "SPEED" and i + 2 < len(parts):
                            try:
                                hashes = float(parts[i + 1])
                                ms = float(parts[i + 2])
                                if ms > 0:
                                    speed_val = int(hashes / (ms / 1000.0))
                            except ValueError:
                                pass
                        elif token == "PROGRESS" and i + 2 < len(parts):
                            try:
                                cur_prog = int(parts[i + 1])
                                tot_prog = int(parts[i + 2])
                            except ValueError:
                                pass

                    if self.mode == "wordlist":
                        done_count = min(total_cands, self.start_offset + cur_prog)
                        eta = int((total_cands - done_count) / max(speed_val, 1))
                        self.progress.emit(done_count, total_cands, speed_val, eta, f"Hashcat GPU (-m {hash_mode})")
                    else:
                        eta = int((tot_prog - cur_prog) / max(speed_val, 1)) if tot_prog > cur_prog else 0
                        self.progress.emit(cur_prog, tot_prog, speed_val, eta, f"Hashcat GPU Mask ({cur_prog:,} / {tot_prog:,})")
                else:
                    if any(k in line for k in ("No devices found", "ERROR:", "clGetPlatformIDs", "No hashes loaded", "Separator unmatched", "Token length exception", "ATTENTION!")):
                        last_err_lines.append(line)

            self.proc.wait(timeout=5)
        except Exception:
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
        finally:
            if self.mode == "wordlist" and os.path.exists(self.wordlist_file):
                try:
                    os.remove(self.wordlist_file)
                except OSError:
                    pass

        found = self._read_cracked_password()
        if not found and last_err_lines and self.stop_mode is None:
            self.error.emit("Hashcat GPU error:\n" + "\n".join(last_err_lines[:4]))
            return

        mode = self.stop_mode if self.stop_mode else "done"
        self.finished.emit(found, mode, done_count)
