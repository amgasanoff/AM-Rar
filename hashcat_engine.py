import os
import re
import sys
import glob
import time
import shutil
import hashlib
import subprocess
from PyQt6.QtCore import QThread, pyqtSignal

from john_engine import extract_rar_hash
from engine_paths import find_portable_bins

IS_WINDOWS = sys.platform.startswith("win")

_SPEED_MULT = {"": 1, "K": 1_000, "M": 1_000_000, "G": 1_000_000_000}


def find_hashcat_binary() -> str | None:
    """Ищет hashcat: рядом с программой, в портативных папках (любые распакованные
    папки Hashcat рядом с программой) и в системе."""
    names = ("hashcat.exe",) if IS_WINDOWS else ("hashcat",)
    portable = find_portable_bins(tuple(n.lower() for n in names))
    if any(portable):
        return next(p for p in portable if p)
    base_dirs = []
    if hasattr(sys, "_MEIPASS"):
        base_dirs.append(sys._MEIPASS)
    if getattr(sys, "frozen", False):
        base_dirs.append(os.path.dirname(os.path.abspath(sys.executable)))
    else:
        base_dirs.append(os.path.dirname(os.path.abspath(__file__)))

    dirs = list(base_dirs)
    if IS_WINDOWS:
        # Стандартные места установки: Program Files, LocalAppData, scoop, chocolatey
        for envvar in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "USERPROFILE", "ProgramData"):
            v = os.environ.get(envvar)
            if v:
                dirs.append(v)
        for bd in base_dirs:
            for sub in sorted(glob.glob(os.path.join(bd, "hashcat*")), reverse=True):
                if os.path.isdir(sub):
                    dirs.append(sub)
    else:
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


def prepare_hashcat_target(raw_hash_line: str) -> tuple[str, int | None]:
    """Определяет точный режим Hashcat: 13000 (RAR5), 12500 (RAR3-hp), 23700/23800 (RAR3-p).

    Возвращает (хеш, режим). Если режим None — формат не поддерживается Hashcat,
    нужно использовать движок John the Ripper. Хеш больше НЕ обрезается: rar2john
    выдаёт цельный хеш, обрезка полей ломала его для hashcat.
    """
    clean = raw_hash_line.strip()

    idx = -1
    for tag in ("$rar5$", "$RAR3$", "$rar3$"):
        idx = clean.find(tag)
        if idx != -1:
            break

    if idx != -1:
        sub = clean[idx:].strip()
        if sub.startswith("$rar5$"):
            return sub, 13000
        if sub.startswith("$RAR3$"):
            parts = sub.split("*")
            # $RAR3$*1*... -> RAR3-p (23700 — plaintext, 23800 — compressed)
            if len(parts) >= 8 and parts[1] == "1":
                return sub, 23700 if parts[6] == "0" else 23800
            return sub, 12500
        # Lowercase $rar3$ — старый RAR3, в режимах Hashcat не представлен
        return sub, None

    if ":" in clean:
        clean = clean.split(":", 1)[1]
    return clean.strip(), None


class HashcatWorker(QThread):
    """Фоновый поток для GPU-перебора через Hashcat (-m 12500 RAR3 / -m 13000 RAR5)."""
    progress = pyqtSignal(int, int, int, int, str)
    # ВАЖНО: переименован из `finished`, чтобы не затенять встроенный сигнал QThread.finished
    task_done = pyqtSignal(object, str, int)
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
        # Уникальное имя сессии на пару "архив + маска" — исключает resume чужой задачи
        fp = hashlib.sha1(
            f"{self.archive}|{self.mode}|{self.mask_pattern}".encode("utf-8", "replace")
        ).hexdigest()[:10]
        self.session_name = f"am_hc_{fp}"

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

    def _cleanup_hashcat_session(self):
        """Удаляет файлы старой сессии, иначе hashcat abort'ится с
        'Session-file already exists' при запуске без --restore."""
        dirs = set()
        try:
            dirs.add(os.path.dirname(os.path.abspath(self.hashcat_bin)))
        except Exception:
            pass
        home = os.path.expanduser("~")
        dirs.add(home)
        dirs.add(os.path.join(home, ".hashcat"))
        for d in dirs:
            try:
                for p in glob.glob(os.path.join(d, self.session_name + "*")):
                    try:
                        os.remove(p)
                    except OSError:
                        pass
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

    @staticmethod
    def _parse_status_line(line: str) -> tuple[int, int, int]:
        """Толерантно извлекает (speed, cur, tot) из строки статуса hashcat.
        Работает и с tab-, и с space-разделённым форматом разных версий 6.2.x."""
        speed = cur = tot = 0
        tokens = line.split()
        for i, tok in enumerate(tokens):
            t = tok.upper()
            if t.startswith("SPEED") and i + 1 < len(tokens):
                m = re.search(r"([\d.]+)\s*([KMG]?)", tokens[i + 1])
                if m:
                    try:
                        speed = int(float(m.group(1)) * _SPEED_MULT[m.group(2) or ""])
                    except ValueError:
                        pass
            elif t.startswith("PROGRESS"):
                val = tokens[i + 1] if i + 1 < len(tokens) else ""
                if "/" in val:
                    a, _, b = val.partition("/")
                    try:
                        cur, tot = int(a), int(b)
                    except ValueError:
                        pass
                elif val.isdigit():
                    cur = int(val)
                    if i + 2 < len(tokens) and tokens[i + 2].isdigit():
                        tot = int(tokens[i + 2])
        return speed, cur, tot

    def run(self):
        # Пустой список — не запускаем hashcat вообще
        if self.mode == "wordlist" and not self.candidates:
            self.task_done.emit(None, "done", 0)
            return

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
        if hash_mode is None:
            self.error.emit(
                "Этот формат RAR не поддерживается Hashcat — используйте движок John the Ripper.\n"
                "This RAR format is not supported by Hashcat — use the John the Ripper engine."
            )
            return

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
                self._cleanup_hashcat_session()

                is_single_token = self.mask_pattern in ("?l", "?u", "?d", "?s", "?a") or (
                    self.mask_pattern.startswith("[") and self.mask_pattern.endswith("]")
                )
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
                        self.hash_file,
                        self.mask_pattern,
                    ]

        env = os.environ.copy()
        # RUSTICL_ENABLE больше не форсится: на машинах с NVIDIA/Intel он скрывал
        # все остальные OpenCL-бэкенды и давал "No devices found".
        # При необходимости пользователь может задать переменную самостоятельно.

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
            # ИСПРАВЛЕНО: было self.hc_bin (не существует) -> AttributeError на Windows
            hc_dir = os.path.dirname(os.path.abspath(self.hashcat_bin))
            if os.path.isdir(hc_dir):
                popen_kwargs["cwd"] = hc_dir

        try:
            self.proc = subprocess.Popen(cmd, **popen_kwargs)
        except Exception as e:
            self.error.emit(str(e))
            return

        done_count = self.start_offset
        last_err_lines = []
        saw_status = False
        try:
            for raw_line in self.proc.stdout:
                if self.stop_mode is not None:
                    break
                line = raw_line.strip()
                if not line:
                    continue

                if "PROGRESS" in line.upper() or "SPEED" in line.upper():
                    saw_status = True
                    speed_val, cur_prog, tot_prog = self._parse_status_line(line)

                    if self.mode == "wordlist":
                        if cur_prog:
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
        # Если статусных строк не было вовсе, но процесс завершился успешно — это не ошибка
        if not found and last_err_lines and self.stop_mode is None and not saw_status:
            self.error.emit("Hashcat GPU error:\n" + "\n".join(last_err_lines[:4]))
            return

        mode = self.stop_mode if self.stop_mode else "done"
        self.task_done.emit(found, mode, done_count)
