import os
import re
import sys
import glob
import time
import shutil
import subprocess
from PyQt6.QtCore import QThread, pyqtSignal

from engine_paths import find_portable_bins

IS_WINDOWS = sys.platform.startswith("win")


def find_john_binaries() -> tuple[str | None, str | None]:
    """Ищет john и rar2john: рядом с .exe, в портативных папках (любые распакованные
    папки John the Ripper рядом с программой) и в системе."""
    if IS_WINDOWS:
        john_names = ("john.exe",)
        r2j_names = ("rar2john.exe",)
        extra_dirs = []
        # Стандартные места установки: Program Files, LocalAppData, scoop, chocolatey
        for envvar in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "USERPROFILE", "ProgramData"):
            v = os.environ.get(envvar)
            if v:
                extra_dirs.append(v)
        extra_dirs.append(os.path.expanduser("~/scoop/shims"))
    else:
        john_names = ("john-the-ripper", "john")
        r2j_names = ("john-the-ripper.rar2john", "rar2john")
        extra_dirs = ["/snap/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin"]

    roots = []
    if hasattr(sys, "_MEIPASS"):
        roots.append(sys._MEIPASS)
    if getattr(sys, "frozen", False):
        roots.append(os.path.dirname(os.path.abspath(sys.executable)))
    else:
        roots.append(os.path.dirname(os.path.abspath(__file__)))

    base_dirs = list(roots)
    if IS_WINDOWS:
        for rd in roots:
            for pattern in ("john*", os.path.join("john*", "run"), "run"):
                for sub in sorted(glob.glob(os.path.join(rd, pattern)), reverse=True):
                    if os.path.isdir(sub):
                        base_dirs.append(sub)
    base_dirs.extend(extra_dirs)

    def _locate(names):
        # 1) портативные папки рядом с программой: любые распакованные John the Ripper
        portable = find_portable_bins(tuple(n.lower() for n in names))
        if any(portable):
            return next((p for p in portable if p), None)
        # 2) известные каталоги и система
        for d in base_dirs:
            for n in names:
                p = os.path.join(d, n)
                if os.path.isfile(p) and os.access(p, os.X_OK):
                    return p
        for n in names:
            found = shutil.which(n)
            if found:
                return found
        return None

    return _locate(john_names), _locate(r2j_names)


def extract_rar_hash(r2j_bin: str, archive_path: str) -> tuple[str | None, str | None]:
    """Извлекает строку хеша RAR3/RAR5 с помощью rar2john."""
    kwargs = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace"}
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        # cwd = папка с rar2john.exe: там же должны лежать cygwin1.dll / cyg*.dll
        r2j_dir = os.path.dirname(os.path.abspath(r2j_bin))
        if os.path.isdir(r2j_dir):
            kwargs["cwd"] = r2j_dir

    try:
        res = subprocess.run([r2j_bin, archive_path], **kwargs)
        output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()
        for line in output.splitlines():
            line = line.strip()
            if "$rar3$" in line or "$rar5$" in line or "$RAR3$" in line:
                return line, None
        if not output:
            hint = ""
            if IS_WINDOWS:
                hint = (
                    "\nПохоже, rar2john.exe не может запуститься: рядом с ним (в той же папке, "
                    "например JtR\\run) должен лежать cygwin1.dll и cyg*.dll из архива John the Ripper.\n"
                    "Также удалите возможную СТАРУЮ копию rar2john.exe, лежащую рядом с AM-Rar.exe.\n"
                    f"Файл: {r2j_bin}"
                )
            return None, f"rar2john не выдал вывода (код возврата {res.returncode}).{hint}"
        first = "\n".join(output.splitlines()[:5])
        return None, f"rar2john (код возврата {res.returncode}):\n{first}"
    except FileNotFoundError:
        return None, f"rar2john не найден или не запускается:\n{r2j_bin}"
    except Exception as e:
        return None, str(e)


def build_john_mask(use_lower: bool, use_upper: bool, use_digits: bool, use_special: bool, custom_mask: str) -> str:
    """Формирует маску для John the Ripper (?l, ?u, ?d, ?s или кастомную)."""
    custom = custom_mask.strip()
    if custom:
        return custom

    active = []
    if use_lower:
        active.append("?l")
    if use_upper:
        active.append("?u")
    if use_digits:
        active.append("?d")
    if use_special:
        active.append("?s")

    if not active:
        return "?a"
    if len(active) == 1:
        return active[0]
    return "[" + "".join(active) + "]"


class JohnWorker(QThread):
    """Фоновый поток для запуска John the Ripper (режим словаря --stdin или маски --mask)."""
    progress = pyqtSignal(int, int, int, int, str)  # done, total, speed, eta, status_text
    # ВАЖНО: переименован из `finished`, чтобы не затенять встроенный сигнал QThread.finished
    task_done = pyqtSignal(object, str, int)         # found_pwd, mode ("done"|"pause"|"reset"), done_count
    error = pyqtSignal(str)

    def __init__(
        self,
        john_bin: str,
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
        self.john_bin = john_bin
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
        self.hash_file = os.path.join(self.work_dir, "john_target.hash")
        self.session_prefix = os.path.join(self.work_dir, "john_session")
        self.pot_file = os.path.join(self.work_dir, "john_found.pot")

    def request_stop(self, mode: str):
        self.stop_mode = mode
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except Exception:
                pass

    def _read_cracked_password(self) -> str | None:
        """Читает найденный пароль из .pot файла или через --show.
        Пароль всегда стоит ПОСЛЕДНИМ полем, поэтому берём rsplit (хеш может содержать ':')."""
        if os.path.exists(self.pot_file):
            try:
                with open(self.pot_file, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.rstrip("\r\n")
                        if ":" in line:
                            _, pwd = line.rsplit(":", 1)
                            pwd = pwd.strip()
                            # Отбрасываем служебные строки и "пароль", которым на деле оказался хеш
                            if pwd and not pwd.startswith("$"):
                                return pwd
            except Exception:
                pass

        kwargs = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "replace"}
        if IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW

        try:
            res = subprocess.run([self.john_bin, f"--pot={self.pot_file}", "--show", self.hash_file], **kwargs)
        except Exception:
            return None
        for line in (res.stdout or "").splitlines():
            if ":" not in line:
                continue
            _, pwd = line.rsplit(":", 1)
            pwd = pwd.strip()
            if pwd and not pwd.startswith("$"):
                return pwd
        return None

    def run(self):
        if not (self.mode == "mask" and self.resume_session and os.path.exists(self.hash_file)):
            if os.path.exists(self.pot_file):
                try:
                    os.remove(self.pot_file)
                except OSError:
                    pass
            rar_hash, err = extract_rar_hash(self.r2j_bin, self.archive)
            if not rar_hash:
                self.error.emit(f"rar2john error: {err}")
                return
            with open(self.hash_file, "w", encoding="utf-8") as f:
                f.write(rar_hash + "\n")

        popen_kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if IS_WINDOWS:
            popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            # Рабочий каталог = папка с john.exe: там же лежат cygwin*.dll,
            # чтобы Cython-собранные exe (rar2john.exe) запускались без ошибок.
            john_dir = os.path.dirname(os.path.abspath(self.john_bin))
            if os.path.isdir(john_dir):
                popen_kwargs["cwd"] = john_dir

        if self.mode == "wordlist":
            self._run_wordlist(popen_kwargs)
        else:
            self._run_mask(popen_kwargs)

    def _run_wordlist(self, popen_kwargs: dict):
        total = len(self.candidates)
        slice_cands = self.candidates[self.start_offset:]
        done_count = self.start_offset

        cmd = [
            self.john_bin,
            f"--pot={self.pot_file}",
            "--stdin",
            self.hash_file,
        ]

        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, **popen_kwargs)
        except Exception as e:
            self.error.emit(str(e))
            return

        start_t = time.time()
        batch_size = 500
        try:
            for idx in range(0, len(slice_cands), batch_size):
                if self.stop_mode is not None or self.proc.poll() is not None:
                    break
                chunk = slice_cands[idx:idx + batch_size]
                payload = "\n".join(chunk) + "\n"
                try:
                    self.proc.stdin.write(payload)
                    self.proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    break

                done_count = self.start_offset + idx + len(chunk)
                elapsed = max(time.time() - start_t, 0.01)
                speed = int((done_count - self.start_offset) / elapsed)
                eta = int((total - done_count) / max(speed, 1))
                self.progress.emit(done_count, total, speed, eta, chunk[-1])

            if self.proc.stdin and not self.proc.stdin.closed:
                try:
                    self.proc.stdin.close()
                except Exception:
                    pass
            self.proc.wait(timeout=5)
        except Exception:
            if self.proc and self.proc.poll() is None:
                self.proc.kill()

        found = self._read_cracked_password()
        mode = self.stop_mode if self.stop_mode else "done"
        self.task_done.emit(found, mode, done_count)

    def _run_mask(self, popen_kwargs: dict):
        if self.resume_session and os.path.exists(self.session_prefix + ".rec"):
            cmd = [
                self.john_bin,
                f"--pot={self.pot_file}",
                f"--restore={self.session_prefix}",
            ]
        else:
            for ext in (".rec", ".log"):
                p = self.session_prefix + ext
                if os.path.exists(p):
                    try:
                        os.remove(p)
                    except OSError:
                        pass

            is_single_token = self.mask_pattern in ("?l", "?u", "?d", "?s", "?a") or (
                self.mask_pattern.startswith("[") and self.mask_pattern.endswith("]")
            )
            if is_single_token:
                full_mask = self.mask_pattern * self.max_len
                cmd = [
                    self.john_bin,
                    f"--pot={self.pot_file}",
                    f"--session={self.session_prefix}",
                    f"--mask={full_mask}",
                    f"--min-length={self.min_len}",
                    f"--max-length={self.max_len}",
                    self.hash_file,
                ]
            else:
                cmd = [
                    self.john_bin,
                    f"--pot={self.pot_file}",
                    f"--session={self.session_prefix}",
                    f"--mask={self.mask_pattern}",
                    self.hash_file,
                ]

        try:
            self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, **popen_kwargs)
        except Exception as e:
            self.error.emit(str(e))
            return

        last_status = "John the Ripper running..."
        speed_val = 0
        try:
            while self.proc.poll() is None:
                if self.stop_mode is not None:
                    self.proc.terminate()
                    break
                try:
                    self.proc.stdin.write("\n")
                    self.proc.stdin.flush()
                except Exception:
                    pass

                time.sleep(0.6)
                if self.proc.stdout:
                    while True:
                        line = self.proc.stdout.readline()
                        if not line:
                            break
                        clean = line.strip()
                        if "p/s" in clean or "g/s" in clean:
                            last_status = clean
                            m = re.search(r"(\d+(?:\.\d+)?[KMG]?)\s*p/s", clean)
                            if m:
                                raw_s = m.group(1)
                                mult = 1
                                if raw_s.endswith("K"):
                                    mult, raw_s = 1000, raw_s[:-1]
                                elif raw_s.endswith("M"):
                                    mult, raw_s = 1_000_000, raw_s[:-1]
                                elif raw_s.endswith("G"):
                                    mult, raw_s = 1_000_000_000, raw_s[:-1]
                                speed_val = int(float(raw_s) * mult)
                            break

                self.progress.emit(0, 0, speed_val, 0, last_status)

            self.proc.wait(timeout=5)
        except Exception:
            if self.proc and self.proc.poll() is None:
                self.proc.kill()

        found = self._read_cracked_password()
        mode = self.stop_mode if self.stop_mode else "done"
        self.task_done.emit(found, mode, 0)
