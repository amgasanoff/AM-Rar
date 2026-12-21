#!/usr/bin/env python3
import sys
import os
import json
import time
import shutil
import locale
import tempfile
import itertools
import subprocess
import multiprocessing
from concurrent.futures import ProcessPoolExecutor

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QGroupBox, QLineEdit, QPushButton, QPlainTextEdit, QLabel,
    QSpinBox, QCheckBox, QRadioButton, QButtonGroup, QProgressBar,
    QFileDialog, QMessageBox, QDialog, QTextBrowser, QTabWidget, QComboBox
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QFont, QIcon

from john_engine import find_john_binaries, build_john_mask, JohnWorker
from hashcat_engine import find_hashcat_binary, HashcatWorker

IS_WINDOWS = sys.platform.startswith("win")

RU = "ёйцукенгшщзхъфывапролджэячсмитьбю.ЁЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ,"
EN = "`qwertyuiop[]asdfghjkl;'zxcvbnm,./~QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>?"
TRANS = str.maketrans(RU, EN)

TEXTS = {
    "ru": {
        "win_title": "AM-Rar — Восстановление пароля RAR",
        "grp_archive": "1. Архив RAR и движок проверки",
        "archive_ph": "Выберите архив RAR...",
        "btn_browse": "Выбрать...",
        "lbl_engine": "Движок:",
        "eng_hc": "Hashcat (Видеокарта / GPU)",
        "eng_john": "John the Ripper (Процессор / CPU)",
        "eng_unrar": "unrar (Стандартный / CPU)",
        "tab_dict": "По словарю и фразам",
        "tab_mask": "Брутфорс / По маске",
        "grp_words": "Базовые слова (по одному на строку)",
        "btn_save_words": "Сохранить словарь в ~/AM-RAR/my_words.txt",
        "grp_opts": "Параметры комбинаций",
        "lbl_words_from": "Слов в пароле от:",
        "lbl_to": "до:",
        "lbl_len_from": "Длина (символов) от:",
        "cb_joined": "Слитно (без пробела)",
        "cb_spaced": "Через пробел",
        "cb_cap": "+ Заглавная 1-я буква",
        "cb_repeat": "Повтор слов",
        "lbl_layout": "Раскладка:",
        "rb_orig": "Оригинал (как введено)",
        "rb_en": "Перевод в англ. раскладку (qwerty)",
        "rb_both": "Оба варианта (раздельно)",
        "grp_mask_chars": "Наборы символов для перебора",
        "cb_lower": "Строчные (a-z)",
        "cb_upper": "Заглавные (A-Z)",
        "cb_digits": "Цифры (0-9)",
        "cb_special": "Спецсимволы (!@#$...)",
        "lbl_mask_len": "Длина пароля от:",
        "lbl_custom_mask": "Или своя маска (необязательно):",
        "custom_mask_ph": "Например: Ivan?d?d?d?d (оставьте пустым для набора выше)",
        "mask_hint": "Токены масок: ?l = a-z, ?u = A-Z, ?d = 0-9, ?s = спецсимволы, ?a = все символы.",
        "btn_start": "Запустить подбор",
        "btn_resume": "Продолжить ({done:,} / {total:,})",
        "btn_resume_mask": "Продолжить сессию масок",
        "btn_pause": "Пауза",
        "btn_reset": "Сбросить",
        "btn_copy": "Копировать",
        "btn_help": "? Справка",
        "result_ph": "Здесь появится найденный пароль...",
        "status_ready": "Готов к работе. Выберите архив и нажмите «Запустить подбор».",
        "status_saved": "Словарь сохранён в {path}",
        "status_gen": "Генерация списка комбинаций...",
        "status_loading_cache": "Загрузка сохранённого списка комбинаций...",
        "status_progress": "Проверено: {done:,} / {total:,} ({pct:.1f}%) | Скорость: {speed} пар/с | Осталось: ~{eta}\nТекущий: {pwd}",
        "status_mask_prog": "Брутфорс по маске | Скорость: {speed} пар/с\nСтатус: {pwd}",
        "status_pausing": "Сохранение состояния и пауза...",
        "status_paused": "Пауза ({done:,} / {total:,}). Прогресс сохранён.",
        "status_paused_mask": "Пауза. Сессия сохранена для продолжения.",
        "status_reset": "Прогресс сброшен. Готов к новому запуску.",
        "status_found": "ПАРОЛЬ НАЙДЕН! (можно скопировать из поля ниже):",
        "status_done": "Перебор завершён. Совпадений не найдено.",
        "status_copied": "Пароль скопирован в буфер обмена!",
        "err_title": "Ошибка",
        "warn_title": "Внимание",
        "err_no_file": "Указанный файл архива не найден!",
        "err_no_unrar": "Утилита unrar не найдена в системе!\nУстановите её: sudo apt install unrar",
        "err_no_john": "John the Ripper (john / rar2john) не найден!\nУстановите: sudo snap install john-the-ripper",
        "err_no_hc": "Hashcat или rar2john не найдены!\nУстановите: sudo apt install hashcat && sudo snap install john-the-ripper",
        "err_mask_unrar": "Режим масок доступен только для движков Hashcat (GPU) или John the Ripper (CPU).",
        "err_empty": "Список комбинаций пуст. Проверьте слова или фильтры длины.",
        "many_title": "Много вариантов",
        "many_msg": "Сгенерировано {total:,} вариантов. Продолжить?",
        "found_title": "Успех!",
        "found_msg": "Пароль найден:\n\n{pwd}",
        "lang_btn": "EN"
    },
    "en": {
        "win_title": "AM-Rar — RAR Password Recovery",
        "grp_archive": "1. RAR Archive & Verification Engine",
        "archive_ph": "Select a RAR archive...",
        "btn_browse": "Browse...",
        "lbl_engine": "Engine:",
        "eng_hc": "Hashcat (GPU Accelerated)",
        "eng_john": "John the Ripper (Fast CPU)",
        "eng_unrar": "unrar (Standard CPU)",
        "tab_dict": "Wordlist & Phrases",
        "tab_mask": "Brute-Force / Mask",
        "grp_words": "Base words (one per line)",
        "btn_save_words": "Save wordlist to ~/AM-RAR/my_words.txt",
        "grp_opts": "Combination Options",
        "lbl_words_from": "Words in password from:",
        "lbl_to": "to:",
        "lbl_len_from": "Length (chars) from:",
        "cb_joined": "Joined (no space)",
        "cb_spaced": "Space-separated",
        "cb_cap": "+ Capitalize 1st letter",
        "cb_repeat": "Allow word repeat",
        "lbl_layout": "Layout:",
        "rb_orig": "Original (as typed)",
        "rb_en": "Convert to EN layout (qwerty)",
        "rb_both": "Both variants (separately)",
        "grp_mask_chars": "Character sets for brute-force",
        "cb_lower": "Lowercase (a-z)",
        "cb_upper": "Uppercase (A-Z)",
        "cb_digits": "Digits (0-9)",
        "cb_special": "Special (!@#$...)",
        "lbl_mask_len": "Password length from:",
        "lbl_custom_mask": "Or custom mask (optional):",
        "custom_mask_ph": "Example: Ivan?d?d?d?d (leave empty to use checkboxes above)",
        "mask_hint": "Mask tokens: ?l = a-z, ?u = A-Z, ?d = 0-9, ?s = special chars, ?a = all chars.",
        "btn_start": "Start Recovery",
        "btn_resume": "Resume ({done:,} / {total:,})",
        "btn_resume_mask": "Resume Mask Session",
        "btn_pause": "Pause",
        "btn_reset": "Reset",
        "btn_copy": "Copy",
        "btn_help": "? Help",
        "result_ph": "Recovered password will appear here...",
        "status_ready": "Ready. Select an archive and click «Start Recovery».",
        "status_saved": "Wordlist saved to {path}",
        "status_gen": "Generating candidate combinations...",
        "status_loading_cache": "Loading cached candidate list...",
        "status_progress": "Checked: {done:,} / {total:,} ({pct:.1f}%) | Speed: {speed} p/s | ETA: ~{eta}\nCurrent: {pwd}",
        "status_mask_prog": "Mask Brute-Force | Speed: {speed} p/s\nStatus: {pwd}",
        "status_pausing": "Saving state and pausing...",
        "status_paused": "Paused ({done:,} / {total:,}). Progress saved.",
        "status_paused_mask": "Paused. Session saved for later resume.",
        "status_reset": "Progress reset. Ready for a new run.",
        "status_found": "PASSWORD FOUND! (you can copy it below):",
        "status_done": "Search completed. No matches found.",
        "status_copied": "Password copied to clipboard!",
        "err_title": "Error",
        "warn_title": "Warning",
        "err_no_file": "The specified archive file was not found!",
        "err_no_unrar": "The unrar utility was not found!\nInstall it: sudo apt install unrar",
        "err_no_john": "John the Ripper (john / rar2john) was not found!\nInstall: sudo snap install john-the-ripper",
        "err_no_hc": "Hashcat or rar2john was not found!\nInstall: sudo apt install hashcat && sudo snap install john-the-ripper",
        "err_mask_unrar": "Mask brute-force is only supported with Hashcat (GPU) or John the Ripper (CPU).",
        "err_empty": "Candidate list is empty. Check your words or length filters.",
        "many_title": "Many Candidates",
        "many_msg": "Generated {total:,} combinations. Continue?",
        "found_title": "Success!",
        "found_msg": "Password found:\n\n{pwd}",
        "lang_btn": "RU"
    }
}


def format_eta(seconds: int, lang: str = "ru") -> str:
    seconds = max(int(seconds), 0)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if lang == "ru":
        if days > 0:
            return f"{days} д {hours} ч"
        if hours > 0:
            return f"{hours} ч {mins} мин"
        if mins > 0:
            return f"{mins} мин {secs} сек"
        return f"{secs} сек"
    else:
        if days > 0:
            return f"{days}d {hours}h"
        if hours > 0:
            return f"{hours}h {mins}m"
        if mins > 0:
            return f"{mins}m {secs}s"
        return f"{secs}s"


def get_work_dir() -> str:
    if IS_WINDOWS:
        if getattr(sys, "frozen", False):
            return os.path.dirname(os.path.abspath(sys.executable))
        return os.path.dirname(os.path.abspath(__file__))
    return os.path.expanduser("~/AM-RAR")


def get_ram_archive_path() -> str:
    if not IS_WINDOWS and os.path.isdir("/dev/shm"):
        return f"/dev/shm/am_rar_tmp_{os.getpid()}.rar"
    return os.path.join(tempfile.gettempdir(), f"am_rar_tmp_{os.getpid()}.rar")


def get_unrar_binary() -> str | None:
    names = ("UnRAR.exe", "unrar.exe") if IS_WINDOWS else ("unrar",)
    dirs = []
    if hasattr(sys, "_MEIPASS"):
        dirs.append(sys._MEIPASS)
    if getattr(sys, "frozen", False):
        dirs.append(os.path.dirname(os.path.abspath(sys.executable)))
    else:
        dirs.append(os.path.dirname(os.path.abspath(__file__)))
    for d in dirs:
        for n in names:
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    return None


def _pool_init(unrar_bin: str, ram_path: str):
    global _G_UNRAR, _G_RAM
    _G_UNRAR = unrar_bin
    _G_RAM = ram_path


def _worker_check(pwd: str):
    kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    res = subprocess.run([_G_UNRAR, "t", f"-p{pwd}", "-y", _G_RAM], **kwargs)
    return pwd if res.returncode == 0 else None


class UnrarWorker(QThread):
    progress = pyqtSignal(int, int, int, int, str)
    finished = pyqtSignal(object, str, int)
    error = pyqtSignal(str)

    def __init__(self, unrar_bin: str, archive: str, candidates: list[str], start_offset: int = 0, workers: int = 16):
        super().__init__()
        self.unrar_bin = unrar_bin
        self.archive = archive
        self.candidates = candidates
        self.start_offset = start_offset
        self.workers = workers
        self.stop_mode = None
        self.ram_path = get_ram_archive_path()

    def request_stop(self, mode: str):
        self.stop_mode = mode
        if IS_WINDOWS:
            subprocess.run(
                ["taskkill", "/F", "/IM", "UnRAR.exe"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
        elif shutil.which("pkill"):
            subprocess.run(
                ["pkill", "-9", "-f", f"unrar t .* {self.ram_path}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )

    def run(self):
        total = len(self.candidates)
        slice_cands = self.candidates[self.start_offset:]
        done_count = self.start_offset

        try:
            shutil.copy2(self.archive, self.ram_path)
        except Exception as e:
            self.error.emit(f"RAM copy failed: {e}")
            return

        start_t = time.time()
        found = None

        try:
            with ProcessPoolExecutor(
                max_workers=self.workers,
                initializer=_pool_init,
                initargs=(self.unrar_bin, self.ram_path)
            ) as ex:
                for idx, res in enumerate(ex.map(_worker_check, slice_cands, chunksize=40), 1):
                    done_count = self.start_offset + idx
                    if self.stop_mode is not None:
                        ex.shutdown(wait=False, cancel_futures=True)
                        break
                    if res:
                        found = res
                        ex.shutdown(wait=False, cancel_futures=True)
                        break
                    if idx % 200 == 0 or done_count == total:
                        elapsed = max(time.time() - start_t, 0.01)
                        speed = int(idx / elapsed)
                        eta = int((total - done_count) / max(speed, 1))
                        self.progress.emit(done_count, total, speed, eta, self.candidates[done_count - 1])
        finally:
            if os.path.exists(self.ram_path):
                try:
                    os.remove(self.ram_path)
                except OSError:
                    pass
            mode = self.stop_mode if self.stop_mode else "done"
            self.finished.emit(found, mode, done_count)


class RarRecoveryApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.resize(720, 740)
        self.worker = None
        self._ui_ready = False
        self.john_bin, self.r2j_bin = find_john_binaries()
        self.hc_bin = find_hashcat_binary()

        self.work_dir = get_work_dir()
        os.makedirs(self.work_dir, exist_ok=True)
        self.state_file = os.path.join(self.work_dir, "session_state.json")
        self.cache_file = os.path.join(self.work_dir, "session_candidates.txt")
        self.config_file = os.path.join(self.work_dir, "settings.json")

        self.lang = self._load_lang()
        self.saved_offset = 0
        self.saved_total = 0
        self.saved_fingerprint = ""
        self.has_mask_session = False

        self.status_key = "status_ready"
        self.status_kwargs = {}

        self._set_app_icon()
        self._init_ui()
        self._load_default_words()
        self._load_session_state()
        self._restore_saved_engine()
        self._apply_translations()
        self._ui_ready = True

    def _set_app_icon(self):
        icon_candidates = []
        if hasattr(sys, "_MEIPASS"):
            icon_candidates.append(os.path.join(sys._MEIPASS, "am-rar.ico"))
            icon_candidates.append(os.path.join(sys._MEIPASS, "am-rar.svg"))
        base = os.path.dirname(os.path.abspath(__file__))
        icon_candidates.append(os.path.join(base, "am-rar.svg"))
        icon_candidates.append("/usr/share/icons/hicolor/scalable/apps/am-rar.svg")
        for p in icon_candidates:
            if os.path.exists(p):
                self.setWindowIcon(QIcon(p))
                break

    def _read_settings(self) -> dict:
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _write_settings(self, updates: dict):
        data = self._read_settings()
        data.update(updates)
        try:
            with open(self.config_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _load_lang(self) -> str:
        data = self._read_settings()
        if data.get("lang") in ("ru", "en"):
            return data["lang"]
        sys_lang = (locale.getlocale()[0] or os.environ.get("LANG", "")).lower()
        return "ru" if sys_lang.startswith("ru") else "en"

    def _save_lang(self):
        self._write_settings({"lang": self.lang})

    def _on_engine_changed(self, *args, force=False):
        if not force and not self._ui_ready:
            return
        if self._ui_ready and self.has_mask_session:
            self.has_mask_session = False
            self._refresh_start_button_text()
        eng = self.engine_combo.currentData()
        if eng:
            self._write_settings({"engine": eng})

    def _restore_saved_engine(self):
        data = self._read_settings()
        eng = data.get("engine")
        if eng:
            idx = self.engine_combo.findData(eng)
            if idx != -1:
                self.engine_combo.blockSignals(True)
                self.engine_combo.setCurrentIndex(idx)
                self.engine_combo.blockSignals(False)

    def tr_ui(self, key: str, **kwargs) -> str:
        tpl = TEXTS[self.lang].get(key, key)
        return tpl.format(**kwargs) if kwargs else tpl

    def _set_status(self, key: str, **kwargs):
        self.status_key = key
        self.status_kwargs = kwargs
        self.status_label.setText(self.tr_ui(key, **kwargs))

    def show_help(self):
        if self.lang == "ru":
            title = "Справка и установка зависимостей — AM-Rar"
            html = """
            <h3>1. Как пользоваться AM-Rar</h3>
            <ul>
                <li><b>Шаг 1:</b> Выберите защищённый архив <code>.rar</code> (поддерживаются RAR3 и RAR5).</li>
                <li><b>Шаг 2 (По словарю и фразам):</b> Введите знакомые базовые слова (по одному на строку), укажите количество слов в пароле, длину и правила склейки.</li>
                <li><b>Перевод раскладки:</b> Если пароль придумывался на русском, но набирался в английской раскладке (<code>qwerty</code>), выберите соответствующий пункт.</li>
                <li><b>Шаг 2 (Брутфорс / Маска):</b> Если слова неизвестны, переключитесь на вторую вкладку, выберите наборы символов или введите маску (например, <code>Ivan?d?d?d?d</code>).</li>
                <li><b>Пауза и сохранение:</b> Нажмите <b>«Пауза»</b> — прогресс и сгенерированный список сохранятся в <code>~/AM-RAR/</code>, и вы сможете мгновенно продолжить даже после перезапуска программы.</li>
            </ul>
            <h3>2. Выбор движка (GPU и CPU)</h3>
            <ul>
                <li><b>Hashcat (Видеокарта / GPU):</b> Максимальная скорость на видеокарте. Подходит для <b>RAR5</b> и <b>RAR3 с шифрованием имён файлов (-hp)</b>.</li>
                <li><b>John the Ripper (Процессор / CPU):</b> Высокая скорость на процессоре. Подходит для всех типов RAR, включая <b>сжатые RAR3</b> без шифрования заголовков.</li>
                <li><b>unrar (Стандартный):</b> Резервный многопоточный режим, не требует сторонних утилит кроме <code>unrar</code>.</li>
            </ul>
            <h3>3. Установка зависимостей</h3>
            <p><b>Ubuntu / Kubuntu / Debian:</b></p>
            <pre style="background:rgba(128,128,128,0.15); padding:6px; border-radius:4px;">sudo apt update &amp;&amp; sudo apt install -y python3 python3-pyqt6 unrar hashcat<br>sudo snap install john-the-ripper</pre>
            <p><b>Fedora / openSUSE / ALT Linux:</b></p>
            <pre style="background:rgba(128,128,128,0.15); padding:6px; border-radius:4px;">sudo dnf install -y python3 python3-qt6 unrar hashcat john</pre>
            <p><b>Windows:</b> В готовом <code>AM-Rar-windows-x64.exe</code> утилита <code>UnRAR.exe</code> уже встроена. Для ускорения через GPU/CPU скачайте архивы <b>Hashcat</b> или <b>John the Ripper</b> и положите их в папку с программой (или добавьте в системный <code>PATH</code>).</p>
            """
        else:
            title = "Help & Dependencies — AM-Rar"
            html = """
            <h3>1. How to Use AM-Rar</h3>
            <ul>
                <li><b>Step 1:</b> Select a password-protected <code>.rar</code> archive (both RAR3 and RAR5 are supported).</li>
                <li><b>Step 2 (Wordlist &amp; Phrases):</b> Enter base words (one per line), set word count range, password length, and joining rules.</li>
                <li><b>Keyboard Layout Translation:</b> Automatically converts Cyrillic words to English (<code>qwerty</code>) layout or tests both variants.</li>
                <li><b>Step 2 (Brute-force / Mask):</b> Switch to the second tab to test character sets or custom masks (e.g., <code>Ivan?d?d?d?d</code>).</li>
                <li><b>Pause &amp; Resume:</b> Click <b>Pause</b> to save your progress and candidate list to <code>~/AM-RAR/</code> and resume anytime later.</li>
            </ul>
            <h3>2. Choosing an Engine (GPU vs CPU)</h3>
            <ul>
                <li><b>Hashcat (GPU):</b> Maximum hardware-accelerated speed on your GPU. Best for <b>RAR5</b> and <b>RAR3 with encrypted headers (-hp)</b>.</li>
                <li><b>John the Ripper (CPU):</b> Fast multi-core CPU engine. Supports all RAR formats, including <b>compressed RAR3</b> archives.</li>
                <li><b>unrar (Standard):</b> Fallback multi-process engine requiring only <code>unrar</code>.</li>
            </ul>
            <h3>3. Installing Dependencies</h3>
            <p><b>Ubuntu / Kubuntu / Debian:</b></p>
            <pre style="background:rgba(128,128,128,0.15); padding:6px; border-radius:4px;">sudo apt update &amp;&amp; sudo apt install -y python3 python3-pyqt6 unrar hashcat<br>sudo snap install john-the-ripper</pre>
            <p><b>Fedora / openSUSE / ALT Linux:</b></p>
            <pre style="background:rgba(128,128,128,0.15); padding:6px; border-radius:4px;">sudo dnf install -y python3 python3-qt6 unrar hashcat john</pre>
            <p><b>Windows:</b> The prebuilt <code>AM-Rar-windows-x64.exe</code> already bundles <code>UnRAR.exe</code>. To enable GPU/CPU acceleration, download <b>Hashcat</b> or <b>John the Ripper</b> and place them in the app folder (or add to system <code>PATH</code>).</p>
            """

        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.resize(620, 520)
        layout = QVBoxLayout(dlg)

        browser = QTextBrowser()
        browser.setOpenExternalLinks(True)
        browser.setHtml(html)
        layout.addWidget(browser)

        btn_close = QPushButton("OK")
        btn_close.setFixedWidth(100)
        btn_close.clicked.connect(dlg.accept)
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        btn_row.addWidget(btn_close)
        layout.addLayout(btn_row)

        dlg.exec()

    def toggle_language(self):
        self.lang = "en" if self.lang == "ru" else "ru"
        self._save_lang()
        self._apply_translations()

    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setSpacing(8)

        # Верхняя панель со справкой и переключателем языка
        top_bar = QHBoxLayout()
        top_bar.addStretch()
        self.btn_help = QPushButton()
        self.btn_help.clicked.connect(self.show_help)
        top_bar.addWidget(self.btn_help)

        self.btn_lang = QPushButton("EN")
        self.btn_lang.setFixedWidth(50)
        self.btn_lang.clicked.connect(self.toggle_language)
        top_bar.addWidget(self.btn_lang)
        main_layout.addLayout(top_bar)

        # 1. Архив и выбор движка
        self.group_file = QGroupBox()
        file_vbox = QVBoxLayout(self.group_file)

        row_file = QHBoxLayout()
        self.file_edit = QLineEdit()
        self.btn_browse = QPushButton()
        self.btn_browse.clicked.connect(self.browse_file)
        row_file.addWidget(self.file_edit)
        row_file.addWidget(self.btn_browse)
        file_vbox.addLayout(row_file)

        row_eng = QHBoxLayout()
        self.lbl_engine = QLabel()
        self.engine_combo = QComboBox()
        self.engine_combo.addItem("Hashcat (GPU)", "hashcat")
        self.engine_combo.addItem("John the Ripper (CPU)", "john")
        self.engine_combo.addItem("unrar (CPU)", "unrar")

        if self.hc_bin and self.r2j_bin:
            self.engine_combo.setCurrentIndex(0)
        elif self.john_bin and self.r2j_bin:
            self.engine_combo.setCurrentIndex(1)
        else:
            self.engine_combo.setCurrentIndex(2)

        self.engine_combo.currentIndexChanged.connect(self._on_engine_changed)

        row_eng.addWidget(self.lbl_engine)
        row_eng.addWidget(self.engine_combo)
        row_eng.addStretch()
        file_vbox.addLayout(row_eng)

        main_layout.addWidget(self.group_file)

        # Вкладки режимов (Словарь / Брутфорс по маске)
        self.tabs = QTabWidget()
        self.tabs.currentChanged.connect(lambda _: self._refresh_start_button_text())

        # --- Вкладка 1: Словарь и фразы ---
        tab_dict_w = QWidget()
        tab_dict_l = QVBoxLayout(tab_dict_w)

        self.group_words = QGroupBox()
        words_l = QVBoxLayout(self.group_words)
        self.words_edit = QPlainTextEdit()
        self.words_edit.setFont(QFont("Monospace", 11))
        words_l.addWidget(self.words_edit)

        save_btn_row = QHBoxLayout()
        save_btn_row.addStretch()
        self.btn_save_words = QPushButton()
        self.btn_save_words.clicked.connect(self.save_default_words)
        save_btn_row.addWidget(self.btn_save_words)
        words_l.addLayout(save_btn_row)
        tab_dict_l.addWidget(self.group_words, stretch=1)

        self.group_opts = QGroupBox()
        opts_l = QVBoxLayout(self.group_opts)

        r1 = QHBoxLayout()
        self.lbl_words_from = QLabel()
        self.min_words = QSpinBox()
        self.min_words.setRange(1, 8)
        self.min_words.setValue(1)

        self.lbl_words_to = QLabel()
        self.max_words = QSpinBox()
        self.max_words.setRange(1, 8)
        self.max_words.setValue(4)

        self.lbl_len_from = QLabel()
        self.min_len = QSpinBox()
        self.min_len.setRange(1, 64)
        self.min_len.setValue(4)

        self.lbl_len_to = QLabel()
        self.max_len = QSpinBox()
        self.max_len.setRange(1, 64)
        self.max_len.setValue(25)

        for w in (self.lbl_words_from, self.min_words, self.lbl_words_to, self.max_words):
            r1.addWidget(w)
        r1.addSpacing(15)
        self.min_words.valueChanged.connect(lambda v: self.max_words.setValue(max(v, self.max_words.value())))
        self.max_words.valueChanged.connect(lambda v: self.min_words.setValue(min(v, self.min_words.value())))
        self.min_len.valueChanged.connect(lambda v: self.max_len.setValue(max(v, self.max_len.value())))
        self.max_len.valueChanged.connect(lambda v: self.min_len.setValue(min(v, self.min_len.value())))
        for w in (self.lbl_len_from, self.min_len, self.lbl_len_to, self.max_len):
            r1.addWidget(w)
        r1.addStretch()
        opts_l.addLayout(r1)

        r2 = QHBoxLayout()
        self.use_joined = QCheckBox()
        self.use_joined.setChecked(True)
        self.use_spaced = QCheckBox()
        self.use_spaced.setChecked(True)
        self.use_cap = QCheckBox()
        self.allow_repeat = QCheckBox()
        for cb in (self.use_joined, self.use_spaced, self.use_cap, self.allow_repeat):
            r2.addWidget(cb)
        r2.addStretch()
        opts_l.addLayout(r2)

        r3 = QHBoxLayout()
        self.lbl_layout = QLabel()
        self.layout_group = QButtonGroup(self)
        self.rb_orig = QRadioButton()
        self.rb_en = QRadioButton()
        self.rb_both = QRadioButton()
        self.rb_en.setChecked(True)
        for idx, rb in enumerate((self.rb_orig, self.rb_en, self.rb_both)):
            self.layout_group.addButton(rb, idx)
            r3.addWidget(rb)
        r3.addStretch()
        opts_l.addLayout(r3)

        tab_dict_l.addWidget(self.group_opts)
        self.tabs.addTab(tab_dict_w, "")

        # --- Вкладка 2: Брутфорс / Маска ---
        tab_mask_w = QWidget()
        tab_mask_l = QVBoxLayout(tab_mask_w)

        self.group_mask_chars = QGroupBox()
        mc_l = QVBoxLayout(self.group_mask_chars)

        mr1 = QHBoxLayout()
        self.cb_lower = QCheckBox()
        self.cb_lower.setChecked(True)
        self.cb_upper = QCheckBox()
        self.cb_digits = QCheckBox()
        self.cb_digits.setChecked(True)
        self.cb_special = QCheckBox()
        for cb in (self.cb_lower, self.cb_upper, self.cb_digits, self.cb_special):
            mr1.addWidget(cb)
        mr1.addStretch()
        mc_l.addLayout(mr1)

        mr2 = QHBoxLayout()
        self.lbl_mask_len = QLabel()
        self.mask_min_len = QSpinBox()
        self.mask_min_len.setRange(1, 32)
        self.mask_min_len.setValue(4)
        self.lbl_mask_to = QLabel()
        self.mask_max_len = QSpinBox()
        self.mask_max_len.setRange(1, 32)
        self.mask_max_len.setValue(8)
        self.mask_min_len.valueChanged.connect(lambda v: self.mask_max_len.setValue(max(v, self.mask_max_len.value())))
        self.mask_max_len.valueChanged.connect(lambda v: self.mask_min_len.setValue(min(v, self.mask_min_len.value())))
        for w in (self.lbl_mask_len, self.mask_min_len, self.lbl_mask_to, self.mask_max_len):
            mr2.addWidget(w)
        mr2.addStretch()
        mc_l.addLayout(mr2)

        mr3 = QVBoxLayout()
        self.lbl_custom_mask = QLabel()
        self.custom_mask_edit = QLineEdit()
        self.mask_hint_lbl = QLabel()
        self.mask_hint_lbl.setWordWrap(True)
        self.mask_hint_lbl.setStyleSheet("color: gray;")
        mr3.addWidget(self.lbl_custom_mask)
        mr3.addWidget(self.custom_mask_edit)
        mr3.addWidget(self.mask_hint_lbl)
        mc_l.addLayout(mr3)

        tab_mask_l.addWidget(self.group_mask_chars)
        tab_mask_l.addStretch()
        self.tabs.addTab(tab_mask_w, "")

        main_layout.addWidget(self.tabs, stretch=1)

        # Кнопки управления
        ctrl_l = QHBoxLayout()
        self.btn_start = QPushButton()
        self.btn_start.setMinimumHeight(34)
        self.btn_start.clicked.connect(self.start_or_resume)

        self.btn_pause = QPushButton()
        self.btn_pause.setMinimumHeight(34)
        self.btn_pause.setEnabled(False)
        self.btn_pause.clicked.connect(self.pause_search)

        self.btn_reset = QPushButton()
        self.btn_reset.setMinimumHeight(34)
        self.btn_reset.setEnabled(False)
        self.btn_reset.clicked.connect(self.reset_search)

        ctrl_l.addWidget(self.btn_start)
        ctrl_l.addWidget(self.btn_pause)
        ctrl_l.addWidget(self.btn_reset)
        ctrl_l.addStretch()
        main_layout.addLayout(ctrl_l)

        # Прогресс и статус
        self.progress = QProgressBar()
        self.progress.setTextVisible(True)
        main_layout.addWidget(self.progress)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setMinimumHeight(38)
        main_layout.addWidget(self.status_label)

        # Поле результата
        res_l = QHBoxLayout()
        self.result_edit = QLineEdit()
        self.result_edit.setReadOnly(True)
        rf = QFont("Monospace", 12)
        rf.setBold(True)
        self.result_edit.setFont(rf)

        self.btn_copy = QPushButton()
        self.btn_copy.setEnabled(False)
        self.btn_copy.clicked.connect(self.copy_result)

        res_l.addWidget(self.result_edit)
        res_l.addWidget(self.btn_copy)
        main_layout.addLayout(res_l)

    def _apply_translations(self):
        self.setWindowTitle(self.tr_ui("win_title"))
        self.btn_help.setText(self.tr_ui("btn_help"))
        self.btn_lang.setText(self.tr_ui("lang_btn"))
        self.group_file.setTitle(self.tr_ui("grp_archive"))
        self.file_edit.setPlaceholderText(self.tr_ui("archive_ph"))
        self.btn_browse.setText(self.tr_ui("btn_browse"))
        self.lbl_engine.setText(self.tr_ui("lbl_engine"))
        self.engine_combo.setItemText(0, self.tr_ui("eng_hc"))
        self.engine_combo.setItemText(1, self.tr_ui("eng_john"))
        self.engine_combo.setItemText(2, self.tr_ui("eng_unrar"))

        self.tabs.setTabText(0, self.tr_ui("tab_dict"))
        self.tabs.setTabText(1, self.tr_ui("tab_mask"))

        self.group_words.setTitle(self.tr_ui("grp_words"))
        self.btn_save_words.setText(self.tr_ui("btn_save_words"))
        self.group_opts.setTitle(self.tr_ui("grp_opts"))
        self.lbl_words_from.setText(self.tr_ui("lbl_words_from"))
        self.lbl_words_to.setText(self.tr_ui("lbl_to"))
        self.lbl_len_from.setText(self.tr_ui("lbl_len_from"))
        self.lbl_len_to.setText(self.tr_ui("lbl_to"))
        self.use_joined.setText(self.tr_ui("cb_joined"))
        self.use_spaced.setText(self.tr_ui("cb_spaced"))
        self.use_cap.setText(self.tr_ui("cb_cap"))
        self.allow_repeat.setText(self.tr_ui("cb_repeat"))
        self.lbl_layout.setText(self.tr_ui("lbl_layout"))
        self.rb_orig.setText(self.tr_ui("rb_orig"))
        self.rb_en.setText(self.tr_ui("rb_en"))
        self.rb_both.setText(self.tr_ui("rb_both"))

        self.group_mask_chars.setTitle(self.tr_ui("grp_mask_chars"))
        self.cb_lower.setText(self.tr_ui("cb_lower"))
        self.cb_upper.setText(self.tr_ui("cb_upper"))
        self.cb_digits.setText(self.tr_ui("cb_digits"))
        self.cb_special.setText(self.tr_ui("cb_special"))
        self.lbl_mask_len.setText(self.tr_ui("lbl_mask_len"))
        self.lbl_mask_to.setText(self.tr_ui("lbl_to"))
        self.lbl_custom_mask.setText(self.tr_ui("lbl_custom_mask"))
        self.custom_mask_edit.setPlaceholderText(self.tr_ui("custom_mask_ph"))
        self.mask_hint_lbl.setText(self.tr_ui("mask_hint"))

        self.btn_pause.setText(self.tr_ui("btn_pause"))
        self.btn_reset.setText(self.tr_ui("btn_reset"))
        self.btn_copy.setText(self.tr_ui("btn_copy"))
        self.result_edit.setPlaceholderText(self.tr_ui("result_ph"))

        self._refresh_start_button_text()
        self.status_label.setText(self.tr_ui(self.status_key, **self.status_kwargs))

    def _refresh_start_button_text(self):
        if not hasattr(self, "btn_start"):
            return
        if self.tabs.currentIndex() == 1 and self.has_mask_session:
            self.btn_start.setText(self.tr_ui("btn_resume_mask"))
        elif self.tabs.currentIndex() == 0 and self.saved_offset > 0 and self.saved_total > 0:
            self.btn_start.setText(self.tr_ui("btn_resume", done=self.saved_offset, total=self.saved_total))
        else:
            self.btn_start.setText(self.tr_ui("btn_start"))

    def _load_default_words(self):
        words_path = os.path.join(self.work_dir, "my_words.txt")
        if os.path.exists(words_path):
            with open(words_path, "r", encoding="utf-8") as f:
                self.words_edit.setPlainText(f.read())

    def save_default_words(self):
        words_path = os.path.join(self.work_dir, "my_words.txt")
        try:
            with open(words_path, "w", encoding="utf-8") as f:
                f.write(self.words_edit.toPlainText())
            self._set_status("status_saved", path=words_path)
        except Exception as e:
            QMessageBox.critical(self, self.tr_ui("err_title"), str(e))

    def browse_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, self.tr_ui("btn_browse"), "", "RAR (*.rar);;All files (*)"
        )
        if path:
            self.file_edit.setText(path)

    def _compute_fingerprint(self) -> str:
        payload = {
            "archive": self.file_edit.text().strip(),
            "words": [line.strip() for line in self.words_edit.toPlainText().splitlines() if line.strip()],
            "min_words": self.min_words.value(),
            "max_words": self.max_words.value(),
            "min_len": self.min_len.value(),
            "max_len": self.max_len.value(),
            "joined": self.use_joined.isChecked(),
            "spaced": self.use_spaced.isChecked(),
            "cap": self.use_cap.isChecked(),
            "repeat": self.allow_repeat.isChecked(),
            "layout": self.layout_group.checkedId(),
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False)

    def _save_session_state(self, offset: int, total: int):
        eng = self.engine_combo.currentData()
        if eng:
            self._write_settings({"engine": eng})

        data = {
            "offset": offset,
            "total": total,
            "fingerprint": self._compute_fingerprint(),
            "engine": eng,
            "archive": self.file_edit.text().strip(),
            "words_text": self.words_edit.toPlainText(),
            "min_words": self.min_words.value(),
            "max_words": self.max_words.value(),
            "min_len": self.min_len.value(),
            "max_len": self.max_len.value(),
            "joined": self.use_joined.isChecked(),
            "spaced": self.use_spaced.isChecked(),
            "cap": self.use_cap.isChecked(),
            "repeat": self.allow_repeat.isChecked(),
            "layout": self.layout_group.checkedId(),
            "has_mask_session": self.has_mask_session,
            "tab_index": self.tabs.currentIndex(),
        }
        try:
            with open(self.state_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _clear_session_state(self):
        self.saved_offset = 0
        self.saved_total = 0
        self.saved_fingerprint = ""
        self.has_mask_session = False
        for p in (self.state_file, self.cache_file, os.path.join(self.work_dir, "john_session.rec")):
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        self._refresh_start_button_text()

    def _load_session_state(self):
        if os.path.exists(os.path.join(self.work_dir, "john_session.rec")):
            self.has_mask_session = True
        if not os.path.exists(self.state_file):
            if self.has_mask_session:
                self.btn_reset.setEnabled(True)
            return
        try:
            with open(self.state_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("engine"):
                idx = self.engine_combo.findData(data["engine"])
                if idx != -1:
                    self.engine_combo.blockSignals(True)
                    self.engine_combo.setCurrentIndex(idx)
                    self.engine_combo.blockSignals(False)
            if data.get("archive"):
                self.file_edit.setText(data["archive"])
            if data.get("words_text"):
                self.words_edit.setPlainText(data["words_text"])
            self.min_words.setValue(data.get("min_words", 1))
            self.max_words.setValue(data.get("max_words", 4))
            self.min_len.setValue(data.get("min_len", 4))
            self.max_len.setValue(data.get("max_len", 25))
            self.use_joined.setChecked(data.get("joined", True))
            self.use_spaced.setChecked(data.get("spaced", True))
            self.use_cap.setChecked(data.get("cap", False))
            self.allow_repeat.setChecked(data.get("repeat", False))
            btn = self.layout_group.button(data.get("layout", 1))
            if btn:
                btn.setChecked(True)

            self.saved_offset = int(data.get("offset", 0))
            self.saved_total = int(data.get("total", 0))
            self.saved_fingerprint = data.get("fingerprint", "")
            if "tab_index" in data:
                self.tabs.setCurrentIndex(int(data["tab_index"]))

            if (self.saved_offset > 0 and self.saved_total > 0) or self.has_mask_session:
                if self.saved_total > 0:
                    self.progress.setMaximum(self.saved_total)
                    self.progress.setValue(self.saved_offset)
                self.btn_reset.setEnabled(True)
                self._set_status("status_paused", done=self.saved_offset, total=self.saved_total)
        except Exception:
            pass

    def build_candidates(self) -> list[str]:
        raw = [line.strip() for line in self.words_edit.toPlainText().splitlines() if line.strip()]
        raw = list(dict.fromkeys(raw))
        if not raw:
            return []

        en_list = list(dict.fromkeys(w.translate(TRANS) for w in raw))
        mode_id = self.layout_group.checkedId()

        groups = []
        if mode_id in (0, 2):
            groups.append(raw)
        if mode_id in (1, 2) and (en_list != raw or mode_id == 1):
            groups.append(en_list)

        seps = []
        if self.use_joined.isChecked():
            seps.append("")
        if self.use_spaced.isChecked():
            seps.append(" ")
        if not seps:
            seps = [""]

        w_min, w_max = self.min_words.value(), self.max_words.value()
        l_min, l_max = self.min_len.value(), self.max_len.value()
        do_cap = self.use_cap.isChecked()
        do_rep = self.allow_repeat.isChecked()

        seen = set()
        cands = []
        for grp in groups:
            for length in range(w_min, w_max + 1):
                gen = itertools.product(grp, repeat=length) if do_rep else itertools.permutations(grp, length)
                for combo in gen:
                    for sep in seps:
                        if length == 1 and sep == " ":
                            continue
                        pwd = sep.join(combo)
                        if l_min <= len(pwd) <= l_max:
                            variants = (pwd, pwd[:1].upper() + pwd[1:]) if do_cap else (pwd,)
                            for v in variants:
                                if v not in seen:
                                    seen.add(v)
                                    cands.append(v)
        return cands

    def start_or_resume(self):
        archive = self.file_edit.text().strip()
        if not os.path.exists(archive):
            QMessageBox.critical(self, self.tr_ui("err_title"), self.tr_ui("err_no_file"))
            return

        is_mask_tab = (self.tabs.currentIndex() == 1)
        selected_engine = self.engine_combo.currentData()
        self._on_engine_changed(force=True)

        if selected_engine == "hashcat" and not (self.hc_bin and self.r2j_bin):
            QMessageBox.critical(self, self.tr_ui("err_title"), self.tr_ui("err_no_hc"))
            return
        if selected_engine == "john" and not (self.john_bin and self.r2j_bin):
            QMessageBox.critical(self, self.tr_ui("err_title"), self.tr_ui("err_no_john"))
            return

        if is_mask_tab:
            if selected_engine == "unrar":
                QMessageBox.warning(self, self.tr_ui("warn_title"), self.tr_ui("err_mask_unrar"))
                return

            mask_pat = build_john_mask(
                self.cb_lower.isChecked(),
                self.cb_upper.isChecked(),
                self.cb_digits.isChecked(),
                self.cb_special.isChecked(),
                self.custom_mask_edit.text(),
            )
            self._set_controls_running(True)
            self.progress.setRange(0, 0)
            self.result_edit.clear()
            self.btn_copy.setEnabled(False)

            if selected_engine == "hashcat":
                self.worker = HashcatWorker(
                    hashcat_bin=self.hc_bin,
                    r2j_bin=self.r2j_bin,
                    archive=archive,
                    work_dir=self.work_dir,
                    mode="mask",
                    mask_pattern=mask_pat,
                    min_len=self.mask_min_len.value(),
                    max_len=self.mask_max_len.value(),
                    resume_session=self.has_mask_session,
                )
                self.worker.progress.connect(self.update_hc_mask_ui)
            else:
                self.worker = JohnWorker(
                    john_bin=self.john_bin,
                    r2j_bin=self.r2j_bin,
                    archive=archive,
                    work_dir=self.work_dir,
                    mode="mask",
                    mask_pattern=mask_pat,
                    min_len=self.mask_min_len.value(),
                    max_len=self.mask_max_len.value(),
                    resume_session=self.has_mask_session,
                )
                self.worker.progress.connect(self.update_mask_ui)

            self.worker.finished.connect(self.finish_ui)
            self.worker.error.connect(self.on_worker_error)
            self.worker.start()
            return

        # Режим словаря и фраз
        cur_fp = self._compute_fingerprint()
        can_use_cache = (
            self.saved_offset > 0
            and self.saved_fingerprint == cur_fp
            and os.path.exists(self.cache_file)
        )

        if can_use_cache:
            self._set_status("status_loading_cache")
            QApplication.processEvents()
            try:
                with open(self.cache_file, "r", encoding="utf-8") as cf:
                    candidates = [line.rstrip("\n") for line in cf]
            except Exception:
                candidates = []
            if not candidates:
                can_use_cache = False

        if not can_use_cache:
            self._set_status("status_gen")
            QApplication.processEvents()
            candidates = self.build_candidates()
            try:
                with open(self.cache_file, "w", encoding="utf-8") as cf:
                    cf.write("\n".join(candidates))
            except Exception:
                pass

        total = len(candidates)
        if total == 0:
            QMessageBox.warning(self, self.tr_ui("warn_title"), self.tr_ui("err_empty"))
            self._set_status("status_ready")
            return

        if self.saved_offset > 0 and self.saved_fingerprint == cur_fp and self.saved_offset < total:
            offset = self.saved_offset
        else:
            offset = 0
            if not can_use_cache:
                self._clear_session_state()

        if offset == 0 and total > 2_000_000:
            reply = QMessageBox.question(
                self, self.tr_ui("many_title"), self.tr_ui("many_msg", total=total),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply != QMessageBox.StandardButton.Yes:
                self._set_status("status_ready")
                return

        self._set_controls_running(True)
        self.progress.setRange(0, total)
        self.progress.setValue(offset)
        self.result_edit.clear()
        self.btn_copy.setEnabled(False)

        if selected_engine == "hashcat":
            self.worker = HashcatWorker(
                hashcat_bin=self.hc_bin,
                r2j_bin=self.r2j_bin,
                archive=archive,
                work_dir=self.work_dir,
                mode="wordlist",
                candidates=candidates,
                start_offset=offset,
            )
        elif selected_engine == "john":
            self.worker = JohnWorker(
                john_bin=self.john_bin,
                r2j_bin=self.r2j_bin,
                archive=archive,
                work_dir=self.work_dir,
                mode="wordlist",
                candidates=candidates,
                start_offset=offset,
            )
        else:
            unrar_bin = get_unrar_binary()
            if not unrar_bin:
                self._set_controls_running(False)
                QMessageBox.critical(self, self.tr_ui("err_title"), self.tr_ui("err_no_unrar"))
                return
            workers_count = max(2, min(os.cpu_count() or 8, 24))
            self.worker = UnrarWorker(
                unrar_bin=unrar_bin,
                archive=archive,
                candidates=candidates,
                start_offset=offset,
                workers=workers_count,
            )

        self.saved_total = total
        self.worker.progress.connect(self.update_ui)
        self.worker.finished.connect(self.finish_ui)
        self.worker.error.connect(self.on_worker_error)
        self.worker.start()

    def update_ui(self, done: int, total: int, speed: int, eta: int, current_pwd: str):
        self.saved_offset = done
        self.saved_total = total
        self.progress.setValue(done)
        pct = done * 100 / max(total, 1)
        self._set_status(
            "status_progress",
            done=done, total=total, pct=pct, speed=speed, eta=format_eta(eta, self.lang), pwd=current_pwd
        )

    def update_mask_ui(self, done: int, total: int, speed: int, eta: int, status_text: str):
        self._set_status("status_mask_prog", speed=speed, pwd=status_text)

    def update_hc_mask_ui(self, done: int, total: int, speed: int, eta: int, status_text: str):
        if total > 0:
            self.progress.setRange(0, total)
            self.progress.setValue(done)
        self._set_status("status_mask_prog", speed=speed, pwd=status_text)

    def pause_search(self):
        self._on_engine_changed(force=True)
        if self.worker and self.worker.isRunning():
            self._set_status("status_pausing")
            self.btn_pause.setEnabled(False)
            self.btn_reset.setEnabled(False)
            self.worker.request_stop("pause")

    def reset_search(self):
        if self.worker and self.worker.isRunning():
            self.btn_pause.setEnabled(False)
            self.btn_reset.setEnabled(False)
            self.worker.request_stop("reset")
        else:
            self._clear_session_state()
            self.progress.setRange(0, 100)
            self.progress.setValue(0)
            self.btn_reset.setEnabled(False)
            self._set_status("status_reset")

    def on_worker_error(self, msg: str):
        self._set_controls_running(False)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        QMessageBox.critical(self, self.tr_ui("err_title"), msg)

    def finish_ui(self, found, mode: str, done_count: int):
        self._set_controls_running(False)
        is_mask = (self.tabs.currentIndex() == 1)
        if is_mask:
            self.progress.setRange(0, 100)
            self.progress.setValue(100 if found else 0)

        if found:
            self._clear_session_state()
            if not is_mask:
                self.progress.setValue(self.progress.maximum())
            self._set_status("status_found")
            self.result_edit.setText(found)
            self.btn_copy.setEnabled(True)
            self.btn_reset.setEnabled(False)
            QMessageBox.information(self, self.tr_ui("found_title"), self.tr_ui("found_msg", pwd=found))
        elif mode == "pause":
            if is_mask:
                self.has_mask_session = True
                self._save_session_state(0, 0)
                self._set_status("status_paused_mask")
            else:
                self.saved_offset = done_count
                self._save_session_state(done_count, self.saved_total)
                self._set_status("status_paused", done=done_count, total=self.saved_total)
            self.btn_reset.setEnabled(True)
            self._refresh_start_button_text()
        elif mode == "reset":
            self._clear_session_state()
            self.progress.setValue(0)
            self.btn_reset.setEnabled(False)
            self._set_status("status_reset")
        else:
            self._clear_session_state()
            self.btn_reset.setEnabled(False)
            self._set_status("status_done")

    def copy_result(self):
        text = self.result_edit.text()
        if text:
            QApplication.clipboard().setText(text)
            self._set_status("status_copied")

    def _set_controls_running(self, running: bool):
        self.btn_start.setEnabled(not running)
        self.btn_browse.setEnabled(not running)
        self.file_edit.setEnabled(not running)
        self.engine_combo.setEnabled(not running)
        self.tabs.setEnabled(not running)
        self.btn_pause.setEnabled(running)
        self.btn_reset.setEnabled(running or self.saved_offset > 0 or self.has_mask_session)

    def closeEvent(self, event):
        self._on_engine_changed(force=True)
        if self.worker and self.worker.isRunning():
            self.worker.request_stop("pause")
            self.worker.wait(1500)
            if self.tabs.currentIndex() == 1:
                self.has_mask_session = True
                self._save_session_state(0, 0)
            elif self.saved_offset > 0 and self.saved_total > 0:
                self._save_session_state(self.saved_offset, self.saved_total)
        event.accept()


if __name__ == "__main__":
    try:
        multiprocessing.freeze_support()
        app = QApplication(sys.argv)
        app.setDesktopFileName("am-rar")
        window = RarRecoveryApp()
        window.show()
        sys.exit(app.exec())
    except Exception as exc:
        import traceback
        err_text = traceback.format_exc()
        if sys.platform.startswith("win"):
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, err_text, "AM-Rar Startup Error", 0x10)
        else:
            sys.stderr.write(err_text + "\n")
        sys.exit(1)
