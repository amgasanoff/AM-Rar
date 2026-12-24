"""Поиск бинарных файлов движков в «портативных» папках рядом с программой.

Пользователь может положить рядом с AM-Rar.exe распакованные папки John the Ripper
и Hashcat (с любыми именами) — программа найдёт внутри нужные исполняемые файлы
(john.exe / rar2john.exe / hashcat.exe) рекурсивно, на глубину до max_depth уровней.
Регистр имени папки и имени файла игнорируется.
"""

import os
import sys

IS_WINDOWS = sys.platform.startswith("win")


def app_roots() -> list[str]:
    """Каталоги, где может лежать программа: папка .exe (или скрипта) и _MEIPASS."""
    roots: list[str] = []
    if getattr(sys, "frozen", False):
        roots.append(os.path.dirname(os.path.abspath(sys.executable)))
    else:
        roots.append(os.path.dirname(os.path.abspath(__file__)))
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(meipass)
    seen: set[str] = set()
    out: list[str] = []
    for r in roots:
        if r and r not in seen:
            seen.add(r)
            out.append(r)
    return out


def find_portable_bins(names: tuple[str, ...], max_depth: int = 4) -> list[str | None]:
    """Ищет файлы с именами из `names` в подпапках рядом с программой.

    Возвращает список путей (по одному на каждое имя, в том же порядке;
    None — если не найдено). Имена файлов ищутся без учёта регистра.
    """
    lowered = [n.lower() for n in names]
    found: list[str | None] = [None] * len(names)
    remaining = set(range(len(names)))

    def _walk(root: str, depth: int):
        if depth > max_depth or not remaining:
            return
        try:
            entries = os.scandir(root)
        except OSError:
            return
        with entries:
            for entry in entries:
                if not remaining:
                    return
                try:
                    if entry.is_file(follow_symlinks=False):
                        idx = lowered.index(entry.name.lower()) if entry.name.lower() in lowered else -1
                        if idx >= 0 and found[idx] is None:
                            found[idx] = entry.path
                            remaining.discard(idx)
                    elif entry.is_dir(follow_symlinks=False) and depth < max_depth:
                        _walk(entry.path, depth + 1)
                except OSError:
                    continue

    for root in app_roots():
        _walk(root, 1)
    return found