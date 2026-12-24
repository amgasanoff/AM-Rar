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
    Если найдено несколько копий одного файла, приоритет — той, рядом с которой
    лежат cygwin*.dll (иначе Cython-собранные .exe не запустятся).
    """
    lowered = [n.lower() for n in names]
    all_matches: list[list[str]] = [[] for _ in names]

    def _walk(root: str, depth: int):
        if depth > max_depth:
            return
        try:
            entries = os.scandir(root)
        except OSError:
            return
        with entries:
            for entry in entries:
                try:
                    if entry.is_file(follow_symlinks=False):
                        low = entry.name.lower()
                        if low in lowered:
                            all_matches[lowered.index(low)].append(entry.path)
                    elif entry.is_dir(follow_symlinks=False) and depth < max_depth:
                        _walk(entry.path, depth + 1)
                except OSError:
                    continue

    for root in app_roots():
        _walk(root, 1)

    def _pick(matches: list[str]) -> str | None:
        if not matches:
            return None
        if len(matches) == 1:
            return matches[0]
        # при нескольких копиях выбираем ту, где рядом есть cygwin1.dll
        for p in matches:
            d = os.path.dirname(p)
            try:
                if any(f.lower().startswith("cygwin") for f in os.listdir(d)):
                    return p
            except OSError:
                pass
        return matches[0]

    return [_pick(m) for m in all_matches]