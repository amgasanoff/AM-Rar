#!/bin/bash
set -e

APP_NAME="am-rar"
VERSION="1.0.4"
ARCH="all"
PKG_DIR="/tmp/${APP_NAME}_${VERSION}_${ARCH}"
OUT_DEB="$(pwd)/${APP_NAME}_${VERSION}_${ARCH}.deb"

echo "=== Подготовка структуры пакета ==="
rm -rf "$PKG_DIR"
mkdir -p "$PKG_DIR/DEBIAN"
mkdir -p "$PKG_DIR/usr/bin"
mkdir -p "$PKG_DIR/usr/share/$APP_NAME"
mkdir -p "$PKG_DIR/usr/share/applications"
mkdir -p "$PKG_DIR/usr/share/icons/hicolor/scalable/apps"

# 1. Копируем основной скрипт и иконку
cp am_rar.py engine_paths.py john_engine.py hashcat_engine.py "$PKG_DIR/usr/share/$APP_NAME/"
chmod 755 "$PKG_DIR/usr/share/$APP_NAME/am_rar.py"

if [ -f "am-rar.svg" ]; then
    cp am-rar.svg "$PKG_DIR/usr/share/$APP_NAME/am-rar.svg"
    cp am-rar.svg "$PKG_DIR/usr/share/icons/hicolor/scalable/apps/am-rar.svg"
fi

# 2. Создаём запускаемый скрипт-обёртку в /usr/bin/am-rar
cat << 'WRAPPER' > "$PKG_DIR/usr/bin/am-rar"
#!/bin/bash
exec python3 /usr/share/am-rar/am_rar.py "$@"
WRAPPER
chmod 755 "$PKG_DIR/usr/bin/am-rar"

# 3. Создаём .desktop файл для меню приложений
cat << 'DESKTOP' > "$PKG_DIR/usr/share/applications/am-rar.desktop"
[Desktop Entry]
Version=1.0
Type=Application
Name=AM-Rar
Comment=Многопоточное восстановление паролей RAR
Exec=am-rar
Icon=am-rar
Terminal=false
Categories=Utility;Archiving;Qt;
StartupWMClass=am_rar.py
DESKTOP

# 4. Файл метаданных DEBIAN/control
cat << CONTROL > "$PKG_DIR/DEBIAN/control"
Package: $APP_NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Depends: python3, python3-pyqt6, unrar
Maintainer: Albert <albert@local>
Description: Multi-threaded RAR password recovery utility (PyQt6)
 A GUI tool for recovering lost RAR passwords using wordlists,
 combinations, and keyboard layout translation.
CONTROL

# 5. Сборка .deb пакета
dpkg-deb --build "$PKG_DIR" "$OUT_DEB"
rm -rf "$PKG_DIR"

echo "=== Готово! Пакет собран: $OUT_DEB ==="
