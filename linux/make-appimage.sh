#!/bin/sh
# AppImage de RCSTalk : l'exécutable et ses métadonnées de bureau, les bibliothèques
# à la machine (WebKitGTK 4.1 et GTK 3 doivent être installés, voir le README).
#
# Depuis la racine du dépôt, avec appimagetool sur le PATH (ou APPIMAGETOOL=chemin) :
#   cargo build --release && linux/make-appimage.sh
# sorties : dist/rcstalk-<version>-x86_64.AppImage
set -eu

version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml)
if [ -z "$version" ]; then
    echo "version introuvable dans Cargo.toml" >&2
    exit 1
fi

tool=${APPIMAGETOOL:-appimagetool}
if ! command -v "$tool" >/dev/null 2>&1; then
    echo "appimagetool introuvable : https://github.com/AppImage/appimagetool/releases (ou APPIMAGETOOL=chemin)" >&2
    exit 1
fi
if [ ! -f target/release/rcstalk ]; then
    echo "target/release/rcstalk absent : cargo build --release d'abord" >&2
    exit 1
fi

name="rcstalk-$version-x86_64.AppImage"
appdir=target/appdir

rm -rf "$appdir"
mkdir -p "$appdir/usr/bin" \
         "$appdir/usr/share/applications" \
         "$appdir/usr/share/icons/hicolor/scalable/apps" \
         "$appdir/usr/share/metainfo"

cp target/release/rcstalk "$appdir/usr/bin/rcstalk"
cp linux/rcstalk.desktop "$appdir/rcstalk.desktop"
cp linux/rcstalk.desktop "$appdir/usr/share/applications/rcstalk.desktop"
# Icône : le PNG du haut niveau sert de .DirIcon (appimagetool n'accepte que PNG/XPM) ;
# recréer linux/rcstalk.png si ui/icons/app.svg change (rsvg-convert -w 256 -h 256).
cp linux/rcstalk.png "$appdir/rcstalk.png"
mkdir -p "$appdir/usr/share/icons/hicolor/256x256/apps"
cp linux/rcstalk.png "$appdir/usr/share/icons/hicolor/256x256/apps/rcstalk.png"
cp ui/icons/app.svg "$appdir/usr/share/icons/hicolor/scalable/apps/rcstalk.svg"
cp linux/io.github.guilamu.rcstalk.appdata.xml "$appdir/usr/share/metainfo/io.github.guilamu.rcstalk.appdata.xml"

cat >"$appdir/AppRun" <<'EOF'
#!/usr/bin/env sh
exec "$APPDIR/usr/bin/rcstalk" "$@"
EOF
chmod +x "$appdir/AppRun"

mkdir -p dist
"$tool" "$appdir" "dist/$name"
echo "dist/$name"