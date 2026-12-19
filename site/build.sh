#!/bin/sh
set -eu

OUT_DIR="${1:-_site}"

# G-07: Refuse unsafe or repository-source output paths before touching the filesystem.
case "$OUT_DIR" in
  ""|"/"|"."|".."|"./"|"../"|site|site/*|docs|docs/*|cmd|cmd/*|internal|internal/*|skills|skills/*|.git|.git/*|.github|.github/*)
    echo "site/build.sh error: refusing unsafe output directory: $OUT_DIR" >&2
    exit 1
    ;;
esac

REPO_ROOT="$(pwd -P)"
RESOLVED_PARENT="$(dirname "$OUT_DIR")"
if [ -d "$OUT_DIR" ]; then
  RESOLVED_OUT="$(cd "$OUT_DIR" && pwd -P)"
  if [ "$RESOLVED_OUT" = "/" ] || [ "$RESOLVED_OUT" = "$REPO_ROOT" ] || [ "$RESOLVED_OUT" = "$HOME" ]; then
    echo "site/build.sh error: refusing to overwrite protected directory: $RESOLVED_OUT" >&2
    exit 1
  fi
fi

mkdir -p "$RESOLVED_PARENT"
STAGE_DIR="$(mktemp -d "$RESOLVED_PARENT/.crolendar-site-stage.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

mkdir -p "$STAGE_DIR/assets/fonts" "$STAGE_DIR/docs" "$STAGE_DIR/download" "$STAGE_DIR/styles" "$STAGE_DIR/scripts"

cp site/index.html "$STAGE_DIR/index.html"
cp site/404.html "$STAGE_DIR/404.html"
cp site/CNAME "$STAGE_DIR/CNAME"
cp site/favicon.ico "$STAGE_DIR/favicon.ico"
cp site/robots.txt "$STAGE_DIR/robots.txt"
cp site/sitemap.xml "$STAGE_DIR/sitemap.xml"
cp site/docs/index.html "$STAGE_DIR/docs/index.html"
cp site/download/index.html "$STAGE_DIR/download/index.html"
cp site/styles/tokens.css "$STAGE_DIR/styles/tokens.css"
cp site/styles/site.css "$STAGE_DIR/styles/site.css"
cp site/scripts/site.js "$STAGE_DIR/scripts/site.js"
cp site/assets/favicon-32.png "$STAGE_DIR/assets/favicon-32.png"
cp site/assets/apple-touch-icon.png "$STAGE_DIR/assets/apple-touch-icon.png"
cp site/assets/logo-96.png "$STAGE_DIR/assets/logo-96.png"
cp site/assets/logo-128.png "$STAGE_DIR/assets/logo-128.png"
cp site/assets/logo-white-96.png "$STAGE_DIR/assets/logo-white-96.png"
cp site/assets/axl-logo.png "$STAGE_DIR/assets/axl-logo.png"
cp site/assets/og-card.png "$STAGE_DIR/assets/og-card.png"
cp site/assets/fonts/inter-latin.woff2 "$STAGE_DIR/assets/fonts/inter-latin.woff2"
cp site/assets/dl-emblem-main.webp "$STAGE_DIR/assets/dl-emblem-main.webp"
cp site/assets/dl-emblem-core.webp "$STAGE_DIR/assets/dl-emblem-core.webp"
cp site/assets/dl-emblem-inbox.webp "$STAGE_DIR/assets/dl-emblem-inbox.webp"
cp site/assets/crolendar-agenda-poster.png "$STAGE_DIR/assets/crolendar-agenda-poster.png"
cp site/assets/crolendar-views-poster.png "$STAGE_DIR/assets/crolendar-views-poster.png"
cp site/assets/crolendar-inbox-poster.png "$STAGE_DIR/assets/crolendar-inbox-poster.png"
cp site/assets/crolendar-wallpaper-bp.webp "$STAGE_DIR/assets/crolendar-wallpaper-bp.webp"
cp site/assets/crolendar-colors.webp "$STAGE_DIR/assets/crolendar-colors.webp"
cp site/assets/crolendar-wallpaper-2.webp "$STAGE_DIR/assets/crolendar-wallpaper-2.webp"
cp site/assets/distro-fedora.svg "$STAGE_DIR/assets/distro-fedora.svg"
cp site/assets/distro-debian.svg "$STAGE_DIR/assets/distro-debian.svg"
cp site/assets/distro-arch.svg "$STAGE_DIR/assets/distro-arch.svg"
cp site/assets/distro-alpine.svg "$STAGE_DIR/assets/distro-alpine.svg"
cp site/assets/distro-linux.svg "$STAGE_DIR/assets/distro-linux.svg"

# Bundle tracked repository assets and machine-readable sources without duplication in Git
cp docs/assets/crolendar-agenda.gif "$STAGE_DIR/assets/crolendar-agenda.gif"
cp docs/assets/crolendar-views.gif "$STAGE_DIR/assets/crolendar-views.gif"
cp docs/assets/crolendar-inbox.gif "$STAGE_DIR/assets/crolendar-inbox.gif"
cp internal/assets/crolendar.png "$STAGE_DIR/assets/crolendar.png"
cp llms.txt "$STAGE_DIR/llms.txt"
cp skills/crolendar/SKILL.md "$STAGE_DIR/SKILL.md"
touch "$STAGE_DIR/.nojekyll"

rm -rf "$OUT_DIR"
mv "$STAGE_DIR" "$OUT_DIR"
trap - EXIT
