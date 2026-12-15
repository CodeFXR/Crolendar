#!/bin/sh
set -eu

OUT_DIR="${1:-_site}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/assets" "$OUT_DIR/docs" "$OUT_DIR/styles" "$OUT_DIR/scripts"

cp site/index.html "$OUT_DIR/index.html"
cp site/404.html "$OUT_DIR/404.html"
cp site/CNAME "$OUT_DIR/CNAME"
cp site/favicon.ico "$OUT_DIR/favicon.ico"
cp site/robots.txt "$OUT_DIR/robots.txt"
cp site/sitemap.xml "$OUT_DIR/sitemap.xml"
cp site/docs/index.html "$OUT_DIR/docs/index.html"
cp site/styles/tokens.css "$OUT_DIR/styles/tokens.css"
cp site/styles/site.css "$OUT_DIR/styles/site.css"
cp site/scripts/site.js "$OUT_DIR/scripts/site.js"
cp site/assets/favicon-32.png "$OUT_DIR/assets/favicon-32.png"
cp site/assets/apple-touch-icon.png "$OUT_DIR/assets/apple-touch-icon.png"
cp site/assets/logo-96.png "$OUT_DIR/assets/logo-96.png"
cp site/assets/logo-128.png "$OUT_DIR/assets/logo-128.png"
cp site/assets/logo-white-96.png "$OUT_DIR/assets/logo-white-96.png"
cp site/assets/axl-logo.png "$OUT_DIR/assets/axl-logo.png"
cp site/assets/crolendar-agenda-poster.png "$OUT_DIR/assets/crolendar-agenda-poster.png"
cp site/assets/crolendar-views-poster.png "$OUT_DIR/assets/crolendar-views-poster.png"
cp site/assets/crolendar-inbox-poster.png "$OUT_DIR/assets/crolendar-inbox-poster.png"
cp site/assets/crolendar-wallpaper-bp.webp "$OUT_DIR/assets/crolendar-wallpaper-bp.webp"
cp site/assets/crolendar-colors.webp "$OUT_DIR/assets/crolendar-colors.webp"

# Bundle tracked repository assets and machine-readable sources without duplication in Git
cp docs/assets/crolendar-agenda.gif "$OUT_DIR/assets/crolendar-agenda.gif"
cp docs/assets/crolendar-views.gif "$OUT_DIR/assets/crolendar-views.gif"
cp docs/assets/crolendar-inbox.gif "$OUT_DIR/assets/crolendar-inbox.gif"
cp internal/assets/crolendar.png "$OUT_DIR/assets/crolendar.png"
cp llms.txt "$OUT_DIR/llms.txt"
cp skills/crolendar/SKILL.md "$OUT_DIR/SKILL.md"
touch "$OUT_DIR/.nojekyll"
