#!/bin/sh
set -eu

OUT_DIR="${1:-_site}"

# G-07: Reject empty, option-like (-*), parent-traversal (..), symlink, or
# regular-file output paths BEFORE touching the filesystem.
case "$OUT_DIR" in
  ""|-*|"/"|"."|".."|"./"|"../")
    echo "site/build.sh error: refusing unsafe output directory: $OUT_DIR" >&2
    exit 1
    ;;
esac
case "/$OUT_DIR/" in
  */../*)
    echo "site/build.sh error: refusing parent-traversal (..) in output directory: $OUT_DIR" >&2
    exit 1
    ;;
esac

# Strip trailing slashes (preserving "/" which was already rejected above).
TRIMMED_OUT="$OUT_DIR"
while [ "${TRIMMED_OUT%/}" != "$TRIMMED_OUT" ]; do
  TRIMMED_OUT="${TRIMMED_OUT%/}"
done
if [ -z "$TRIMMED_OUT" ]; then
  echo "site/build.sh error: refusing unsafe output directory: $OUT_DIR" >&2
  exit 1
fi

if [ -L "$TRIMMED_OUT" ]; then
  echo "site/build.sh error: refusing symlink output path: $OUT_DIR" >&2
  exit 1
fi
if [ -e "$TRIMMED_OUT" ] && [ ! -d "$TRIMMED_OUT" ]; then
  echo "site/build.sh error: refusing non-directory output path: $OUT_DIR" >&2
  exit 1
fi

REPO_ROOT="$(pwd -P)"
CANON_HOME=""
if [ -n "${HOME:-}" ] && [ -d "$HOME" ]; then
  CANON_HOME="$(cd -- "$HOME" && pwd -P)"
fi

resolve_canonical_path() {
  target="$1"
  if [ -d "$target" ]; then
    (cd -- "$target" && pwd -P)
    return 0
  fi
  cur="$target"
  suffix=""
  while [ ! -d "$cur" ]; do
    base="$(basename -- "$cur")"
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ]; then
      break
    fi
    if [ "$base" != "." ] && [ -n "$base" ]; then
      if [ -n "$suffix" ]; then
        suffix="$base/$suffix"
      else
        suffix="$base"
      fi
    fi
    cur="$parent"
  done
  if [ -d "$cur" ]; then
    canon_parent="$(cd -- "$cur" && pwd -P)"
    if [ "$canon_parent" = "/" ]; then
      printf '/%s\n' "$suffix"
    elif [ -n "$suffix" ]; then
      printf '%s/%s\n' "$canon_parent" "$suffix"
    else
      printf '%s\n' "$canon_parent"
    fi
  else
    printf '%s\n' "$target"
  fi
}

RESOLVED_OUT="$(resolve_canonical_path "$TRIMMED_OUT")"

# Refuse protected system/home/repo paths AND any path inside the repository tree
# other than the dedicated $REPO_ROOT/_site build directory (closes absolute-path,
# symlink-ancestor, trailing-slash $HOME, and relative-traversal bypasses).
if [ "$RESOLVED_OUT" = "/" ] || [ "$RESOLVED_OUT" = "$REPO_ROOT" ] || [ -n "$CANON_HOME" -a "$RESOLVED_OUT" = "$CANON_HOME" ]; then
  echo "site/build.sh error: refusing to overwrite protected directory: $RESOLVED_OUT" >&2
  exit 1
fi
case "$RESOLVED_OUT" in
  "$REPO_ROOT"/*)
    if [ "$RESOLVED_OUT" != "$REPO_ROOT/_site" ]; then
      echo "site/build.sh error: refusing output path inside repository source tree: $RESOLVED_OUT (only _site or an external path is allowed)" >&2
      exit 1
    fi
    ;;
esac

# Marker guard: never rm -rf a pre-existing non-empty directory unless it was
# produced by site/build.sh (regular non-symlink .crolendar-site-build marker),
# preventing accidental deletion of user directories such as $HOME/.ssh.
if [ -d "$RESOLVED_OUT" ] && { [ -L "$RESOLVED_OUT/.crolendar-site-build" ] || [ ! -f "$RESOLVED_OUT/.crolendar-site-build" ]; }; then
  if [ -n "$(ls -A -- "$RESOLVED_OUT")" ]; then
    echo "site/build.sh error: refusing to overwrite non-empty directory without regular .crolendar-site-build marker: $RESOLVED_OUT" >&2
    exit 1
  fi
fi

RESOLVED_PARENT="$(dirname -- "$RESOLVED_OUT")"
mkdir -p -- "$RESOLVED_PARENT"
STAGE_DIR="$(mktemp -d "$RESOLVED_PARENT/.crolendar-site-stage.XXXXXX")"
trap 'rm -rf -- "$STAGE_DIR"' EXIT

mkdir -p "$STAGE_DIR/assets/fonts" "$STAGE_DIR/docs" "$STAGE_DIR/download" "$STAGE_DIR/styles" "$STAGE_DIR/scripts"

cp site/index.html "$STAGE_DIR/index.html"
cp site/404.html "$STAGE_DIR/404.html"
cp site/CNAME "$STAGE_DIR/CNAME"
cp site/favicon.ico "$STAGE_DIR/favicon.ico"
cp site/robots.txt "$STAGE_DIR/robots.txt"
LASTMOD="$(git log -1 --format=%cs -- site/ 2>/dev/null || true)"
if [ -z "$LASTMOD" ]; then
  LASTMOD="$(date -u +%Y-%m-%d)"
fi
sed "s|<lastmod>[^<]*</lastmod>|<lastmod>${LASTMOD}</lastmod>|g" site/sitemap.xml > "$STAGE_DIR/sitemap.xml"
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
touch "$STAGE_DIR/.crolendar-site-build"

rm -rf -- "$RESOLVED_OUT"
mv -- "$STAGE_DIR" "$RESOLVED_OUT"
trap - EXIT
