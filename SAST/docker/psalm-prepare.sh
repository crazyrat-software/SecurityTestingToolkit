#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Builds a scratch copy of the repository with its Composer dependencies
# installed, so Psalm can see the framework (Laravel, Symfony...) and know which
# calls take user input and which are dangerous. Runs only when SK_PSALM_INSTALL=1,
# in its own container (network on) apart from the Psalm one (network off).
#
#   /src                          the repository, read-only: never written
#   /out/.psalm-src               the copy, written here and deleted after the scan
#   /composer-auth.json           optional, SK_PSALM_COMPOSER_AUTH, read-only
#
# Dependencies are installed with scripts and plugins off: nothing from a package
# is executed, only downloaded. A package that cannot be fetched (a paid or private
# one, with no credentials) is turned into an empty placeholder in the copy's lock file
# and the rest are installed; Psalm then treats that package's classes as unknown.
#
# Exit: 0 ready (the copy has vendor/), 78 nothing to install (no composer.json),
#       1 the install failed (the caller scans the repository as it is).
work=/out/.psalm-src
log=/out/.psalm-composer.log
trap 'rm -f "$log.try"' EXIT
export COMPOSER_HOME=/tmp/composer COMPOSER_CACHE_DIR=/tmp/composer/cache
export COMPOSER_NO_INTERACTION=1 COMPOSER_ALLOW_SUPERUSER=1

[ -f /src/composer.json ] || { echo "no composer.json in the repository"; exit 78; }

rm -rf "$work"; mkdir -p "$work" "$COMPOSER_HOME" || exit 1
# Everything but .git, node_modules and any vendor/ the repository has.
tar -C /src --exclude=./.git --exclude=./node_modules --exclude=./vendor -cf - . \
  | tar -C "$work" -xf - || { echo "could not copy the repository"; exit 1; }
[ -f /composer-auth.json ] && cp /composer-auth.json "$COMPOSER_HOME/auth.json"

cd "$work" || exit 1
: > "$log"
n=0
while [ "$n" -lt 8 ]; do
  n=$((n + 1))
  if composer install --no-scripts --no-plugins --no-progress --ignore-platform-reqs \
       --prefer-dist >"$log.try" 2>&1 && [ -f vendor/autoload.php ]; then
    cat "$log.try" >>"$log"
    echo "dependencies installed ($(ls vendor | wc -l) vendor directories)"
    exit 0
  fi
  cat "$log.try" >>"$log"
  pkg=$(sed -n 's/.*Failed to download \([^ ]*\) from .*/\1/p' "$log.try" | tail -1)
  [ -n "$pkg" ] || break
  echo "skipping $pkg: it could not be downloaded (add credentials with SK_PSALM_COMPOSER_AUTH)"
  # Turn its lock entry into a metapackage, which installs nothing but keeps the
  # lock consistent for the packages that require it. composer.json is untouched.
  php -r '
    $p = $argv[1];
    $d = json_decode(file_get_contents("composer.lock"), true);
    foreach (["packages", "packages-dev"] as $k) {
      foreach ($d[$k] ?? [] as $i => $x) {
        if (($x["name"] ?? "") !== $p) continue;
        $d[$k][$i] = array_intersect_key($x, array_flip(["name", "version", "require"])) + ["type" => "metapackage"];
      }
    }
    file_put_contents("composer.lock", json_encode($d, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));' "$pkg"
done
echo "composer install failed; last lines of $log:"
tail -5 "$log"
exit 1
