#!/bin/sh
set -eu
package_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
host_dir=$(mktemp -d)
trap 'rm -rf -- "$host_dir"' EXIT
cd "$host_dir"
php -r '
$root = $argv[1];
$manifest = json_decode(file_get_contents($root."/composer.json"), true, flags: JSON_THROW_ON_ERROR);
$repositories = [];
foreach (["identity", "platform-foundation", "platform-hook-contracts", "platform-contracts"] as $name) {
    $repositories[] = [
        "type" => "path",
        "url" => $name === "identity" ? $root : $argv[2]."/".$name,
        "options" => ["versions" => ["vnrlabs/".$name => "1.x-dev"]],
    ];
}
$withSanctum = getenv("IDENTITY_TEST_SANCTUM") === "1";
$requirements = ["laravel/framework" => "^13.0", "vnrlabs/identity" => "^1.0"];
if ($withSanctum) {
    $requirements["laravel/sanctum"] = "^4.3";
}
echo json_encode([
    "name" => "example/identity-host",
    "repositories" => $repositories,
    "require" => $requirements,
    "require-dev" => $manifest["require-dev"],
    "minimum-stability" => "dev",
    "prefer-stable" => true,
], JSON_THROW_ON_ERROR);
' "$package_dir" "${BEEHIVE_TEST_DEPENDENCIES:?Run composer --working-dir=tests/ci test or point BEEHIVE_TEST_DEPENDENCIES to staged checkouts}" > composer.json
composer install --no-interaction --no-progress
mkdir -p bootstrap/cache config
if [ "${IDENTITY_TEST_SANCTUM:-0}" = 0 ]; then
    set -- --exclude-group sanctum
else
    set --
fi
vendor/bin/phpunit "$@" --fail-on-risky --bootstrap vendor/autoload.php "$package_dir/tests"
