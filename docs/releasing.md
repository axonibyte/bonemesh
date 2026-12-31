# Releasing

How a BoneMesh release is cut, what it carries, and what still has to be done by
hand to put each port in its language's public registry.

## Cutting a release

1. Bump the version in every port's own manifest: `java/gradle.properties`
   (`prjVersion`), `js/package.json`, `python/pyproject.toml`,
   `rust/Cargo.toml`, `elixir/mix.exs`. `ci/check-go-module.sh` refuses a tree
   where they disagree.
2. Tag the release commit twice: the bare `X.Y.Z` (or `vX.Y.Z`), and
   `go/vX.Y.Z` for the Go module ([go/README.md](../go/README.md)).
3. The bare tag runs `.forgejo/workflows/ci.yml`. Its `java` job builds every
   port's package with `ci/package-impl.sh`, creates the forge release, attaches
   the packages and a `SHA256SUMS`, reads the release back, requires its asset
   list to equal `ci/package-impl.sh --expect` plus `SHA256SUMS`, downloads every
   asset anonymously and compares it byte for byte with what it built, and
   checks the served files against the served `SHA256SUMS`.
4. The `go/` tag runs `.forgejo/workflows/go-tag.yml`, which proves the version
   fetchable with `go mod download`, straight from the forge and through
   `proxy.golang.org`, with the checksum database on (`ci/check-go-tag.sh`).

## What a release carries

`ci/package-impl.sh` is the single source of truth; this table restates it.
Every package is platform-independent: both CI runners are FreeBSD, and a
compiled binary from them would serve almost nobody while looking, in a release
listing, as if it would.

| Port | Release asset | Built by | Use it without a registry |
|---|---|---|---|
| Java | `bonemesh.jar` (shadow jar) | `gradle shadowJar` | put it on the classpath |
| Rust | `bonemesh-X.Y.Z.crate` | `cargo package` | extract it (`tar -xzf`) and add a `path` dependency |
| JavaScript | `bonemesh-X.Y.Z.tgz` | `npm pack` | `npm install ./bonemesh-X.Y.Z.tgz`, then `import { Node } from 'bonemesh/src/node.js'` |
| Python | `bonemesh-X.Y.Z-py3-none-any.whl`, `bonemesh-X.Y.Z.tar.gz` | `uv build` | `pip install bonemesh-X.Y.Z-py3-none-any.whl`; the sdist is for packagers |
| PHP | `bonemesh-php-X.Y.Z.zip` | zip of the tracked `php/` tree | unzip, then `require 'bonemesh-php-X.Y.Z/src/autoload.php'` (needs ext-sockets, ext-sodium, ext-openssl) |
| Elixir | `bonemesh-elixir-X.Y.Z.tar.gz` | tar of the tracked `elixir/` tree | extract, then `{:bonemesh, path: "bonemesh-elixir-X.Y.Z"}` |
| Go | no file | the `go/vX.Y.Z` tag | `go get forge.axonibyte.com/axonibyte/bonemesh/go/v3@vX.Y.Z` |

Every package except the jar carries the repository's `LICENSE`. To build one by
hand: `sh ci/package-impl.sh <port> <outdir>`.

## Publishing to the registries: not done yet

No port is published to its language's registry. Each needs an account the
owner holds, and most need metadata only the owner should decide (the published
name, the license expression, the maintainers). None of the commands below is
run by CI, and none should be until that is settled. Go needs nothing: the
module proxy and checksum database already serve every `go/v*` tag.

**Java, Maven Central.** Needs a Sonatype Central Portal account with the
`com.axonibyte` namespace verified, a GPG signing key, and Gradle configuration
that does not exist yet: the `maven-publish` and `signing` plugins, and a POM
naming the license, developers and SCM URL. Central requires the sources and
javadoc jars beside the main one, which `withSourcesJar()` and
`withJavadocJar()` already produce. Once configured:
`./gradlew publish`, then release the uploaded deployment in the Central Portal
(or apply a Central Portal plugin that does both).

**Rust, crates.io.** Needs a crates.io account and an API token
(`cargo login`). `Cargo.toml` already names `repository` and `license-file`;
crates.io also accepts a `license` SPDX expression instead. The crate name
`bonemesh` must be free or owned. Then, from `rust/`:
`cargo publish`. Unlike the release build, this verifies the crate by compiling
it against crates.io, so it needs network access.

**JavaScript, npm.** Needs an npm account (`npm login`). `js/package.json` has
`"private": true`, which makes `npm publish` refuse by design; remove it, and
add `license` and `repository` fields. The name `bonemesh` must be free or
owned. Then: `npm publish bonemesh-X.Y.Z.tgz` (the release asset), or
`npm publish` from `js/`.

**Python, PyPI.** Needs a PyPI account and an API token (or a trusted
publisher). `python/pyproject.toml` should gain `license` and project URLs.
The name `bonemesh` must be free or owned. Then, with the two release assets
in a directory: `uv publish bonemesh-X.Y.Z-py3-none-any.whl bonemesh-X.Y.Z.tar.gz`
(token through `UV_PUBLISH_TOKEN`).

**PHP, Packagist.** `php/composer.json` declares the package
(`axonibyte/bonemesh`, PSR-4 autoload, and the `sodium`, `openssl` and
`sockets` extensions it requires); a `license` field is still to add. Packagist
reads a package from the root of a git repository and its versions from that
repository's tags, so it also needs a read-only split repository holding the
`php/` subtree at its root, tagged `vX.Y.Z` (for example with
`git subtree split --prefix php`). Then submit that repository's URL once at
packagist.org, with a Packagist account; later tags are picked up by its
webhook.

**Elixir, Hex.** Needs a hex.pm account (`mix hex.user auth`), the Hex archive
(`mix local.hex`, which downloads it), and a `package` stanza in
`elixir/mix.exs` with at least `description`, `licenses` and `links`. Then, from
`elixir/`: `mix hex.build` to check the tarball, and `mix hex.publish`. The
release then carries the source tarball above and Hex carries its own.
