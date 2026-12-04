# AUR packaging

Both packages are on the AUR since 0.5.0:

| Package | Recipe | What it does |
|---------|--------|--------------|
| [`raven-nest-mcp`](https://aur.archlinux.org/packages/raven-nest-mcp) | `packaging/aur/PKGBUILD` | builds the server from the tag's source archive |
| [`raven-nest-mcp-bin`](https://aur.archlinux.org/packages/raven-nest-mcp-bin) | `packaging/aur-bin/PKGBUILD` | unpacks the prebuilt binary from the GitHub release |

They install the same files and conflict with each other. The server needs
only `glibc` and `libgcc`; every scanner it drives is an `optdepends`
(install only what you use - many are in BlackArch/AUR).

The recipes in this repository are the source. The AUR repositories are
copies, pushed by hand after a release.

## Updating for a new release

Both recipes can only be updated after the tag is pushed and its release
workflow has finished, because the checksums come from files that exist only
then.

1. In each `PKGBUILD`, bump `pkgver` and reset `pkgrel=1`.
2. Refresh `sha256sums` with `updpkgsums`. The source package takes the tag's
   source archive, the `-bin` package takes the release tarball. The second
   checksum is also in the `.sha256` file next to the tarball.
3. Regenerate each `.SRCINFO` with `makepkg --printsrcinfo > .SRCINFO`. Never
   edit it by hand, AUR helpers read versions from it.

## Test before publishing

Run this in a copy of the folder, so no build output lands in the repository:

```sh
makepkg -f                              # the source package compiles the whole server
namcap PKGBUILD raven-nest-mcp*.pkg.tar.zst   # lint the recipe and the built package
```

namcap reports `ld-linux-x86-64.so.2` as an unused shared library for both
packages. That is the program loader and the warning can be ignored.

## Publish to the AUR

Needs the maintainer's AUR account and its SSH key. Once per package:

```sh
git clone ssh://aur@aur.archlinux.org/raven-nest-mcp.git
cp PKGBUILD .SRCINFO raven-nest-mcp/
cd raven-nest-mcp && git add PKGBUILD .SRCINFO && git commit && git push
```

The same goes for `raven-nest-mcp-bin` with the files from
`packaging/aur-bin`. The AUR only accepts the branch `master`.
