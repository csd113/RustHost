# rusthost-package

What RustHost packages are made of: the container, manifests, the schema subset, checksums and signatures. RustHost uses this crate to check packages, and authors use its tool, `rusthost-pack`, to make them. A RustHost server never signs anything and never sees a private key.

## rusthost-pack

```sh
cargo install --locked --git https://github.com/csd113/RustHost --rev <commit> \
    rusthost-package --features pack
```

It packages compiled plugins. Build one native package per platform or one [portable component package](../../docs/rhp-agent-guide.md) with `--target wasm32-wasip2` for all compatible hosts. Keep a single delivery model per plugin version in a catalogue. Application packages (`.rha`) are built with `rusthost-engine package build` instead; `inspect` and `sign` take both kinds.

```sh
rusthost-pack plugin --manifest plugin.toml --binary target/release/thing \
    --target x86_64-unknown-linux-gnu --out dist
rusthost-pack inspect dist/thing-0.1.0-x86_64-unknown-linux-gnu.rhp
```

`README.md`, `LICENSE`, `schemas/`, `licenses/`, `share/` and `bin/` beside the manifest go into the package; other files, such as source code, do not. The same input always gives the same package digest. Every problem is reported at once, by the same checks that an installation makes.

Keep ordinary files and directories in the source tree. The writer rejects linked files and directories, hard links and special entries. The separately named `--binary` may be a hard-linked Cargo build output. Build and sign use private staging on the destination filesystem and verify the result before replacing the output. Use a directory that only trusted users can change.

### Signing

Signatures use [minisign](https://jedisct1.github.io/minisign/) Ed25519 keys. Create one with `minisign -G -s publisher.key -p publisher.pub` and keep the private half off servers and out of repositories.

```sh
rusthost-pack sign dist/thing-0.1.0-x86_64-unknown-linux-gnu.rhp --key publisher.key
```

The tool asks for the password of an encrypted key, or reads it from `RUSTHOST_PACK_PASSWORD`. Unsigned packages can be installed too, after a warning.

### Publishing a catalogue

A custom catalogue lets operators install and update by name. Put the signed packages into one folder with a `catalogue.toml`:

```toml
url = "https://github.com/you/your-plugins/releases/download/<id>-<version>/<file>"

[publisher]
name = "Your name"

[notes]
"thing 0.1.0" = "First release."
```

```sh
rusthost-pack catalogue dist --serial 1 --key publisher.key
```

Raise the serial with every publication; RustHost refuses an older one. For `source add you/your-plugins`, commit `catalogue.json` and `catalogue.json.minisig` to the folder `catalogue/` on the default branch. Any other `https://` address ending in `.json` works as well. Give operators the public key in a second place, so that they can compare it.

Use regular files in the catalogue folder. The publisher checks each signature and hashes the same open package. It stages both outputs and replaces the catalogue last. If interrupted, regenerate and check the pair before publishing it.

Every package in a custom catalogue must be signed with the key of the catalogue. After a change of keys, sign the older packages again or leave them out. Operators see both keys and accept the new one with `source change-key`; until then they get no updates, so announce the change where they can compare the key.

## As a library

Manifests, IDs, units and schemas are always available. The feature `container` adds reading and checking packages and catalogues, and building unsigned application packages. `pack` adds building plugin packages, and signing.
