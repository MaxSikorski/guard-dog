# The regtest lab

A throwaway copy of a small Bitcoin and Nostr setup, for testing Guard Dog against real software without touching anyone's real node or money. It runs on **regtest only**: a private test chain where coins are made on demand and are worth nothing.

```bash
lab/up.sh     # start from cold, fund and open a Lightning channel, print a summary
lab/down.sh   # remove both projects' containers, networks, volumes and lab/.data
```

You need Docker with Compose v2, `jq` and `openssl`. Run one lab at a time: `up.sh` refuses to start while either lab has anything left, even stopped containers, a network or a volume (`lab/down.sh` removes both).

## What `up.sh` does

1. Makes fresh throwaway regtest passwords in `lab/.data/lab.env` (readable only by you, never committed, never printed). Each one starts with `gdlabcanary-`, so a leak is easy to search for.
2. Starts the five services below and waits until each one's health check passes.
3. Asks bitcoind, LND and Core Lightning which chain they're on. If any of them says anything but `regtest`, it removes the lab and stops (exit 3).
4. Mines 101 blocks, sends 1 BTC each to LND and Core Lightning, and opens a 1,000,000 sat channel from LND to Core Lightning. It waits until both sides say the channel is active.
5. Proves the least-privileged logins Guard Dog will use, and saves them (the LND macaroon and the Core Lightning rune go in `lab/.data/creds/`; the bitcoind `gdwatch` login stays in `lab/.data/lab.env`). Each must read the version, and each must be refused a wider call:
   - bitcoind: user `gdwatch`, limited to `getnetworkinfo` and `getblockchaininfo`
   - LND: a macaroon baked with only `info:read`
   - Core Lightning: a rune limited to `getinfo`. Its refusals are proved over `clnrest` in the next step, with the rune on curl's stdin.
6. Proves each service can be told apart over the lab network, and records what it says (the REST ports and the probe are explained below). Each of these is a hard failure with a plain message if it goes wrong:
   - bitcoind, with no login: an unauthenticated JSON-RPC call must get `401` with `WWW-Authenticate: Basic realm="jsonrpc"`. Then `gdwatch` makes the same calls through the probe (its `Authorization` header is built in the script and goes to curl on stdin), and the whole HTTP reply is recorded.
   - LND and Core Lightning's `clnrest` certificates are copied (certificates only, never keys; mode 0600) into `lab/.data/creds/`. The probe pins each server by the public key of its certificate. Each server is also called with the other's pin, and curl must refuse it with exactly exit code 90 (pin mismatch); any other code fails the run, because then the pin was not tested.
   - LND with no macaroon: `GET /v1/state` returns a state.
   - LND with the `info:read` macaroon: `GET /v2/versioner/version` returns the manifest's version, and `GET /v1/balance/blockchain` is refused with a permission error.
   - `clnrest` with the rune: `POST /v1/getinfo` returns the manifest's version, and `POST /v1/listfunds` is refused.
   - The seven raw reply bodies are saved byte for byte in `lab/.data/replies/<service>/<call>.json`. If one holds a canary, a password, the mint key, the macaroon (hex, base64 or base64url), the rune or an rpcauth salt and hash, the run fails instead of saving it. Each body must be one JSON object (and bitcoind's `getblockchaininfo` say `regtest`, LND's state be one the catalog knows). Each `.head.toml` records the HTTP status and the validated Content-Type. The separate `bitcoind/challenge.head.toml` also records the verified WWW-Authenticate header. `fixtures/lab-recorded/replies/` holds the current lab recording, and `fixtures/lab-old-recorded/` the old lab's (see "Old lab" below).
7. Reads each service's version from the service itself and checks it against the version its pinned image is labelled with.
8. Writes `lab/.data/manifest.toml` (`manifest-old.toml` with `--old`) in Judge A's format: the services and versions that are really there, plus the containers' arch, block storage and exposure, read-only from `docker inspect`.
9. Prints a summary. If the whole start takes over 5 minutes, that counts as a failure (exit 4). If a step fails before all three chain checks pass, or you press Ctrl-C before all three chain checks pass, the lab removes itself. A later failure leaves the lab running so you can look; `lab/down.sh` cleans up. `lab/up.sh` and `lab/down.sh` share a lock (`lab/.lock`, which names the process holding it), so two can never run at once. A lock is never taken over automatically, even one left by a crash: once you have checked that no lab script is running, `lab/down.sh --unlock` removes it. Both scripts share `lab/lib.sh` for the lock and the teardown.

## The services

Every image is pinned by its multi-arch digest, which covers linux/amd64 for CI and linux/arm64 for Apple Silicon. Each one was the newest release at least 14 days old on 2026-11-16.

| Service | Software | Version | Image | Publisher | License |
|---|---|---|---|---|---|
| `bitcoind` | Bitcoin Core | 32.1 | `bitcoin/bitcoin@sha256:d2454aaf2ff4ce1ebbc49f4aa05ed044c907b849a80a3f4c0ad23e488e50bbe0` | Built by [willcl-ark/bitcoin-core-docker](https://github.com/willcl-ark/bitcoin-core-docker). Unofficial and meant for testing; Bitcoin Core publishes no image | MIT |
| `lnd` | LND | 0.21.6-beta | `lightninglabs/lnd@sha256:54b3c87ad0bc3fea3fab8af23ace6421147ea97e6b56bf3911592d7853c185b8` | Lightning Labs (official) | MIT |
| `cln` | Core Lightning | 26.06.9 | `elementsproject/lightningd@sha256:de74289ddcccb68cd60543b08b2b8594002d819125d200492e17a95166d56577` | ElementsProject / Blockstream (official) | BSD-MIT |
| `strfry` | strfry (Nostr relay) | 1.1.2-148-g4cd3cf6 | `ghcr.io/hoytech/strfry@sha256:36f1886d185a88ca57c66ebe52e6e9e8428dac2486eea0a5d50ff934f18b60c3` | Doug Hoyte (official) | GPL-3.0 |
| `nutshell` | Cashu Nutshell (ecash mint) | 0.21.0 | `cashubtc/nutshell@sha256:beed25e291357368e35e1698bf2e4645d97ed435232a8f8ff6501c77d67c0b90` | cashubtc (official) | MIT |

Two more services are tools, not part of the lab. `up.sh` never starts them on its own; each sits behind a compose profile and follows every rule below:

| Service | What | Profile | Image |
|---|---|---|---|
| `probe` | curl, for talking to the services over the lab network. Image: `curlimages/curl` 8.23.0, released 2026-10-28 (curl project, official; curl licence, MIT-like) | `probe` | `curlimages/curl@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93` |
| `scanner` | Guard Dog itself, built from `lab/scanner/Dockerfile`, with an in-memory 1 MiB `/state` and 1 MiB `/tmp` | `scan` | built locally, tagged `gd-lab-scanner:local` (`pull_policy: build`: never pulled) |

No script in the lab puts a credential on a command line (compose.yml still passes Core Lightning and LND their bitcoind password as an argument; that is on the backlog), and `lab_compose.rs` checks the text of `up.sh` for it. The probe never gets one on its command line: `up.sh` pipes headers to curl on stdin (`curl -H @-`), so nothing shows in `ps` or `docker logs`.

LND's REST port (8080) and Core Lightning's `clnrest` (3010) are open on the lab network only. Both use their own self-signed certificates. No port is published.

strfry is GPL-3.0. The lab only runs strfry's own upstream image as a separate test container, the same way Guard Dog's users run it. Guard Dog never ships, links or redistributes it. Guard Dog's own code stays permissive (`cargo deny`).

The mint uses Nutshell's `FakeWallet` backend: it has no real Lightning connection, so it can't pay or be paid.

## Old lab

`lab/up.sh --old` selects `lab/compose.old.yml` and writes `lab/.data/manifest-old.toml`. It uses the same regtest checks, narrow logins, and recording steps as the current lab. Both projects use the same isolated subnet, share one lock, and are removed by `lab/down.sh`.

`lab/compose.old.yml` is a copy of `compose.yml` with only the project name (`gd-lab-old`), four image pins, their version labels and the comments changed. `lab_compose.rs` checks that nothing else differs, and holds the old file to its own reviewed table, `EXPECTED_OLD`, which takes strfry from the current lab's table. `lab_recordings.rs` holds each recording to the images and versions its own compose file pins, so changing an image in either lab fails the tests until that lab is re-recorded. On 2026-12-09 each old tag was resolved with `docker buildx imagetools inspect` and pinned by its index digest. Each index lists linux/amd64 and linux/arm64, and each image was built long before the 14-day minimum (build dates below, from the image config of both platforms).

| Service | Version | Pinned image (index digest) | Resolved from tag | Pinned; image built | Platforms |
|---|---|---|---|---|---|
| `bitcoind` | 28.1 | `bitcoin/bitcoin@sha256:f332e1117453886b704e8f985dc21594917e79422860effe7842f2aa45a3ac6e` | `bitcoin/bitcoin:28.1` | 2026-12-09; built 2025-03-28 | linux/amd64, linux/arm64 |
| `cln` | 25.12.1 | `elementsproject/lightningd@sha256:618eed33ba923cc459164bba38e8c554f97113f730a2f96e8423b18c0c515d9d` | `elementsproject/lightningd:v25.12.1` | 2026-12-09; built 2026-01-15 | linux/amd64, linux/arm64 |
| `lnd` | 0.18.4-beta | `lightninglabs/lnd@sha256:e44e6296611cb60c5d8382c69ab959281f4f9b96e2249949829d90752bc0df99` | `lightninglabs/lnd:v0.18.4-beta` | 2026-12-09; built 2024-12-17 | linux/amd64, linux/arm64 |
| `nutshell` | 0.17.0 | `cashubtc/nutshell@sha256:a1a6dd26d4354e520f144622469e3ab0c92a94d32a670a4a5256dcd1537cc7d7` | `cashubtc/nutshell:0.17.0` | 2026-12-09; built 2025-05-19 | linux/amd64, linux/arm64 |
| `strfry` | 1.1.2-148-g4cd3cf6 | `ghcr.io/hoytech/strfry@sha256:36f1886d185a88ca57c66ebe52e6e9e8428dac2486eea0a5d50ff934f18b60c3` | the current lab's pin | 2026-11-16 (current lab); built 2026-09-04 | linux/amd64, linux/arm64 |

Core Lightning runs 25.12.1, not the planned 25.09. The official `v25.09` image was built without its release tag, so `lightningd --version` and clnrest's `getinfo` report the commit `23b4d99` instead of a version, and `lab/up.sh` refuses a service whose version doesn't match its label. The plan's fallback for Core Lightning is the newest 25.x release with clnrest: that is 25.12.1, which reports `v25.12.1` and is still below the 26.06.8 fix of the one Core Lightning advisory in the corpus.

Both recordings were made on 2026-12-09 on the Mac (arm64), one lab at a time, with no other lab or heavy build running. `lab/up.sh --old` passed every check, from cold start to funded channel in 73 s with the images cached, with about 290 MiB in use by the five containers. Its manifest and all 15 reply files (seven bodies, seven heads and `bitcoind/challenge.head.toml`) are in `fixtures/lab-old-recorded/`. A fresh run of the current lab (74 s) gave the eight HTTP heads now in `fixtures/lab-recorded/replies/`. Its bodies read the same versions as the committed ones, which keep their bytes. Every file was read for canaries, passwords, the mint key, macaroons, runes, seeds and addresses before it was copied, and `lab/down.sh` left 0 containers, networks and volumes in both projects. `lab_recordings.rs` requires both recordings.

To record again, make sure no other lab or heavy build is running. Start the current lab, compare the versions in its fresh bodies with the committed ones, copy only the eight HTTP heads into `fixtures/lab-recorded/replies/`, and run `lab/down.sh`. Then start the old lab, read every recorded file for credentials and canaries, copy `lab/.data/manifest-old.toml` to `fixtures/lab-old-recorded/manifest.toml` and `lab/.data/replies/` to `fixtures/lab-old-recorded/replies/`, and run `lab/down.sh`. Confirm both projects are empty before running the offline gate.

## How it's locked down

- **Isolated:** one internal Docker network (`172.29.208.0/24`) with no route out, not even to the internet, and in `isolated` bridge mode so the lab has no address on your machine to reach. No port is published on your machine; `up.sh` works through `docker compose exec`.
- **Fixed addresses:** the five nodes (bitcoind, lnd, cln, strfry, nutshell) have fixed addresses 172.29.208.10 to .14 in `compose.yml`, so Guard Dog's notifier connects by address from its own table and never asks a resolver (`crates/gd-notify/src/relay.rs` has a test that the two lists match).
- **Names:** Docker's embedded DNS resolver may still answer names for an internal network. That is a query-only channel, and nothing in the lab looks up outside names. Observed on this Docker (29.8.2, Compose 5.5.0), 2026-11-17: a lookup of an outside name (`example.com`) from the probe got no answer and curl gave up with `Resolving timed out` (exit 28), so nothing was resolved. That is one Docker version, so it stays a statement about what the lab does, not a guarantee about every Docker.
- **Nothing on disk:** no host folders, no Docker socket, no volumes. All data lives in memory (tmpfs) and is gone when a container stops.
- **Every container:** a read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, a non-root user, and limits on memory, swap, CPU and processes.
- **Memory:** limits add up to 1,920 MiB for the five services and 192 MiB more for the two tools (2,112 MiB in all), under the 4 GiB budget for running the lab next to a Rust build. In practice the lab peaks at about 450 MiB.

`crates/gd-core/tests/lab_compose.rs` checks all of this in every `cargo test`, and proves its checks catch 71 kinds of unsafe change in the compose file, 6 wrong pins in the old compose file, and a further 9 in `up.sh`.

## The scanner image

The scanner is built from whatever `guard-dog` is in your checkout. The Dockerfile has two stages, both pinned by digest: the official `rust` image at the version in `rust-toolchain.toml` builds it with `cargo build --locked --release -p guard-dog`, and a `distroless` runtime image (no shell) receives only the binary. `.dockerignore` keeps `target/`, `lab/.data/`, `.claude/`, `.git/` and `fixtures/private-setups/` out of the build. It is built once and kept under the tag `gd-lab-scanner:local`; running it does not rebuild it.

```bash
# build, or rebuild after you change the Rust code (takes a few minutes)
# (from the repository root)
docker build -f lab/scanner/Dockerfile -t gd-lab-scanner:local .
# run it inside the lab network (the lab must be up)
docker compose -p gd-lab -f lab/compose.yml --env-file lab/.data/lab.env --profile scan run --rm scanner --version
```

The scanner's two build images, both checked on 2026-11-17 with `docker buildx imagetools inspect` to list linux/amd64 and linux/arm64, and pinned by index digest like the services:

| Stage | Image | Platforms |
|---|---|---|
| build | `rust:1.99.1-slim-bookworm@sha256:f2c004e3d2d8b547e8cf7ffbc29205385f4e71d23e53e4e383065db5e9f822cd` (the version in `rust-toolchain.toml`) | amd64, arm64 |
| runtime | `gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f` | amd64, arm64 |

The build context is an allowlist (`.dockerignore`): only `Cargo.toml`, `Cargo.lock` and `crates/` get in, so nothing else in the checkout can reach the image. Because of `pull_policy: build`, `docker compose run` builds the scanner image if it is missing and never tries to pull it.

## Changing an image

1. Pick the newest release that's at least 14 days old.
2. Read its index digest with `docker buildx imagetools inspect <image>:<tag>`. Make sure it lists both linux/amd64 and linux/arm64.
3. Update the digest and the `org.guard-dog.lab.expected-version` label in `compose.yml`, the table above, and the expected list in `crates/gd-core/tests/lab_compose.rs`. (The probe has no version label; its digest sits in `TOOLS` there. The two build-stage and runtime digests in `lab/scanner/Dockerfile` are changed the same way, checked by the same test.)
4. Run `cargo test --locked -p gd-core --test lab_compose` before starting anything, so the isolation checks pass first.
5. Run `lab/up.sh`, copy `lab/.data/manifest.toml` over `fixtures/lab-recorded/manifest.toml` as it is (versions and image references only, no credentials) and `lab/.data/replies/` over `fixtures/lab-recorded/replies/` (after searching it for `gdlabcanary-`, the macaroon, the rune and home paths), and update the `lab-regtest` versions in `fixtures/expected-matches.toml`. Run `GD_LAB=1 cargo test --locked` while the lab is up, so the recorded and the live manifest are both compared, then `lab/down.sh`.

For an image in the old lab, the same steps use `compose.old.yml`, the old-lab table above and `EXPECTED_OLD` in `lab_compose.rs`, then `lab/up.sh --old`: copy `lab/.data/manifest-old.toml` to `fixtures/lab-old-recorded/manifest.toml` and `lab/.data/replies/` to `fixtures/lab-old-recorded/replies/` (after the same search), then `lab/down.sh`. strfry is shared: `EXPECTED_OLD` takes it from `EXPECTED`, so changing it changes both compose files, both tables and both recordings. `lab_recordings.rs` fails until each recording was made from the images its own compose file pins.

## Growing the lab later

Each new service in the catalog adds itself here in Phase 1.4. Two existing projects are candidates to borrow from. They're for ideas only until someone checks the licenses of the images they pull:

| Project | What it is | License | Latest release seen |
|---|---|---|---|
| [Polar](https://github.com/jamaljsr/polar) | A desktop app that builds regtest Lightning networks (LND, Core Lightning, Eclair, Taproot Assets, litd) with a GUI | MIT | v4.0.0 (2026-01-06) |
| [Nigiri](https://github.com/vulpemventures/nigiri) | A command-line tool that runs bitcoind, electrs, Esplora and Liquid on regtest, with an optional LND and Core Lightning | MIT | v0.5.17 (2026-05-13) |

Polar suits trying many Lightning node types by hand. Nigiri suits adding an Electrum server and a block explorer. Neither replaces this lab: both publish ports on your machine, and how they pin their images would need checking first.

The [Pi demo relay](pi-relay/README.md) carries private demo alerts on the Pi’s LAN.
