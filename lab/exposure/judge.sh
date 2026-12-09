#!/usr/bin/env bash
# Measures TCP reach from the lab's own bridge. P33 supplies the true outside-in
# vantage. Run on an already-started regtest lab. Stdout is nmap grepable output
# for the Rust judge. Exit 77 means the lab network is absent or Docker is missing.
set -euo pipefail

fail() { printf '%s\n' "$1" >&2; exit 1; }
skip() { printf '%s\n' 'SKIPPED: the exposure judge needs the running regtest lab.' >&2; exit 77; }

if [[ $# -ne 0 ]]; then
    printf '%s\n' 'The exposure judge takes no arguments.' >&2
    exit 2
fi

command -v docker >/dev/null 2>&1 || skip

# Hold the lab's own lock (lab/lib.sh) from the network checks until nmap exits, so
# lab/down.sh can't remove the services while the judge is attached.
LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=lab/lib.sh
. "$LAB_DIR/lib.sh"
lab_lock || fail 'Another lab operation holds lab/.lock.'
trap lab_unlock EXIT
# An interrupt becomes a normal exit, so the EXIT trap above releases the lock (as in up.sh and down.sh).
trap 'exit 130' INT TERM HUP
network="$(docker network ls --filter 'name=^gd-lab_lab$' --format '{{.Name}}')" ||
    fail 'Could not list Docker networks.'
[[ -n "$network" ]] || skip
[[ "$network" == gd-lab_lab ]] || fail 'Expected one regtest lab network.'

# Check the existing network's isolation and Compose ownership before joining it.
layout="$(docker network inspect --format '{{.Driver}} {{.Internal}} {{.EnableIPv6}} {{index .Labels "com.docker.compose.project"}} {{index .Labels "com.docker.compose.network"}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}{{range .IPAM.Config}} {{.Subnet}}{{end}}' gd-lab_lab)" ||
    fail 'Could not inspect the regtest lab bridge.'
[[ "$layout" == 'bridge true false gd-lab lab isolated 172.29.208.0/24' ]] ||
    fail 'The regtest lab bridge did not match the expected isolation and subnet.'

# Confirm that each fixed address is on the corresponding running lab container.
# Docker's output is compared only. The scan arguments stay in the Compose file.
check_member() {
    local service="$1" address="$2" member
    member="$(docker container inspect --format '{{.State.Running}} {{index .Config.Labels "com.docker.compose.project"}} {{index .Config.Labels "com.docker.compose.service"}} {{index .Config.Labels "org.guard-dog.lab.service"}} {{with index .NetworkSettings.Networks "gd-lab_lab"}}{{.IPAddress}}{{end}}' "gd-lab-$service-1")" ||
        fail 'Could not inspect a regtest lab container.'
    [[ "$member" == "true gd-lab $service $service $address" ]] ||
        fail 'A regtest lab container did not match its expected address.'
}
check_member bitcoind 172.29.208.10
check_member lnd 172.29.208.11
check_member cln 172.29.208.12
check_member strfry 172.29.208.13
check_member nutshell 172.29.208.14

# Use only this Compose file, with no caller-supplied service overrides.
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
docker compose --project-name gd-lab-exposure --env-file /dev/null \
    --file "$script_dir/compose.judge.yml" run --rm --no-deps -T judge ||
    fail 'The nmap reference run failed.'
