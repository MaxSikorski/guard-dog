# shellcheck shell=bash
# Shared by lab/up.sh and lab/down.sh (sourced, never run on its own).
# The caller sets LAB_DIR first.

LOCK="$LAB_DIR/.lock"

# One lab operation at a time. The lock is a directory, lab/.lock, with the
# owner's process id inside. `mkdir` is atomic and fails if anything at all
# already exists at that path. A lock is never taken over automatically, not even
# one left by a crash: the person checks, then runs `lab/down.sh --unlock`.
lab_lock() {
  local holder state=""
  if mkdir "$LOCK" 2>/dev/null; then
    if printf '%s\n' "$$" > "$LOCK/pid"; then return 0; fi
    rm -f "$LOCK/pid"
    rmdir "$LOCK" 2>/dev/null || true
    echo "lab: could not write the lock's owner file" >&2
    return 1
  fi
  holder="$(cat "$LOCK/pid" 2>/dev/null || true)"
  if [[ $holder =~ ^[0-9]+$ ]]; then
    if kill -0 "$holder" 2>/dev/null; then state="running"; else state="not running"; fi
    echo "lab: lab/.lock exists, left by process $holder ($state)." >&2
  else
    echo "lab: lab/.lock exists, and names no process." >&2
  fi
  echo "lab: once you have checked that no lab/up.sh or lab/down.sh is running, run: lab/down.sh --unlock" >&2
  return 1
}

# Release the lock, but only if this process owns it.
lab_unlock() {
  if [ -d "$LOCK" ] && [ ! -L "$LOCK" ] && [ "$(cat "$LOCK/pid" 2>/dev/null || true)" = "$$" ]; then
    rm -f "$LOCK/pid"
    rmdir "$LOCK"
  fi
}

# `lab/down.sh --unlock`: remove the lock directory and nothing else.
lab_force_unlock() {
  if [ ! -e "$LOCK" ] && [ ! -L "$LOCK" ]; then
    echo "lab: no lock to remove"
    return 0
  fi
  if [ -L "$LOCK" ] || [ ! -d "$LOCK" ]; then
    echo "lab: lab/.lock is not a lock directory; leaving it for you to look at" >&2
    return 1
  fi
  rm -f "$LOCK/pid" || return 1
  rmdir "$LOCK" || { echo "lab: lab/.lock holds something besides its owner file; leaving it" >&2; return 1; }
  echo "lab: lock removed"
}

lab_project_resources() {
  local project=$1
  local filter="label=com.docker.compose.project=$project"
  docker ps -aq --filter "$filter" &&
    docker network ls -q --filter "$filter" &&
    docker volume ls -q --filter "$filter"
}

# Remove one lab by project name, even when .data/lab.env is gone.
# The caller must hold the lock.
lab_teardown() {
  local project=${1-} remaining
  case "$project" in
    gd-lab | gd-lab-old) ;;
    *) echo "lab: refusing to tear down an unknown project" >&2; return 1 ;;
  esac
  remaining="$(lab_project_resources "$project")" || return 1
  [ -n "$remaining" ] || return 0
  docker compose -p "$project" down --volumes --remove-orphans --timeout 10 || return 1
  remaining="$(lab_project_resources "$project")" || return 1
  if [ -n "$remaining" ]; then
    echo "lab: FAILED: $project still has containers, networks or volumes" >&2
    return 1
  fi
}
