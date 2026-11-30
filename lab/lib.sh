# shellcheck shell=bash
# Shared by lab/up.sh and lab/down.sh (sourced, never run on its own).
# The caller sets LAB_DIR and PROJECT=gd-lab first.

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

# Remove the lab completely. By project name only, so it works even if
# lab/.data/lab.env is already gone. The caller must hold the lock.
lab_teardown() {
  local left_c left_n left_v
  docker compose -p "$PROJECT" down --volumes --remove-orphans --timeout 10 || return 1
  rm -rf "$LAB_DIR/.data" || return 1
  left_c="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')" || return 1
  left_n="$(docker network ls -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')" || return 1
  left_v="$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')" || return 1
  if [ "$left_c$left_n$left_v" != "000" ]; then
    echo "lab: FAILED: left behind $left_c containers, $left_n networks, $left_v volumes" >&2
    return 1
  fi
}

# ---- Requests to the lab, and the record of what each one sent -----------------
# up.sh (and the offline tests, which source this file) define `fail` (print one
# fixed line, exit non-zero) and `probe` (curl, run inside the lab network) first.
# They also set REPLIES (the folder of recorded replies) and REPLY_SECRETS (every
# form of a credential a reply must not hold) before the first `lab_record`.
#
# The request behind each recorded reply is written by the one function that sends
# it, `lab_call`, from the values it passes to curl, never from a second copy. Text
# in up.sh or this file is not read to learn what was sent.
#
# The shapes a credential may have, checked before it is used to build a header.
LAB_RE_HEX='^[0-9a-f]+$'
LAB_RE_RUNE='^[A-Za-z0-9_=-]+$'
LAB_RE_PASSWORD='^gdlabcanary-[0-9a-f]{64}$'
HTTP_STATUS="" HTTP_BODY="" HTTP_AUTH=""
LAB_LAST_ROW="" LAB_LAST_HOST="" LAB_ROWS=""

# lab_call [arguments]: sets HTTP_STATUS, HTTP_BODY and HTTP_AUTH (the WWW-Authenticate
# header, if any), and keeps the request for lab_record. It takes the whole argv and
# nothing else: -H 'Content-Type: application/json', -H 'Accept: <token>' (once),
# --data <body> (once), --insecure, a certificate pin (see re_pin below), --auth
# basic-gdwatch|macaroon|rune (once), and exactly one URL. A credential is never an argument:
# --auth names it, and this function builds the one header from a variable checked
# here and sends it to curl on stdin (`-H @-`), never on a command line. The method is
# POST if --data is present, else GET; a body of exactly the JSON-RPC shape below makes
# it an "rpc" request named by the body's method.
lab_call() {
  local out rest a want="" url="" accept="" method=GET body="" auth="" hdr="" b64="" transport=http rpc=""
  local n_data=0 n_accept=0 n_auth=0 host port path row args=()
  local bad="a request has an argument outside the reviewed set"
  local re_status='^[0-9]{3}$' re_b64='^[A-Za-z0-9+/=]+$'
  local re_rpc='^\{"jsonrpc":"1\.0","id":"gd","method":"([a-z]+)","params":\[\]\}$'
  local re_accept='^Accept: ([A-Za-z0-9.+/-]+)$'
  local re_url='^https?://([a-z]+):([0-9]+)(/[A-Za-z0-9/._-]*)$'
  local re_pinflag='^--pinned(pubkey)$' re_pin='^sha256//[A-Za-z0-9+/=]+$'
  for a in "$@"; do
    if [ -n "$want" ]; then
      case $want in
        header)
          if [ "$a" = 'Content-Type: application/json' ]; then
            :
          elif [[ $a =~ $re_accept ]] && [ "$n_accept" = 0 ] && [ "${BASH_REMATCH[1]}" != - ]; then
            accept=${BASH_REMATCH[1]} n_accept=1
          else
            fail "$bad"
          fi ;;
        data) body=$a method=POST ;;
        pin) [[ $a =~ $re_pin ]] || fail "$bad" ;;
        auth)
          case $a in
            basic-gdwatch | macaroon | rune) auth=$a ;;
            *) fail "$bad" ;;
          esac ;;
      esac
      [ "$want" = auth ] || args+=("$a")
      want=""
      continue
    fi
    if [ "$a" = -H ]; then
      want=header
    elif [ "$a" = --data ]; then
      [ "$n_data" = 0 ] || fail "$bad"
      n_data=1 want=data
    elif [ "$a" = --auth ]; then
      [ "$n_auth" = 0 ] || fail "$bad"
      n_auth=1 want=auth
      continue
    elif [ "$a" = --insecure ]; then
      args+=("$a")
      continue
    elif [[ $a =~ $re_pinflag ]]; then
      want=pin
    elif [[ $a =~ $re_url ]]; then
      [ -z "$url" ] || fail "$bad"
      url=$a host=${BASH_REMATCH[1]} port=${BASH_REMATCH[2]} path=${BASH_REMATCH[3]}
      args+=("$a")
      continue
    else
      fail "$bad"
    fi
    args+=("$a")
  done
  { [ -z "$want" ] && [ -n "$url" ]; } || fail "$bad"
  { [[ $port =~ ^[1-9][0-9]{0,4}$ ]] && [ "$port" -le 65535 ]; } || fail "a request URL has an unexpected port"
  if [[ $body =~ $re_rpc ]]; then transport=rpc rpc=${BASH_REMATCH[1]}; fi
  # The values pass the grammar above, so no TOML escaping is needed. This is the row
  # lab_record writes, built from the same variables the request is sent with.
  row="transport = \"$transport\""$'\n'"method = \"$method\""$'\n'"host = \"$host\""$'\n'"port = $port"$'\n'"path = \"$path\""$'\n'
  if [ -n "$accept" ]; then row="${row}accept = \"$accept\""$'\n'; fi
  if [ -n "$rpc" ]; then row="${row}rpc_method = \"$rpc\""$'\n'; fi
  if [ -n "$auth" ]; then row="${row}auth = \"$auth\""$'\n'; fi
  # The header is built from a checked variable and goes to curl on stdin.
  if [ "$auth" = basic-gdwatch ]; then
    [[ $WATCH_PASSWORD =~ $LAB_RE_PASSWORD ]] || fail "the watch password has the wrong shape"
    b64="$(printf 'gdwatch:%s' "$WATCH_PASSWORD" | openssl base64 -A)" || fail "openssl could not encode a login"
    [[ $b64 =~ $re_b64 ]] || fail "openssl gave an unexpected login encoding"
    hdr="$(printf 'Authorization: Basic %s' "$b64")"
  elif [ "$auth" = macaroon ]; then
    [[ $MAC_HEX =~ $LAB_RE_HEX ]] || fail "the macaroon has the wrong shape"
    hdr="$(printf 'Grpc-Metadata-macaroon: %s' "$MAC_HEX")"
  elif [ "$auth" = rune ]; then
    [[ $RUNE =~ $LAB_RE_RUNE ]] || fail "the rune has the wrong shape"
    hdr="$(printf 'Rune: %s' "$RUNE")"
  fi
  LAB_LAST_ROW=$row LAB_LAST_HOST=$host
  # The argument list keeps the caller's order; the header, if any, comes last.
  if [ -n "$hdr" ]; then
    out="$(printf '%s\n' "$hdr" | probe "${args[@]}" -H @-)" || fail "a request from the probe to the lab failed"
  else
    out="$(probe "${args[@]}" </dev/null)" || fail "a request from the probe to the lab failed"
  fi
  hdr="" b64=""
  HTTP_AUTH="${out##*$'\n'}"
  HTTP_AUTH="${HTTP_AUTH%END}"
  rest="${out%$'\n'*}"
  HTTP_STATUS="${rest##*$'\n'}"
  HTTP_BODY="${rest%$'\n'*}"
  [[ $HTTP_STATUS =~ $re_status ]] || fail "the probe got an unreadable reply"
}

# lab_record <service> <call>: keep the raw reply of the call just made (HTTP_BODY) in
# $REPLIES/<service>/<call>.json, and the request behind it in LAB_ROWS. Nothing is
# stripped: a reply holding a credential or a canary fails the run instead, and it is
# checked twice before any file is opened: as the raw bytes, and as the decoded JSON
# (every string value and object key), so a JSON escape cannot hide one. <service> is
# the compose service and the reply folder, and must be the host the request went to.
lab_record() {
  local svc=$1 name=$2 body=$HTTP_BODY secret decoded
  [[ $svc =~ ^[a-z]+$ ]] && [[ $name =~ ^[a-z0-9-]+$ ]] || fail "unexpected reply name"
  [ -n "$LAB_LAST_ROW" ] || fail "the $svc $name reply has no request behind it: not recording it"
  [ "$LAB_LAST_HOST" = "$svc" ] || fail "the $svc $name reply came from a request to another service: not recording it"
  for secret in "${REPLY_SECRETS[@]}"; do
    [[ $body != *"$secret"* ]] || fail "the $svc $name reply holds a credential: not recording it"
  done
  [[ $body != *gdlabcanary-* ]] || fail "the $svc $name reply holds a canary: not recording it"
  printf '%s' "$body" | jq -e . >/dev/null || fail "the $svc $name reply is not JSON"
  decoded="$(printf '%s' "$body" | jq -r '[.. | strings], [.. | objects | keys[]] | .[]')" || fail "the $svc $name reply could not be decoded"
  for secret in "${REPLY_SECRETS[@]}"; do
    [[ $decoded != *"$secret"* ]] || fail "the $svc $name reply holds a credential: not recording it"
  done
  [[ $decoded != *gdlabcanary-* ]] || fail "the $svc $name reply holds a canary: not recording it"
  mkdir -p "$REPLIES/$svc"
  printf '%s' "$body" > "$REPLIES/$svc/$name.json"
  LAB_ROWS="${LAB_ROWS}"$'\n''[[request]]'$'\n'"file = \"$svc/$name.json\""$'\n'"${LAB_LAST_ROW}"
  LAB_LAST_ROW="" LAB_LAST_HOST=""
}

# The whole requests.toml, on stdout: the request behind each recorded reply, in the
# order lab_record was called.
lab_requests_toml() {
  printf '# Written by lab/up.sh: the request behind each recorded reply, as sent.\nformat = 1\n'
  printf '%s' "$LAB_ROWS"
}
