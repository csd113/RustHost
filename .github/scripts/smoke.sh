#!/usr/bin/env bash
# Run a native binary the way an operator does and check what it answers.
# Usage: smoke.sh <binary>
#
# Everything is local, with no public network. Signals cannot be
# sent to a native Windows process from Git Bash, so reload and graceful stop
# are checked on Unix only.
set -euo pipefail

binary=$1
port=18080
admin_port=19080
base=http://127.0.0.1:$port
site=docs/fixtures/html_stress
version=$(sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)
case $(uname -s) in
  MINGW* | MSYS* | CYGWIN*) windows=true ;;
  *) windows=false ;;
esac

work=$(mktemp -d)
server=
trap 'stop_now; rm -rf "$work"' EXIT

stop_now() {
  [[ -n $server ]] || return 0
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  server=
}

fail() {
  echo "FAILED: $*" >&2
  for log in "$work"/*.log; do
    [[ -f $log ]] && { echo "--- $log" >&2; cat "$log" >&2; }
  done
  exit 1
}

# Expect an exact exit code; output goes to $work/output.log.
expect_exit() {
  local expected=$1 code=0
  shift
  "$binary" "$@" > "$work/output.log" 2>&1 || code=$?
  [[ $code == "$expected" ]] || fail "'$*' exited with $code, expected $expected"
}

# Expect an exact status code and body. Redirects are not followed.
answers() {
  local status=$1 body=$2 path=$3 actual
  shift 3
  actual=$(curl --silent --max-time 5 --output "$work/body" --write-out '%{http_code}' "$@" "$base$path") || return 1
  [[ $actual == "$status" ]] && cmp -s "$work/body" "$body"
}

# Retry a check for up to 30 seconds while our own process is alive.
wait_until() {
  for _ in {1..150}; do
    "$@" && return 0
    [[ -z $server ]] || kill -0 "$server" 2>/dev/null || return 1
    sleep 0.2
  done
  return 1
}

start() {
  "$binary" "$@" > "$work/server.log" 2>&1 &
  server=$!
  wait_until answers 200 "$work/ready" /ready || fail "the server did not become ready"
  # The answer must come from this process, not from another one on the port.
  kill -0 "$server" 2>/dev/null || fail "the server exited during startup"
}

printf 'OK\n' > "$work/health"
printf 'READY\n' > "$work/ready"

echo "Command line"
"$binary" --version | tr -d '\r' | grep -Fx "RustHost $version"
expect_exit 0 --help
expect_exit 2 --no-such-option
expect_exit 2 --port 0 --serve "$site"

# A server that exits early must fail the check, or later results prove nothing.
# The output is not named *.log, because a failure prints those files.
if (trap - EXIT; start --serve "$work/no-such-site" --port "$port" --headless) > "$work/early" 2>&1; then
  fail "a server that exited early was accepted"
fi
grep -q "did not become ready" "$work/early" || fail "an early exit was not reported"
rm "$work/early"

echo "One-shot site"
start --serve "$site" --port "$port" --headless --config unused.toml
grep -q -- '--config is ignored' "$work/server.log" || fail "an ignored option was not reported"
answers 200 "$site/index.html" / || fail "the sample page differs from the file"
stop_now

echo "Configured site"
data=$work/data
mkdir -p "$data/site"
cp "$site/index.html" "$data/site/index.html"
echo "missing, version one" > "$data/site/404.html"
cat > "$data/settings.toml" <<TOML
[server]
port = $port
[admin]
port = $admin_port
[site]
error_404 = "404.html"
[logging]
enabled = true
[console]
interactive = false
[identity]
TOML
cp "$data/site/404.html" "$work/404-one"
expect_exit 0 doctor --data-dir "$data"
expect_exit 1 doctor --data-dir "$work/nothing-here"
[[ ! -e $work/nothing-here && ! -e $data/runtime ]] || fail "Doctor created files"
start --data-dir "$data" --headless
answers 200 "$work/health" /health || fail "/health is not exactly OK"
answers 200 "$site/index.html" / || fail "GET / differs from the file"
curl --silent --head "$base/" | tr -d '\r' > "$work/head"
grep -q ' 200' "$work/head" || fail "HEAD / did not succeed"
grep -qi "^content-length: $(wc -c < "$site/index.html" | tr -d ' ')$" "$work/head" || fail "HEAD / has the wrong length"
answers 404 "$work/404-one" /no-such-page || fail "the custom 404 page was not served"

echo "Administration page"
admin=http://127.0.0.1:$admin_port
curl --silent --fail --max-time 5 --output "$work/admin" "$admin/" || fail "the administration page did not answer"
grep -q "RustHost administration" "$work/admin" || fail "the administration page is not itself"
[[ $(curl --silent --max-time 5 --output /dev/null --write-out "%{http_code}" "$admin/api/status") == 401 ]] ||
  fail "the administration page answered without a sign-in"
answers 404 "$work/404-one" /api/status || fail "the site serves the administration page"

# These must fail, or the checks above prove nothing.
answers 200 "$work/ready" /health && fail "the body check accepts a wrong body"
answers 200 "$work/404-one" /no-such-page && fail "the status check accepts a wrong status"

echo "Port conflict"
expect_exit 1 --serve "$site" --port "$port" --headless

if [[ $windows == true ]]; then
  stop_now
  echo "Passed on $(uname -sm) (signals not tested)"
  exit 0
fi

echo "Reload"
echo "missing, version two" > "$data/site/404.html"
cp "$data/site/404.html" "$work/404-two"
kill -HUP "$server"
wait_until answers 404 "$work/404-two" /no-such-page || fail "a reload did not publish the new page"
rm "$data/site/404.html"
kill -HUP "$server"
wait_until grep -q 'Site reload failed' "$data/runtime/logs/rusthost.log" || fail "a failed reload was not logged"
answers 404 "$work/404-two" /no-such-page || fail "a failed reload lost the last good page"
answers 200 "$work/ready" /ready || fail "a failed reload lost readiness"
cp "$work/404-two" "$data/site/404.html"

echo "Shutdown and restart"
kill -TERM "$server"
stopped() { ! kill -0 "$server" 2>/dev/null; }
for _ in {1..75}; do stopped && break; sleep 0.2; done
stopped || fail "the server was still running 15 seconds after SIGTERM"
wait "$server" || fail "the server did not exit cleanly"
server=
# The configured port has no fallback, so this start proves it was released.
start --data-dir "$data" --headless
answers 404 "$work/404-two" /no-such-page || fail "the restarted server lost its site"
stop_now
echo "Passed on $(uname -sm)"
