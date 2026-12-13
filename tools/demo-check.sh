#!/usr/bin/env bash
# Runs the demo script against two boards and prints
# PASS or FAIL for every step. Exits 0 only if every step passed.
#
#   tools/demo-check.sh [name1] [name2]     (default: demo-bf60 demo-08bc)
#
# The default names are the author's boards. For other boards, pass their names
# (espm discover shows them).
#
# Needs bin/espm (make cli) and both boards on the same network as this
# laptop. Nothing is retried here: the CLI's own retries have to be enough.
# Each board ends with the demo defaults again: LED off, blink_ms 200,
# label "demo board".

set -u
cd "$(dirname "$0")/.." || exit 1

ESPM=bin/espm
BOARDS=("${1:-demo-bf60}" "${2:-demo-08bc}")
pass=0
fail=0

# check <what> <want_exit> <regex> -- <command...>
# Runs the command; passes if it exits with want_exit and its output
# (stdout + stderr) matches the extended regex.
check() {
  local what=$1 want=$2 pattern=$3
  shift 4
  local out rc
  out=$("$@" 2>&1)
  rc=$?
  if [[ $rc -eq $want ]] && grep -Eq -- "$pattern" <<<"$out"; then
    printf 'PASS  %s\n' "$what"
    pass=$((pass + 1))
  else
    printf 'FAIL  %s\n      $ %s\n      exit %d (want %d), output:\n' \
      "$what" "$*" "$rc" "$want"
    sed 's/^/        /' <<<"$out"
    fail=$((fail + 1))
  fi
}

if [[ ! -x $ESPM ]]; then
  echo "no $ESPM: run make cli first" >&2
  exit 1
fi

echo "== CLI"
check "no arguments prints usage, exit 1" 1 'usage: espm' -- $ESPM
check "--help prints usage, exit 0" 0 'espm info <target>' -- $ESPM --help

echo "== both boards"
check "discover finds ${BOARDS[0]} and ${BOARDS[1]}" 0 \
  "${BOARDS[0]} .*${BOARDS[1]}|${BOARDS[1]} .*${BOARDS[0]}" -- \
  bash -c "$ESPM discover | tr '\n' ' '"
check "ls lists both" 0 \
  "${BOARDS[0]} .*${BOARDS[1]}|${BOARDS[1]} .*${BOARDS[0]}" -- \
  bash -c "$ESPM ls | tr '\n' ' '"

ip0=$($ESPM ls | awk -v n="${BOARDS[0]}" '$1 == n { print $2; exit }')
check "info by IP ($ip0) shows ${BOARDS[0]}" 0 "^${BOARDS[0]}  $ip0  fw" -- \
  $ESPM info "$ip0"

for b in "${BOARDS[@]}"; do
  echo "== $b"
  check "info: header and all three groups" 0 \
    "^$b  .* fw .* id .*commands: .*led_on +\(no argument\) .*blink +int .*config: .*blink_ms +int .*label +string .*telemetry: .*uptime_s +int .*led +bool" -- \
    bash -c "$ESPM info $b | tr '\n' ' '"

  check "send led_on -> OK" 0 '^OK$' -- $ESPM send "$b" led_on
  check "send blink 3 -> OK" 0 '^OK$' -- $ESPM send "$b" blink 3
  check "send blink 999 -> BAD_VALUE" 3 '^BAD_VALUE$' -- \
    $ESPM send "$b" blink 999
  check "send nope -> UNKNOWN_COMMAND" 3 '^UNKNOWN_COMMAND$' -- \
    $ESPM send "$b" nope
  check "send -t int led_on 1 -> BAD_TYPE" 3 '^BAD_TYPE$' -- \
    $ESPM send -t int "$b" led_on 1

  check "config set blink_ms 300 -> OK" 0 '^OK$' -- \
    $ESPM config set "$b" blink_ms 300
  check "config get blink_ms -> 300" 0 '^300$' -- \
    $ESPM config get "$b" blink_ms
  check "config set blink_ms 10 -> BAD_VALUE" 3 '^BAD_VALUE$' -- \
    $ESPM config set "$b" blink_ms 10
  check "config get blink_ms still 300" 0 '^300$' -- \
    $ESPM config get "$b" blink_ms
  check "config set label \"$b test\" -> OK" 0 '^OK$' -- \
    $ESPM config set "$b" label "$b test"
  check "config get label -> \"$b test\"" 0 "^$b test\$" -- \
    $ESPM config get "$b" label
  check "config get nokey -> UNKNOWN_KEY" 3 '^UNKNOWN_KEY$' -- \
    $ESPM config get "$b" nokey

  check "watch -n 3: telemetry lines" 0 'up [0-9.]+s +uptime_s=[0-9]+ +free_heap=[0-9]+ +rssi=-?[0-9]+ +commands=[0-9]+ +led=(true|false)' -- \
    $ESPM watch -n 3 "$b" 500

  # back to the defaults, so the next run (and the demo) starts the same
  check "restore blink_ms 200" 0 '^OK$' -- $ESPM config set "$b" blink_ms 200
  check "restore label \"demo board\"" 0 '^OK$' -- \
    $ESPM config set "$b" label "demo board"
  check "send led_off -> OK" 0 '^OK$' -- $ESPM send "$b" led_off
done

echo "== $pass passed, $fail failed"
if [[ $fail -gt 0 ]]; then
  echo "checked boards: ${BOARDS[*]}"
  echo "using other boards? run: tools/demo-check.sh <name1> <name2>"
  echo "(bin/espm discover shows the names)"
  exit 1
fi
