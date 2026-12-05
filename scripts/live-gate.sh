#!/bin/sh
# Runfoil live capture gate (Linux only).
#
# Usage: scripts/live-gate.sh /path/to/runfoil
#
# Runs `runfoil doctor`, then, in a private temporary directory, captures benign commands
# and checks completion reasons, child exit semantics, cleanup and verification:
#
#   (a) /bin/true                     -> runfoil exit 0, completion child_exited,
#                                        child_exit exited with code 0
#   (b) sh -c 'exit 7'                -> runfoil exit 0, completion child_exited,
#                                        child_exit exited with code 7
#   (c) sh -c 'sleep T & sleep T'     -> with --timeout 2: runfoil exit 4, completion
#                                        timeout, no leftover sleep process afterwards
#   (d) sleep T, SIGQUIT to Runfoil   -> runfoil exit 4, completion interrupted (Ctrl-\ is
#                                        handled like Ctrl-C), no leftover sleep process;
#                                        the background capture starts with SIGINT and
#                                        SIGQUIT at their default action (see LAUNCHER)
#   (e) sleep T, SIGKILL to Runfoil   -> the tracer dies with Runfoil (PR_SET_PDEATHSIG:
#                                        no process whose command line names the private
#                                        spool parent is left) and, when the tracer supports
#                                        --kill-on-exit, so does the traced sleep; the spool
#                                        directory the killed run left behind is removed by
#                                        the next capture
#
# T is a duration unique to this run of the gate: 60 seconds plus a fraction made of the
# gate's process ID and start time (for example 60.0123451796342400). Leftover detection
# only ever looks at, and only ever kills, processes whose command line is exactly
# `sleep T`, that did not exist before the case started, and that run as the invoking user,
# so an unrelated `sleep 60` (or any other process) is never touched. Case (e) also kills a
# leftover tracer: a process owned by the invoking user whose command line names a file in
# the gate's private, randomly named spool parent. `sleep` must accept a
# fractional duration (GNU coreutils; BusyBox with FEATURE_FLOAT_SLEEP).
#
# Every capture runs with TMPDIR set to a private, initially empty spool parent, and after
# each case the gate checks that no spool directory was left behind (case (e) checks it
# after the follow-up capture).
#
# Every evidence file is checked with `runfoil verify`. Fields are read from
# `runfoil inspect FILE --format json` (python3 when available, grep otherwise; the evidence
# file itself is the fallback source when inspect does not show a field).
#
# Exit status:
#   0  every check passed
#   1  at least one check failed
#   2  usage error, or not running on Linux
#   5  blocked: ptrace denied (the exact diagnostic is printed) or tracer unavailable
#
# The gate runs as the invoking user, needs no root, and never changes host policy
# (ptrace_scope, seccomp, SELinux, AppArmor, container settings).
set -eu

PROG=$(basename "$0")

if [ "$#" -ne 1 ]; then
    printf 'usage: %s /path/to/runfoil\n' "$PROG" >&2
    exit 2
fi
RUNFOIL=$1
case $RUNFOIL in
    /*) ;;
    *) RUNFOIL=$(pwd)/$RUNFOIL ;;
esac
if [ ! -f "$RUNFOIL" ] || [ ! -x "$RUNFOIL" ]; then
    printf '%s: not an executable file: %s\n' "$PROG" "$RUNFOIL" >&2
    exit 2
fi

OS=$(uname -s)
if [ "$OS" != "Linux" ]; then
    printf '%s: the live gate requires Linux (strace and ptrace); refusing to run on %s.\n' \
        "$PROG" "$OS" >&2
    exit 2
fi

umask 077
# The duration of every sleep this gate starts: unique to this run (see the header).
SLEEP_ARG="60.0$$$(date +%s)"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/runfoil-live-gate.XXXXXX")
# Private spool parent: every capture gets TMPDIR=$SPOOL, so leftovers are visible here.
SPOOL=$WORK/spool
mkdir "$SPOOL"
# Runfoil passes the canonical spool path to the tracer; match it exactly.
SPOOL=$(cd "$SPOOL" && pwd -P)
cleanup() {
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# A non-interactive shell starts a background command with SIGINT and SIGQUIT ignored
# (POSIX, while job control is off), and Runfoil leaves a signal that was ignored when it
# started ignored, as nohup expects. Background captures therefore start through a launcher
# that restores the default action of both signals and then executes Runfoil in the same
# process: GNU env --default-signal (coreutils 8.31 or later), otherwise python3. Without
# either, case (d) cannot send a SIGQUIT that Runfoil receives and fails as not run.
if env --default-signal=INT,QUIT true >/dev/null 2>&1; then
    LAUNCHER=env
elif command -v python3 >/dev/null 2>&1; then
    LAUNCHER=python3
else
    LAUNCHER=
fi
with_default_signals() {
    case $LAUNCHER in
        env) exec env --default-signal=INT,QUIT "$@" ;;
        python3)
            exec python3 -I -c 'import os, signal, sys
for s in (signal.SIGINT, signal.SIGQUIT):
    signal.signal(s, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])' "$@"
            ;;
    esac
    exec "$@"
}

PASSED=0
FAILED=0

pass() {
    PASSED=$((PASSED + 1))
    printf 'PASS: %s\n' "$*"
}

fail() {
    FAILED=$((FAILED + 1))
    printf 'FAIL: %s\n' "$*"
}

check_eq() {
    # check_eq NAME ACTUAL EXPECTED
    if [ "$2" = "$3" ]; then
        pass "$1 = $3"
    else
        fail "$1: expected '$3', got '${2:-<missing>}'"
    fi
}

summary() {
    printf 'SUMMARY: %s passed, %s failed\n' "$PASSED" "$FAILED"
}

indent() {
    sed 's/^/  | /' "$1"
}

if command -v python3 >/dev/null 2>&1; then
    HAVE_PY=yes
else
    HAVE_PY=no
fi

# extract JSON_FILE KEY [SUB]: first value of KEY found breadth-first anywhere in the
# document (or of KEY.SUB when KEY holds an object). Prints nothing when absent.
extract() {
    if [ "$HAVE_PY" = yes ]; then
        python3 -I -c '
import json, sys
path, key, sub = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, "rb") as f:
        data = json.load(f)
except Exception:
    sys.exit(0)
queue = [data]
found = False
val = None
while queue:
    node = queue.pop(0)
    if isinstance(node, dict):
        if key in node:
            found, val = True, node[key]
            break
        queue.extend(node.values())
    elif isinstance(node, list):
        queue.extend(node)
if not found:
    sys.exit(0)
if sub:
    if not isinstance(val, dict) or sub not in val:
        sys.exit(0)
    val = val[sub]
if val is None:
    print("null")
elif isinstance(val, bool):
    print("true" if val else "false")
elif isinstance(val, (int, float, str)):
    print(val)
else:
    print(json.dumps(val, sort_keys=True))
' "$1" "$2" "${3:-}"
    else
        flat=$(tr -d ' \n\r\t' <"$1" 2>/dev/null || true)
        if [ -n "${3:-}" ]; then
            obj=$(printf '%s' "$flat" | grep -o "\"$2\":{[^}]*}" | head -n 1 || true)
            printf '%s' "$obj" | grep -o "\"$3\":[^,}]*" | head -n 1 | sed 's/^[^:]*://; s/"//g' || true
        else
            printf '%s' "$flat" | grep -o "\"$2\":[^,}]*" | head -n 1 | sed 's/^[^:]*://; s/"//g' || true
        fi
    fi
}

# field EVIDENCE KEY [SUB]: value from `runfoil inspect EVIDENCE --format json`, falling
# back to the evidence file itself when inspect fails or does not show the field.
field() {
    json=$WORK/inspect.json
    if ! "$RUNFOIL" inspect "$1" --format json >"$json" 2>"$WORK/inspect.err"; then
        : >"$json"
    fi
    v=$(extract "$json" "$2" "${3:-}")
    if [ -z "$v" ] && [ -f "$1" ]; then
        v=$(extract "$1" "$2" "${3:-}")
    fi
    printf '%s\n' "$v"
}

# blocked RC STDERR_FILE: stop the gate with status 5 when the tracer is unavailable or
# ptrace is denied, printing Runfoil's exact diagnostic.
blocked() {
    if [ "$1" -ne 5 ]; then
        return 0
    fi
    printf 'runfoil capture exited 5; its diagnostic:\n'
    indent "$2"
    if grep -qiE 'ptrace[ _]denied' "$2"; then
        printf 'BLOCKED: ptrace denied\n'
    else
        printf 'BLOCKED: tracer unavailable or launch failed\n'
    fi
    summary
    exit 5
}

# capture NAME TIMEOUT PROGRAM [ARGS...]: runs `runfoil capture`, sets RC.
capture() {
    name=$1
    tmo=$2
    shift 2
    out=$WORK/$name.json
    rc=0
    if [ -n "$tmo" ]; then
        TMPDIR=$SPOOL "$RUNFOIL" capture -o "$out" --timeout "$tmo" -- "$@" </dev/null \
            >"$WORK/$name.stdout" 2>"$WORK/$name.stderr" || rc=$?
    else
        TMPDIR=$SPOOL "$RUNFOIL" capture -o "$out" -- "$@" </dev/null \
            >"$WORK/$name.stdout" 2>"$WORK/$name.stderr" || rc=$?
    fi
    RC=$rc
    blocked "$rc" "$WORK/$name.stderr"
}

# spool_clean NAME: passes when the private spool parent is empty; otherwise fails, lists
# what was left and empties it for the next case.
spool_clean() {
    left=$(ls -A "$SPOOL")
    if [ -z "$left" ]; then
        pass "$1: no spool directory left behind"
    else
        fail "$1: left behind in the spool parent: $(printf '%s' "$left" | tr '\n' ' ')"
        rm -rf "$SPOOL"
        mkdir "$SPOOL"
    fi
}

# start_background NAME PROGRAM [ARGS...]: starts `runfoil capture` in the background and
# sets BG_PID; waits (up to 20 s) until a new `sleep $SLEEP_ARG` process exists or Runfoil
# exits.
start_background() {
    name=$1
    shift
    bg_before=$(sleepers)
    # The subshell executes the launcher, which executes Runfoil: $! is Runfoil's PID.
    (
        TMPDIR=$SPOOL
        export TMPDIR
        with_default_signals "$RUNFOIL" capture -o "$WORK/$name.json" -- "$@"
    ) </dev/null >"$WORK/$name.stdout" 2>"$WORK/$name.stderr" &
    BG_PID=$!
    tries=0
    while [ -z "$(new_sleepers "$bg_before")" ] && [ "$tries" -lt 20 ] \
        && kill -0 "$BG_PID" 2>/dev/null; do
        sleep 1
        tries=$((tries + 1))
    done
}

# no_new_sleepers NAME BEFORE: passes when no `sleep $SLEEP_ARG` process started after
# BEFORE is left (polling up to 5 s); otherwise fails and kills them (only those: see
# sleepers).
no_new_sleepers() {
    left=$(new_sleepers "$2")
    tries=0
    while [ -n "$left" ] && [ "$tries" -lt 5 ]; do
        sleep 1
        tries=$((tries + 1))
        left=$(new_sleepers "$2")
    done
    if [ -z "$left" ]; then
        pass "$1: no leftover sleep processes from the capture group"
    else
        fail "$1: leftover sleep processes: $left"
        # Do not leave them running.
        for p in $left; do
            kill -KILL "$p" 2>/dev/null || true
        done
    fi
}

verify() {
    # verify NAME
    rc=0
    "$RUNFOIL" verify "$WORK/$1.json" >"$WORK/$1.verify" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        pass "$1: runfoil verify"
    else
        fail "$1: runfoil verify exited $rc"
        indent "$WORK/$1.verify"
    fi
}

# PIDs of live processes that run as the invoking user and whose command line is exactly
# `sleep $SLEEP_ARG` (the gate's own sleepers), space-separated.
sleepers() {
    for d in /proc/[0-9]*; do
        [ -O "$d" ] || continue
        [ -r "$d/cmdline" ] || continue
        c=$(tr '\000' ' ' <"$d/cmdline" 2>/dev/null) || continue
        if [ "$c" = "sleep $SLEEP_ARG " ]; then
            printf '%s ' "${d#/proc/}"
        fi
    done
}

# new_sleepers BEFORE: sleepers not present in BEFORE.
new_sleepers() {
    for p in $(sleepers); do
        case " $1 " in
            *" $p "*) ;;
            *) printf '%s ' "$p" ;;
        esac
    done
}

# PIDs of live processes owned by the invoking user whose command line contains an argument
# inside the private spool parent: the tracers of this gate's captures (their `-o` argument
# is the spool file). Processes of other users are never listed, so never killed.
# Zombies have an empty command line and are not listed.
spool_tracers() {
    for d in /proc/[0-9]*; do
        [ -O "$d" ] || continue
        [ -r "$d/cmdline" ] || continue
        c=$(tr '\000' ' ' <"$d/cmdline" 2>/dev/null) || continue
        case $c in
            *" $SPOOL/"*) printf '%s ' "${d#/proc/}" ;;
        esac
    done
}

# no_spool_tracers NAME: passes when no tracer of this gate's captures is left (polling up
# to 5 s); otherwise fails and kills them.
no_spool_tracers() {
    left=$(spool_tracers)
    tries=0
    while [ -n "$left" ] && [ "$tries" -lt 5 ]; do
        sleep 1
        tries=$((tries + 1))
        left=$(spool_tracers)
    done
    if [ -z "$left" ]; then
        pass "$1: the tracer died with Runfoil"
    else
        fail "$1: tracer processes outlived Runfoil: $left"
        for p in $left; do
            kill -KILL "$p" 2>/dev/null || true
        done
    fi
}

printf 'Runfoil live gate\n'
printf 'binary: %s\n' "$RUNFOIL"
printf 'host: %s %s %s\n' "$(uname -s)" "$(uname -r)" "$(uname -m)"
printf 'workdir: private mktemp directory (removed on exit)\n'

# --- doctor ---------------------------------------------------------------------------
rc=0
"$RUNFOIL" doctor >"$WORK/doctor.out" 2>&1 || rc=$?
printf 'runfoil doctor (exit %s):\n' "$rc"
indent "$WORK/doctor.out"
if [ "$rc" -eq 0 ]; then
    pass "doctor: exit 0"
else
    fail "doctor: exit $rc"
fi
KILL_ON_EXIT=unknown
if "$RUNFOIL" doctor --format json >"$WORK/doctor.json" 2>/dev/null; then
    KILL_ON_EXIT=$(extract "$WORK/doctor.json" supports_kill_on_exit)
fi

# --- (a) /bin/true ---------------------------------------------------------------------
capture true "" /bin/true
check_eq "true: runfoil exit" "$RC" 0
if [ -f "$WORK/true.json" ]; then
    check_eq "true: completion" "$(field "$WORK/true.json" completion)" child_exited
    check_eq "true: child_exit.kind" "$(field "$WORK/true.json" child_exit kind)" exited
    check_eq "true: child_exit.code" "$(field "$WORK/true.json" child_exit code)" 0
    verify true
else
    fail "true: no evidence written"
    indent "$WORK/true.stderr"
fi
spool_clean true

# --- (b) non-zero exit -------------------------------------------------------------------
capture exit7 "" sh -c 'exit 7'
check_eq "exit7: runfoil exit" "$RC" 0
if [ -f "$WORK/exit7.json" ]; then
    check_eq "exit7: completion" "$(field "$WORK/exit7.json" completion)" child_exited
    check_eq "exit7: child_exit.kind" "$(field "$WORK/exit7.json" child_exit kind)" exited
    check_eq "exit7: child_exit.code" "$(field "$WORK/exit7.json" child_exit code)" 7
    verify exit7
else
    fail "exit7: no evidence written"
    indent "$WORK/exit7.stderr"
fi
spool_clean exit7

# --- (c) timeout with a descendant -----------------------------------------------------
before=$(sleepers)
capture timeout 2 sh -c "sleep $SLEEP_ARG & sleep $SLEEP_ARG"
check_eq "timeout: runfoil exit" "$RC" 4
if [ -f "$WORK/timeout.json" ]; then
    check_eq "timeout: completion" "$(field "$WORK/timeout.json" completion)" timeout
    verify timeout
else
    fail "timeout: no partial evidence written"
    indent "$WORK/timeout.stderr"
fi
no_new_sleepers timeout "$before"
spool_clean timeout

# --- (d) SIGQUIT (Ctrl-\) is handled like SIGINT ---------------------------------------
before=$(sleepers)
if [ -z "$LAUNCHER" ]; then
    fail "quit: not run: needs GNU env --default-signal or python3 to start a background capture whose SIGQUIT is not ignored"
else
    printf 'quit: background capture started through %s with SIGINT and SIGQUIT at their default action\n' "$LAUNCHER"
    start_background quit sleep "$SLEEP_ARG"
    kill -QUIT "$BG_PID" 2>/dev/null || true
    rc=0
    wait "$BG_PID" || rc=$?
    blocked "$rc" "$WORK/quit.stderr"
    check_eq "quit: runfoil exit" "$rc" 4
    if [ -f "$WORK/quit.json" ]; then
        check_eq "quit: completion" "$(field "$WORK/quit.json" completion)" interrupted
        verify quit
    else
        fail "quit: no partial evidence written"
        indent "$WORK/quit.stderr"
    fi
    no_new_sleepers quit "$before"
    spool_clean quit
fi

# --- (e) SIGKILL: the tracer dies with Runfoil; the next capture removes the spool -------
before=$(sleepers)
start_background killed sleep "$SLEEP_ARG"
if [ -z "$(spool_tracers)" ]; then
    fail "killed: no running tracer found before Runfoil was killed"
fi
kill -KILL "$BG_PID" 2>/dev/null || true
# Reap Runfoil so that its process ID no longer exists.
wait "$BG_PID" 2>/dev/null || true
no_spool_tracers killed
if [ "$KILL_ON_EXIT" = true ]; then
    no_new_sleepers killed "$before"
else
    printf 'SKIP: killed: the tracer does not support --kill-on-exit, so traced processes may outlive it\n'
    for p in $(new_sleepers "$before"); do
        kill -KILL "$p" 2>/dev/null || true
    done
fi
if [ -n "$(ls -A "$SPOOL")" ]; then
    printf 'note: the killed capture left its spool directory, as documented\n'
fi
capture after_kill "" /bin/true
check_eq "after_kill: runfoil exit" "$RC" 0
spool_clean "after_kill (stale spool of the killed capture removed)"

summary
if [ "$FAILED" -eq 0 ]; then
    printf 'RESULT: PASS\n'
    exit 0
fi
printf 'RESULT: FAIL\n'
exit 1
