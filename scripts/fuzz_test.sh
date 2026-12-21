#!/bin/bash

# Copyright © 2026 Meroxa, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Tests scripts/fuzz.sh against replayed `go test -fuzz` outputs: the engine's
# shutdown error passes, every real finding fails. Run by `make fuzz`.

set -uo pipefail

script="$(cd "$(dirname "$0")" && pwd)/fuzz.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work" || exit 1

# The stub go command answers `go env GOVERSION` with $STUB_GOVERSION. For
# `go test`, it prints $STUB_OUT, writes $STUB_WRITE if set (as the engine does
# with a crasher) and exits with $STUB_RC; for the exec-count rerun (the
# -fuzztime 123456x that check sets as FUZZRERUN) it uses $STUB_RERUN_OUT, $STUB_RERUN_WRITE and
# $STUB_RERUN_RC instead, and records that the rerun happened.
cat > stub-go <<'EOF2'
#!/bin/bash
if [ "$1" = env ]; then
	echo "$STUB_GOVERSION"
	exit 0
fi
case "${@: -1}" in
123456x)
	touch rerun-ran
	o=$STUB_RERUN_OUT w=${STUB_RERUN_WRITE:-} r=$STUB_RERUN_RC
	;;
*)
	o=$STUB_OUT w=${STUB_WRITE:-} r=$STUB_RC
	;;
esac
printf '%s\n' "$o"
if [ -n "$w" ]; then
	mkdir -p "$(dirname "$w")" && echo 'go test fuzz v1' > "$w"
fi
exit "$r"
EOF2
chmod +x stub-go

failed=0
# check <name> <want: 0 or nonzero> <want rerun: yes or no> <fuzztime> <rc> <output> [file to write]
# Each case starts from the defaults below; set GOV, RERUN_RC, RERUN_OUT or
# RERUN_WRITE before a call to change them for that call.
check() {
	local name=$1 want=$2 want_rerun=$3 fuzztime=$4
	rm -rf p rerun-ran
	mkdir -p p
	STUB_GOVERSION=${GOV:-go1.26.11} \
		STUB_RERUN_RC=${RERUN_RC:-0} STUB_RERUN_OUT=${RERUN_OUT:-PASS} STUB_RERUN_WRITE=${RERUN_WRITE:-} \
		STUB_RC=$5 STUB_OUT=$6 STUB_WRITE=${7:-} FUZZRERUN=123456x GO=./stub-go "$script" ./p FuzzX "$fuzztime" >/dev/null 2>&1
	local got=$? rerun=no
	[ -f rerun-ran ] && rerun=yes
	if { [ "$want" = 0 ] && [ "$got" -ne 0 ]; } || { [ "$want" != 0 ] && [ "$got" -eq 0 ]; } || [ "$rerun" != "$want_rerun" ]; then
		echo "FAIL: $name: exit $got (want $want), rerun $rerun (want $want_rerun)"
		failed=1
	else
		echo "ok:   $name"
	fi
	unset GOV RERUN_RC RERUN_OUT RERUN_WRITE
}

progress='fuzz: elapsed: 30s, execs: 3835322 (0/sec), new interesting: 24 (total: 26)'
deadline="$progress
--- FAIL: FuzzX (30.10s)
    context deadline exceeded
FAIL
FAIL	example.com/p	30.100s"
crasher='p/testdata/fuzz/FuzzX/0123abcd'

check "clean run" 0 no 30s 0 "$progress
PASS"
check "engine shutdown error on go1.26.11, rerun passes (#17)" 0 yes 30s 1 "$deadline"
GOV=go1.25.13 check "engine shutdown error on go1.25.13, rerun passes" 0 yes 30s 1 "$deadline"
RERUN_RC=1 RERUN_OUT="--- FAIL: FuzzX (40.00s)
    fuzzing process hung or terminated unexpectedly: exit status 2
FAIL" check "deadline error, rerun fails" nonzero yes 30s 1 "$deadline"
RERUN_WRITE=$crasher check "deadline error, rerun writes an input" nonzero yes 30s 1 "$deadline"
GOV=go1.26.12 check "deadline error on go1.26.12 (fixed): no tolerance" nonzero no 30s 1 "$deadline"
GOV=go1.27.0 check "deadline error on go1.27.0 (fixed): no tolerance" nonzero no 30s 1 "$deadline"
GOV=go1.28rc1 check "deadline error on an unparsed version: no tolerance" nonzero no 30s 1 "$deadline"
GOV=devel check "deadline error on a devel toolchain: no tolerance" nonzero no 30s 1 "$deadline"
check "shutdown error hiding a crasher being minimized" nonzero no 30s 1 "$deadline" "$crasher"
check "new input on a passing run" nonzero no 30s 0 "$progress
PASS" "$crasher"
check "failing input" nonzero no 30s 1 "--- FAIL: FuzzX (2.01s)
    --- FAIL: FuzzX (0.00s)
        x_test.go:10: framer did not return within 5s: it hangs on this input

    Failing input written to testdata/fuzz/FuzzX/0123abcd
    To re-run:
    go test -run=FuzzX/0123abcd
FAIL"
check "panic" nonzero no 30s 2 "panic: runtime error: index out of range
goroutine 1 [running]:"
check "hung input" nonzero no 30s 1 "--- FAIL: FuzzX (40.00s)
    fuzzing process hung or terminated unexpectedly: exit status 2
FAIL"
check "deadline before -fuzztime ended" nonzero no 30s 1 "--- FAIL: FuzzX (12.00s)
    context deadline exceeded
FAIL"
check "deadline with an exec count" nonzero no 1000x 1 "--- FAIL: FuzzX (30.10s)
    context deadline exceeded
FAIL"
check "deadline plus another failure line" nonzero no 30s 1 "--- FAIL: FuzzX (30.10s)
    context deadline exceeded
    x_test.go:10: boom
FAIL"
check "build failure" nonzero no 30s 1 "# example.com/p
./x.go:3:1: syntax error
FAIL	example.com/p [build failed]"

exit $failed
