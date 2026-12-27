#!/usr/bin/env bash
# bash, not sh: the per-test memory cap below is `ulimit -v`, which POSIX sh does not define.
# Under dash the cap silently did nothing while the shebang claimed the script was portable.
# `bash tests/run.sh python3` is how CI and the README invoke it either way.
# RAM-safe unit-test runner for Maltrail.
#
# Each test file is run in its own interpreter under a hard address-space cap (ulimit -v) and a
# wall-clock timeout: the optional `cryptography` accel can balloon RSS and OOM the host, so NEVER
# run these uncapped. Usage: tests/run.sh [python3 ...]   (default: python3)
#
# Python 2 is no longer supported: the vendored `six`/`odict` shims and every PY2 branch were
# removed in 3.0, and the current sensor is Rust. Running the suite under python2 would only
# report syntax errors for Python 3 code.

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
MEM_KB=3000000          # ~3 GB address-space cap per interpreter. node alone reserves 1.3 GB
TIMEOUT=300             # seconds per test file

TESTS="test_addr test_assemble test_common test_datatype test_ignore test_config test_settings test_trailsdict test_trailbuild test_quic_sni test_tls_intel test_httpd test_logd test_meta test_listing test_password test_geo test_reference test_doctests test_enums test_options test_doctor test_drop test_confidence test_adversarial test_frontend test_update test_debug_artifacts test_check_trails test_check_data test_detect_test test_smoke test_alert test_severity_parity test_colorized test_compat test_redistribution test_refs test_refnet test_logfmt test_version_sync test_workflows test_seam test_feeds test_stale_docs test_notify test_verdict test_webconfig test_community test_release"

# A test file that is not in TESTS is not run by this script or by CI, and nothing else would ever
# say so - it just sits there passing locally and covering nothing. Fail instead.
missing=""
for f in "$HERE"/test_*.py; do
    [ -f "$f" ] || continue
    name=$(basename "$f" .py)
    case " $TESTS " in *" $name "*) ;; *) missing="$missing $name" ;; esac
done
if [ -n "$missing" ]; then
    echo "[!] test file(s) not listed in TESTS (tests/run.sh):$missing"
    exit 1
fi

if [ "$#" -gt 0 ]; then
    PYS="$*"
else
    # One name, so no loop. It iterated a list back when there was a python2 to try as well.
    PYS=""
    command -v python3 >/dev/null 2>&1 && PYS="python3"
fi

rc=0
for py in $PYS; do
    echo "============================================================"
    echo "== $($py --version 2>&1)"
    echo "============================================================"
    # single-source py2/py3 guard: every core module + entrypoint must PARSE on this interpreter, even
    # ones no test imports (a py3-only construct in such a module ships silently and breaks that runtime)
    printf '%-18s ' "compile-all"
    cout=$( (ulimit -v "$MEM_KB"; timeout "$TIMEOUT" "$py" - "$HERE/.." <<'PYEOF' 2>&1
import sys, os, glob, py_compile
root = sys.argv[1]; bad = 0
files = glob.glob(os.path.join(root, "core", "*.py")) + \
        [os.path.join(root, f) for f in ("server.py",) if os.path.isfile(os.path.join(root, f))]
for f in files:
    try:
        py_compile.compile(f, doraise=True)
    except Exception as e:
        print("FAIL %s: %s" % (f, e)); bad += 1
print("OK %d modules" % len(files) if not bad else "%d FAILURES" % bad)
PYEOF
) )
    if printf '%s' "$cout" | grep -qE '^OK [0-9]+ modules$'; then
        echo "PASS ($cout)"
    else
        echo "FAIL"; printf '%s\n' "$cout" | tail -20; rc=1
    fi
    for t in $TESTS; do
        printf '%-18s ' "$t"
        out=$( (ulimit -v "$MEM_KB"; timeout "$TIMEOUT" "$py" "$HERE/$t.py" 2>&1) )
        if printf '%s' "$out" | grep -qE '^OK( \(skipped=[0-9]+\))?$'; then
            ran=$(printf '%s' "$out" | grep -oE 'Ran [0-9]+ tests' | head -1)
            echo "PASS ($ran)"
        else
            echo "FAIL"
            printf '%s\n' "$out" | tail -20
            rc=1
        fi
    done
done

# Frontend guard: a syntax typo in the dashboard JS ships silently and breaks the WHOLE UI (no Python
# test can catch it). If a JS engine is available, syntax-check the hand-written frontend files. Skips
# cleanly (not a failure) when neither node nor a fallback is installed, and never checks minified vendor code.
JS_ENGINE=""
for e in node nodejs; do command -v "$e" >/dev/null 2>&1 && { JS_ENGINE="$e"; break; }; done
echo "============================================================"
echo "== frontend JS syntax"
echo "============================================================"
if [ -n "$JS_ENGINE" ]; then
    for f in "$HERE/../html/js/main.js" "$HERE/../html/js/demo.js"; do
        [ -f "$f" ] || continue
        name=$(basename "$f")
        printf '%-18s ' "$name"
        if err=$("$JS_ENGINE" --check "$f" 2>&1); then
            echo "PASS (syntax)"
        else
            echo "FAIL"
            printf '%s\n' "$err" | tail -20
            rc=1
        fi
    done
else
    echo "(skipped: no node/nodejs found)"
fi

exit $rc
