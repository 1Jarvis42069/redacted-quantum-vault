#!/usr/bin/env python3
"""Mutation check of the guards in src/*.rs (every file but tests.rs). Each `// guard: NAME` line's `if` (the line above) is turned off
(`if false && (...)`). The mutant must compile, and at least one test must fail (killed). Runs in a scratch copy;
the repo is never edited. Writes results/mutations.json in the repo."""
import json, os, re, shutil, subprocess, sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORK = REPO + "-mut"
ENV = dict(os.environ, RUST_LOG="error")

def sh(cmd, cwd):
    r = subprocess.run(cmd, cwd=cwd, shell=True, capture_output=True, text=True, env=ENV)
    return r.returncode, r.stdout + r.stderr

def build_and_test(cwd):
    rc, out = sh("cargo build-sbf --offline --manifest-path Cargo.toml --sbf-out-dir target/deploy", cwd)
    if rc != 0:
        return "compile-error", out[-2000:], []
    rc, out = sh("cargo test --offline --lib", cwd)
    failed = re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)
    if rc == 0:
        return "pass", "", []
    if not failed:
        return "test-build-error", out[-2000:], []
    return "fail", "", failed

if os.path.exists(WORK):
    shutil.rmtree(WORK)
shutil.copytree(REPO, WORK, ignore=shutil.ignore_patterns(".git"))
SRC = sorted(f for f in os.listdir(os.path.join(WORK, "src")) if f.endswith(".rs") and f != "tests.rs")

status, _, _ = build_and_test(WORK)
assert status == "pass", "baseline must pass before mutating"

results, names = [], set()
for f in SRC:
    src_path = os.path.join(WORK, "src", f)
    orig = open(src_path).read()
    lines = orig.split("\n")
    for i, line in enumerate(lines):
        m = re.search(r"// guard: (\S+)", line)
        if not m:
            continue
        name, cond = m.group(1), lines[i - 1]
        assert name not in names, f"duplicate guard name {name}"
        names.add(name)
        cm = re.match(r"^(\s*(?:\} else )?)if (.*) \{$", cond)
        assert cm, f"guard {name}: line above is not a one-line `if`: {cond!r}"
        mutated = lines[:]
        mutated[i - 1] = f"{cm.group(1)}if false && ({cm.group(2)}) {{"
        open(src_path, "w").write("\n".join(mutated))
        status, log, failed = build_and_test(WORK)
        verdict = {"fail": "killed", "pass": "SURVIVED"}.get(status, status)
        results.append({"guard": name, "file": f"src/{f}", "line": i, "verdict": verdict, "failing_tests": failed, "log": log})
        print(f"{name:28} {verdict:10} {', '.join(failed)}", flush=True)
        open(src_path, "w").write(orig)

status, _, _ = build_and_test(WORK)
print(f"restored baseline: {status}; {sum(r['verdict'] == 'killed' for r in results)}/{len(results)} killed")
os.makedirs(os.path.join(REPO, "results"), exist_ok=True)
json.dump({"mutants": results, "restored_baseline": status}, open(os.path.join(REPO, "results/mutations.json"), "w"), indent=1)
sys.exit(0 if status == "pass" and all(r["verdict"] == "killed" for r in results) else 1)
