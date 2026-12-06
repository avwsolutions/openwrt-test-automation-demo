#!/usr/bin/env python3
"""
YAML-driven functional tests for an OpenWrt router running in a container.

Per test case:  precheck -> setup (uci batch, commands, apply) -> checks -> teardown
Teardown always restores /etc/config from a snapshot taken once the stack is
ready and re-applies the touched services, so test cases are independent.

Exit codes: 0 all passed, 1 test failures, 2 environment not ready / usage error.
"""
from __future__ import annotations

import argparse
import re
import shlex
import shutil
import string
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: pip install pyyaml")

HERE = Path(__file__).resolve().parent
BASELINE = "/tmp/owrt-test-baseline.tgz"
# Runtime state compared before/after each test (nft counters stripped).
RUNTIME_FINGERPRINT = (
    "{ nft list ruleset | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'; "
    "ip -4 route show table all | sort; } | md5sum"
)
SERVICE_ACTION = re.compile(r"^[A-Za-z0-9_.-]+ (reload|restart|start|stop|enable|disable)$")


# --------------------------------------------------------------------------- engine
class Engine:
    """Runs commands in containers via `podman exec` / `docker exec`."""

    def __init__(self, binary: str, containers: dict[str, str]):
        self.binary = binary
        self.containers = containers

    def exec(self, target: str, cmd: str, stdin: str | None = None, timeout: float = 60):
        name = self.containers.get(target, target)
        args = [self.binary, "exec"]
        if stdin is not None:
            args.append("-i")
        args += [name, "sh", "-c", cmd]
        try:
            p = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 124, "", f"command timed out after {timeout}s"
        return p.returncode, p.stdout, p.stderr


# --------------------------------------------------------------------------- helpers
def render(obj, variables: dict):
    """Substitute ${var} placeholders recursively."""
    if isinstance(obj, str):
        return string.Template(obj).safe_substitute(variables)
    if isinstance(obj, list):
        return [render(o, variables) for o in obj]
    if isinstance(obj, dict):
        return {k: render(v, variables) for k, v in obj.items()}
    return obj


def normalize(obj):
    """YAML 1.1 parses the key `on:` as boolean True; map it back to "on"."""
    if isinstance(obj, list):
        return [normalize(o) for o in obj]
    if isinstance(obj, dict):
        return {("on" if k is True else k): normalize(v) for k, v in obj.items()}
    return obj


def load_yaml(text: str):
    return normalize(yaml.safe_load(text))


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def short(text: str, limit: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


class StepError(Exception):
    pass


# --------------------------------------------------------------------------- checks
@dataclass
class Outcome:
    ok: bool
    detail: str


def check_http(eng: Engine, c: dict) -> Outcome:
    timeout = c.get("timeout", 3)
    exp = c.get("expect") or {}
    cmd = f"curl -sS -m {timeout} -w '\\n%{{http_code}}' {shlex.quote(str(c['url']))}"
    rc, out, err = eng.exec(c["from"], cmd, timeout=timeout + 15)
    reachable = rc == 0
    if exp.get("reachable", True) is False:
        return Outcome(not reachable, "unreachable" if not reachable else "reachable (expected unreachable)")
    if not reachable:
        return Outcome(False, f"unreachable: {short(err) or f'curl exit {rc}'}")
    body, _, code = out.rpartition("\n")
    status = int(code) if code.strip().isdigit() else 0
    problems = []
    if "status" in exp and status != int(exp["status"]):
        problems.append(f"status {status} != {exp['status']}")
    for s in as_list(exp.get("body_contains")):
        if str(s) not in body:
            problems.append(f"body lacks {str(s)!r}")
    for s in as_list(exp.get("body_not_contains")):
        if str(s) in body:
            problems.append(f"body contains {str(s)!r}")
    return Outcome(not problems, "; ".join(problems) if problems else f"HTTP {status}")


def check_tcp(eng: Engine, c: dict) -> Outcome:
    """expect: open | closed (refused or filtered) | refused (RST, e.g. REJECT) | filtered (timeout, e.g. DROP)"""
    timeout = c.get("timeout", 3)
    want = str(c.get("expect", "open"))
    if want not in {"open", "closed", "refused", "filtered"}:
        return Outcome(False, f"invalid tcp expectation {want!r}")
    cmd = f"nc -vz -w {timeout} {shlex.quote(str(c['host']))} {int(c['port'])}"
    rc, out, err = eng.exec(c["from"], cmd, timeout=timeout + 15)
    text = (out + err).lower()
    state = "open" if rc == 0 else "refused" if "refused" in text else "filtered"
    ok = state == want or (want == "closed" and state != "open")
    return Outcome(ok, f"{state} (expected {want})")


def check_ping(eng: Engine, c: dict) -> Outcome:
    timeout = c.get("timeout", 2)
    want = str(c.get("expect", "reachable"))
    rc, _, _ = eng.exec(c["from"], f"ping -c 1 -W {timeout} {shlex.quote(str(c['host']))}", timeout=timeout + 15)
    state = "reachable" if rc == 0 else "unreachable"
    return Outcome(state == want, f"{state} (expected {want})")


def check_command(eng: Engine, c: dict) -> Outcome:
    rc, out, err = eng.exec(c.get("on", "router"), str(c["cmd"]), timeout=c.get("timeout", 30))
    exp = c.get("expect") or {}
    problems = []
    want_rc = exp.get("exit_code", 0)
    if want_rc is not None and rc != int(want_rc):
        problems.append(f"exit {rc} != {want_rc}" + (f" ({short(err, 200)})" if err.strip() else ""))
    for s in as_list(exp.get("stdout_contains")):
        if str(s) not in out:
            problems.append(f"stdout lacks {str(s)!r}")
    for s in as_list(exp.get("stdout_not_contains")):
        if str(s) in out:
            problems.append(f"stdout contains {str(s)!r}")
    if "stdout_matches" in exp and not re.search(str(exp["stdout_matches"]), out, re.M):
        problems.append(f"stdout does not match /{exp['stdout_matches']}/")
    if "stdout_equals" in exp and out.strip() != str(exp["stdout_equals"]).strip():
        problems.append(f"stdout {short(out, 120)!r} != {str(exp['stdout_equals'])!r}")
    return Outcome(not problems, "; ".join(problems) if problems else f"exit {rc}")


def check_uci(eng: Engine, c: dict) -> Outcome:
    rc, out, _ = eng.exec(c.get("on", "router"), f"uci -q get {shlex.quote(str(c['key']))}")
    if c.get("expect_absent"):
        return Outcome(rc != 0, "absent" if rc != 0 else f"present: {out.strip()!r}")
    if rc != 0:
        return Outcome(False, f"{c['key']} not set")
    got, want = out.strip(), str(c.get("expect", "")).strip()
    return Outcome(got == want, f"{c['key']}={got!r}" + ("" if got == want else f" (expected {want!r})"))


CHECKS = {"http": check_http, "tcp": check_tcp, "ping": check_ping, "command": check_command, "uci": check_uci}


def describe(c: dict) -> str:
    if c.get("name"):
        return str(c["name"])
    t = c.get("type")
    if t == "http":
        return f"http {c.get('from')} -> {c.get('url')}"
    if t == "tcp":
        return f"tcp {c.get('from')} -> {c.get('host')}:{c.get('port')} {c.get('expect', 'open')}"
    if t == "ping":
        return f"ping {c.get('from')} -> {c.get('host')} {c.get('expect', 'reachable')}"
    if t == "uci":
        return f"uci {c.get('key')} == {c.get('expect')}"
    return f"{t} [{c.get('on', 'router')}] {short(str(c.get('cmd', '')), 60)}"


def run_check(eng: Engine, c: dict) -> Outcome:
    fn = CHECKS.get(c.get("type"))
    if fn is None:
        return Outcome(False, f"unknown check type {c.get('type')!r} (use one of {', '.join(CHECKS)})")
    attempts = max(1, int(c.get("retries", 3)))
    interval = float(c.get("interval", 1))
    res = Outcome(False, "not run")
    for i in range(attempts):
        try:
            res = fn(eng, c)
        except KeyError as e:
            return Outcome(False, f"missing field {e}")
        if res.ok:
            return res
        if i < attempts - 1:
            time.sleep(interval)
    if attempts > 1:
        res.detail += f" [after {attempts} attempts]"
    return res


# --------------------------------------------------------------------------- results
@dataclass
class CheckResult:
    phase: str
    name: str
    ok: bool
    detail: str
    seconds: float


@dataclass
class CaseResult:
    case_id: str
    title: str
    checks: list[CheckResult] = field(default_factory=list)
    error: str | None = None
    warning: str | None = None
    skipped: str | None = None
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return self.skipped is not None or (self.error is None and all(c.ok for c in self.checks))


# --------------------------------------------------------------------------- suite
class Suite:
    def __init__(self, eng: Engine, topo: dict, reports: Path, strict_teardown: bool):
        self.eng = eng
        self.topo = topo
        self.vars = {k: str(v) for k, v in (topo.get("vars") or {}).items()}
        self.reports = reports
        self.strict_teardown = strict_teardown
        self.fingerprint = ""

    # -- environment
    def wait_ready(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        for probe in render(self.topo.get("ready") or [], self.vars):
            on, cmd = probe.get("on", "router"), probe["cmd"]
            while True:
                rc, out, err = self.eng.exec(on, cmd, timeout=30)
                if rc == 0:
                    print(f"  ready  [{on}] {short(cmd, 70)}")
                    break
                if time.monotonic() > deadline:
                    raise StepError(f"not ready after {timeout:.0f}s: [{on}] {cmd}: {short(err or out) or f'exit {rc}'}")
                time.sleep(2)

    def snapshot(self) -> None:
        self._router(f"rm -f {BASELINE} && tar -czf {BASELINE} -C / etc/config", "snapshot /etc/config")
        self.fingerprint = self._router(RUNTIME_FINGERPRINT, "fingerprint runtime state")

    def _router(self, cmd: str, what: str, stdin: str | None = None, timeout: float = 120) -> str:
        rc, out, err = self.eng.exec("router", cmd, stdin=stdin, timeout=timeout)
        if rc != 0:
            raise StepError(f"{what} failed (exit {rc}): {short(err or out)}")
        return out

    def _step(self, step, what: str) -> None:
        on, cmd = ("router", step) if isinstance(step, str) else (step.get("on", "router"), step["cmd"])
        rc, out, err = self.eng.exec(on, str(cmd), timeout=120)
        if rc != 0:
            raise StepError(f"{what} [{on}] {short(str(cmd), 80)} failed (exit {rc}): {short(err or out)}")

    def _apply(self, actions: list) -> None:
        for action in actions:
            action = " ".join(str(action).split())
            if not SERVICE_ACTION.match(action):
                raise StepError(f"invalid apply entry {action!r}; expected '<service> reload|restart|...'")
            svc, verb = action.split()
            self._router(f"/etc/init.d/{svc} {verb}", f"apply '{action}'")

    # -- phases
    def setup(self, s: dict) -> None:
        uci_lines = as_list(s.get("uci"))
        if uci_lines:
            script = "\n".join(str(line) for line in uci_lines) + "\n"
            rc, out, err = self.eng.exec("router", "uci batch && uci commit", stdin=script)
            if rc != 0 or err.strip():
                raise StepError(f"uci batch failed: {short(err or out) or f'exit {rc}'}")
        for step in as_list(s.get("commands")):
            self._step(step, "setup command")
        self._apply(as_list(s.get("apply")))
        time.sleep(float(s.get("settle", 1)))

    def teardown(self, case: dict) -> str | None:
        setup, td = case.get("setup") or {}, case.get("teardown") or {}
        self._router(f"rm -rf /tmp/.uci /etc/config && tar -xzf {BASELINE} -C /", "restore /etc/config")
        for step in as_list(td.get("commands")):
            self._step(step, "teardown command")
        actions = list(dict.fromkeys(as_list(setup.get("apply")) + as_list(td.get("apply"))))
        self._apply(actions)
        time.sleep(float(td.get("settle", setup.get("settle", 1))))
        if self.fingerprint:
            for _ in range(5):
                if self._router(RUNTIME_FINGERPRINT, "fingerprint runtime state") == self.fingerprint:
                    return None
                time.sleep(1)
            return "runtime state (nft ruleset / routes) differs from baseline after teardown"
        return None

    def diagnostics(self, case_id: str) -> Path | None:
        entries = render(self.topo.get("diagnostics") or [], self.vars)
        if not entries:
            return None
        path = self.reports / "diag" / f"{case_id}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w") as fh:
            for d in entries:
                on = d.get("on", "router")
                rc, out, err = self.eng.exec(on, d["cmd"], timeout=30)
                fh.write(f"===== [{on}] {d['cmd']} (exit {rc})\n{out}{err}\n")
        return path

    def _checks(self, phase: str, checks: list, result: CaseResult) -> None:
        for c in checks:
            t0 = time.monotonic()
            out = run_check(self.eng, c)
            cr = CheckResult(phase, describe(c), out.ok, out.detail, time.monotonic() - t0)
            result.checks.append(cr)
            mark = "PASS" if cr.ok else "FAIL"
            label = f"{phase}: " if phase != "check" else ""
            print(f"    [{mark}] {label}{cr.name} -- {cr.detail}")

    def run_case(self, case_id: str, raw: dict) -> CaseResult:
        case = render(raw, self.vars)
        result = CaseResult(case_id, str(case.get("name", case_id)))
        print(f"\n> {case_id}: {result.title}")
        if case.get("skip"):
            result.skipped = str(case["skip"])
            print(f"    [SKIP] {result.skipped}")
            return result
        t0 = time.monotonic()
        try:
            self._checks("precheck", as_list(case.get("precheck")), result)
            if result.ok:
                self.setup(case.get("setup") or {})
                self._checks("check", as_list(case.get("checks")), result)
        except StepError as e:
            result.error = str(e)
            print(f"    [ERROR] {e}")
        finally:
            if not result.ok:
                diag = self.diagnostics(case_id)
                if diag:
                    print(f"    diagnostics: {diag}")
            try:
                warning = self.teardown(case)
                if warning:
                    if self.strict_teardown:
                        result.error = result.error or warning
                        print(f"    [ERROR] {warning}")
                    else:
                        result.warning = warning
                        print(f"    [WARN] {warning}")
            except StepError as e:
                result.error = result.error or f"teardown: {e}"
                print(f"    [ERROR] teardown: {e}")
        result.seconds = time.monotonic() - t0
        return result


# --------------------------------------------------------------------------- io
def load_cases(paths: list[Path]) -> list[tuple[str, dict]]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(list(p.glob("*.yaml")) + list(p.glob("*.yml")))
        elif p.is_file():
            files.append(p)
        else:
            raise SystemExit(f"no such test file or directory: {p}")
    cases = []
    for f in files:
        docs = [normalize(d) for d in yaml.safe_load_all(f.read_text()) if d]
        for i, doc in enumerate(docs):
            if not isinstance(doc, dict):
                raise SystemExit(f"{f}: each YAML document must be a mapping")
            cases.append((f.stem if len(docs) == 1 else f"{f.stem}-{i + 1}", doc))
    return cases


def write_junit(path: Path, results: list[CaseResult], env_error: str | None = None) -> None:
    root = ET.Element("testsuites", name="openwrt-functional")
    if env_error:
        ts = ET.SubElement(root, "testsuite", name="environment", tests="1", failures="0", errors="1")
        tc = ET.SubElement(ts, "testcase", classname="environment", name="stack ready")
        ET.SubElement(tc, "error", message=env_error)
    for r in results:
        failures = sum(1 for c in r.checks if not c.ok)
        ts = ET.SubElement(
            root, "testsuite", name=r.case_id, tests=str(max(1, len(r.checks))),
            failures=str(failures), errors="1" if r.error else "0",
            skipped="1" if r.skipped else "0", time=f"{r.seconds:.2f}",
        )
        if r.skipped:
            tc = ET.SubElement(ts, "testcase", classname=r.case_id, name=r.title)
            ET.SubElement(tc, "skipped", message=r.skipped)
            continue
        if r.error:
            tc = ET.SubElement(ts, "testcase", classname=r.case_id, name="setup/teardown")
            ET.SubElement(tc, "error", message=r.error)
        for c in r.checks:
            tc = ET.SubElement(ts, "testcase", classname=r.case_id, name=f"[{c.phase}] {c.name}", time=f"{c.seconds:.2f}")
            if not c.ok:
                ET.SubElement(tc, "failure", message=c.detail)
        if r.warning:
            ET.SubElement(ts, "system-err").text = r.warning
    path.parent.mkdir(parents=True, exist_ok=True)
    ET.indent(root)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", type=Path, help="test files or directories (default: tests/cases)")
    ap.add_argument("--topology", type=Path, default=HERE / "topology.yaml")
    ap.add_argument("--engine", default="auto", help="podman, docker or auto (default)")
    ap.add_argument("-k", dest="keyword", help="only run tests whose id or name contains this text")
    ap.add_argument("--junit", type=Path, help="write a JUnit XML report to this path")
    ap.add_argument("--reports-dir", type=Path, default=Path("reports"))
    ap.add_argument("--ready-timeout", type=float, default=180)
    ap.add_argument("--fail-fast", action="store_true", help="stop after the first failing test")
    ap.add_argument("--strict-teardown", action="store_true",
                    help="fail a test when runtime state differs from the baseline after teardown")
    ap.add_argument("--list", action="store_true", help="list tests and exit")
    args = ap.parse_args(argv)

    cases = load_cases(args.paths or [HERE / "cases"])
    if args.keyword:
        kw = args.keyword.lower()
        cases = [(cid, c) for cid, c in cases if kw in cid.lower() or kw in str(c.get("name", "")).lower()]
    if args.list:
        for cid, c in cases:
            print(f"{cid:28} {c.get('name', '')}")
        return 0
    if not cases:
        print("no tests selected", file=sys.stderr)
        return 2

    engine = args.engine
    if engine == "auto":
        engine = "podman" if shutil.which("podman") else "docker"
    topo = load_yaml(args.topology.read_text()) or {}
    suite = Suite(Engine(engine, topo.get("containers") or {}), topo, args.reports_dir, args.strict_teardown)

    print(f"Waiting for the test stack ({engine}) ...")
    try:
        suite.wait_ready(args.ready_timeout)
        suite.snapshot()
    except StepError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        if args.junit:
            write_junit(args.junit, [], env_error=str(e))
        return 2

    results: list[CaseResult] = []
    t0 = time.monotonic()
    for cid, case in cases:
        results.append(suite.run_case(cid, case))
        if args.fail_fast and not results[-1].ok:
            break

    passed = sum(1 for r in results if r.ok and not r.skipped)
    skipped = sum(1 for r in results if r.skipped)
    failed = [r for r in results if not r.ok]
    print(f"\n{passed} passed, {len(failed)} failed, {skipped} skipped in {time.monotonic() - t0:.1f}s")
    for r in failed:
        print(f"  FAILED {r.case_id}: {r.error or '; '.join(c.name for c in r.checks if not c.ok)}")
    if args.junit:
        write_junit(args.junit, results)
        print(f"JUnit report: {args.junit}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
