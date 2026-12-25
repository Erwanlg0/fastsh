"""Compare two fastsh builds on the same Windows search fixtures via stdio MCP."""

import argparse
import ctypes
import json
import os
import subprocess
import tempfile
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median


def block(rows, hits):
    codes = (200, 201, 301, 400, 404, 500)
    lines = []
    for i in range(rows):
        query = "X" * 30 if i < hits else "abc_123"
        row = f"host=127.0.0.1 method=GET status={codes[i % 6]} query={query}"
        lines.append(row.ljust(89, ".") + "\n")
    return "".join(lines).encode("ascii")


def fixtures(root, quick):
    for folder in ("small", "logs", "empty"):
        (root / folder).mkdir()
    # Sparse hits keep the result small enough to validate every file and count.
    small_regex, small_fixed = [], []
    for i in range(100 if quick else 10_000):
        name = f"small/s{i:05}.txt"
        if i % 500 == 0:
            small_regex.append(f"{name}:1")
            data = "X" * 30
        elif i % 500 == 1:
            small_fixed.append(f"{name}:1")
            data = "status=500"
        else:
            data = "status=200"
        (root / name).write_bytes((data + "\n").encode("ascii"))

    # Issue #286. Even quick mode stays above the 512 KiB file cache limit.
    repeats = 1 if quick else 166
    body = block(6000, 0)
    headers = {n: block(4000, n) for n in (74, 75)}
    large_regex, large_fixed = [], []
    for i in range(24):
        name = f"logs/a{i:02}.log"
        hits = 75 if i < 9 else 74
        large_regex.append(f"{name}:{hits}")
        large_fixed.append(f"{name}:{666 + 1000 * repeats}")
        with (root / name).open("wb") as stream:
            stream.write(headers[hits])
            for _ in range(repeats):
                stream.write(body)

    regex = "rg -c '[A-Za-z]{30}'"
    fixed = "rg -c -F 'status=500'"
    return [
        ("small regex", [f"{regex} small"], small_regex),
        ("small fixed", [f"{fixed} small"], small_fixed),
        ("small run_batch", [f"{regex} small", f"{fixed} small"], small_regex + small_fixed),
        ("large regex", [f"{regex} logs"], large_regex),
        ("large fixed", [f"{fixed} logs"], large_fixed),
        ("large regex + empty root", [f"{regex} logs empty"], large_regex),
        ("large fixed + empty root", [f"{fixed} logs empty"], large_fixed),
    ]


def peak_mib(process):
    # PROCESS_MEMORY_COUNTERS has two DWORDs followed by eight SIZE_T counters.
    class Counters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_uint32), ("faults", ctypes.c_uint32),
                    ("sizes", ctypes.c_size_t * 8)]

    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    if not kernel.K32GetProcessMemoryInfo(
        ctypes.c_void_p(int(process._handle)), ctypes.byref(counters), counters.cb
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.sizes[0] / (1024 * 1024)


def rpc(server, request_id, method, params):
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        message["id"] = request_id
    wire = (json.dumps(message) + "\n").encode()
    start = time.perf_counter_ns()
    server.stdin.write(wire)
    server.stdin.flush()
    if request_id is None:
        return
    while True:
        line = server.stdout.readline()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        if not line:
            raise RuntimeError(f"MCP stopped or timed out during {method}")
        reply = json.loads(line)
        if "id" not in reply:
            continue  # Server notification
        if reply["id"] != request_id or "error" in reply or reply["result"].get("isError"):
            raise RuntimeError(f"Unexpected reply to {method}: {line[:500]!r}")
        return reply["result"], elapsed, len(line)


def validate(result, expected, jobs):
    text = "\n".join(item["text"] for item in result["content"])
    counts = [line.removeprefix("./") for line in text.splitlines()
              if line and not line.startswith(("[", "==="))]
    if Counter(counts) != Counter(expected) or text.count("ms · built-in") != jobs:
        raise RuntimeError(f"Unexpected search results or non-built-in execution: {text[:500]!r}")


def measure(exe, root, commands, expected, repeats):
    env = dict(os.environ, FASTSH_NO_METRICS="1")
    for option in ("FASTSH_NO_CACHE", "FASTSH_NO_BUILTIN"):
        env.pop(option, None)
    if len(commands) == 1:
        tool, args = "run", {"cmd": commands[0]}
    else:
        tool, args = "run_batch", {"cmds": commands, "max_concurrency": 2}
    args.update(cwd=str(root), max_output_bytes=8800, timeout_ms=60_000)
    samples = []
    with subprocess.Popen([exe, "mcp"], cwd=root, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as server:
        watchdog = threading.Timer(90 * (repeats + 1), server.kill)
        watchdog.start()
        try:
            rpc(server, 1, "initialize", {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "search-benchmark", "version": "1"},
            })
            rpc(server, None, "notifications/initialized", {})
            for i in range(repeats + 1):
                result, ms, size = rpc(server, i + 2, "tools/call", {"name": tool, "arguments": args})
                validate(result, expected, len(commands))
                samples.append((ms, size, peak_mib(server)))
        finally:
            watchdog.cancel()
            server.stdin.close()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
    return samples


def regression(before, after):
    return after > before * 1.5 and after - before > 25


def report(results, rounds, repeats):
    lines = [
        "## Cached search benchmark", "",
        f"{rounds} fresh MCP servers per build and case, {repeats} repeats per server. "
        "Cold means the first call in each server. Windows file caches can stay warm.",
        "Times are median round trips. Bytes are median JSON-RPC response sizes. "
        "Memory is the highest process peak working set observed through that phase.", "",
        "| Case | Cache | Base ms | PR ms | Change | Bytes base → PR | Peak MiB base → PR |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for (name, phase), pair in results.items():
        before, after = (median(s[0] for s in group) for group in pair)
        sizes = " → ".join(f"{median(s[1] for s in g):.0f}" for g in pair)
        memory = " → ".join(f"{max(s[2] for s in g):.1f}" for g in pair)
        change = f"{(after / before - 1):+.0%}" if before else "n/a"
        if regression(before, after):
            change += " ⚠"
            print(f"::warning::{name} ({phase}) slowed from {before:.1f} to {after:.1f} ms")
        lines.append(f"| {name} | {phase} | {before:.2f} | {after:.2f} | {change} | {sizes} | {memory} |")
    lines += ["", "⚠ marks cases over 50% and over 25 ms slower. Timing warnings are advisory."]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--repeats", type=int, default=2)
    parser.add_argument("--quick", action="store_true", help="100 small files and 24 × 900 KB logs")
    parser.add_argument("--json", type=Path, help="save raw samples for local analysis")
    args = parser.parse_args()
    if min(args.rounds, args.repeats) < 1:
        parser.error("--rounds and --repeats must be positive")
    builds = [p.resolve(strict=True) for p in (args.base, args.candidate)]
    results = defaultdict(lambda: [[], []])
    with tempfile.TemporaryDirectory(prefix="fastsh-search-") as directory:
        root = Path(directory)
        for name, commands, expected in fixtures(root, args.quick):
            for i in range(args.rounds):
                # Alternate order to distribute filesystem and CPU warm-up effects.
                for side in (i % 2, 1 - i % 2):
                    samples = measure(builds[side], root, commands, expected, args.repeats)
                    results[name, "cold"][side].append(samples[0])
                    results[name, "warm"][side].extend(samples[1:])
            print(f"Checked {name}", flush=True)
    summary = report(results, args.rounds, args.repeats)
    print(summary)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as file:
            file.write(summary)
    if args.json:
        args.json.write_text(json.dumps({f"{n} ({p})": pair for (n, p), pair in results.items()},
                                        indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
