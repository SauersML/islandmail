#!/usr/bin/env python3
"""Every test: the client on its own, then each scenario on real nodes (loopback, throwaway keys and folders).

  python3 tests/run.py --bin target/debug/currents-node [--jobs N] [--part K/N] [--passed FILE] [--keep DIR] [ONLY ...]
  python3 tests/run.py --complete DIR SYSTEM ...

Each suite has its own folders and free ports, so --jobs N runs N suites at once (most of their time is waiting on
timers); a suite's output is printed whole when it ends. --part 1/2 and --part 2/2 on two machines are all of them.
--passed notes the suites that passed, and --complete reads such notes (SYSTEM.partK) of all machines: each suite has to have
passed on each system exactly once.
"""
import argparse
import collections
import concurrent.futures
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = ["client", "settings", "names", "mistakes", "waking", "open_sessions", "two_nodes", "network", "big_files", "current",
          "start", "forget", "check", "autostart", "invite", "people", "guest", "join_many", "first_hour", "join_sh", "hub_current", "added", "late_current", "exchange", "no_way", "privacy", "notify",
          "api_guard", "go_between", "gossip_churn", "receipts", "readers", "kel", "identity", "mcpl_command", "live:1", "live:2",
          "private_talk", "quiet", "page", "view_load", "ten_guests", "search", "waiting", "two_homes", "sessions_in", "reactions", "leaving", "together", "odd_input"]


# About how many seconds each takes, on an Intel Mac with four at once (v0.5.4): the longest start first, and the parts take
# equally long. One that isn't here counts 60.
SECONDS = {"client": 377, "people": 360, "guest": 281, "names": 236, "live:1": 220, "quiet": 219, "ten_guests": 157,
           "big_files": 140, "receipts": 128, "network": 124, "added": 120, "current": 116, "hub_current": 113,
           "notify": 112, "check": 110, "page": 112, "gossip_churn": 102, "waking": 89, "two_nodes": 86, "invite": 84, "start": 75,
           "first_hour": 75, "join_sh": 150, "mistakes": 73, "live:2": 66, "join_many": 65, "identity": 56, "readers": 49, "settings": 39, "api_guard": 37,
           "late_current": 33, "search": 30, "waiting": 40, "together": 45, "two_homes": 60, "private_talk": 23, "open_sessions": 22, "autostart": 17, "kel": 15, "go_between": 6,
           "privacy": 6, "mcpl_command": 4, "reactions": 120, "odd_input": 110, "leaving": 110}


def longest_first(names):
    return sorted(names, key=lambda n: -SECONDS.get(n, 60))


def part_of(names, k, n):
    """Part K of N: each suite, longest first, goes to the part that has the least so far."""
    parts = [[] for _ in range(n)]
    for name in longest_first(names):
        min(parts, key=lambda p: sum(SECONDS.get(x, 60) for x in p)).append(name)
    return parts[k - 1]


def incomplete(folder, systems):
    """What the notes in FOLDER lack or have too often, a line each."""
    passed = {s: collections.Counter() for s in systems}
    wrong = []
    for file in sorted(os.listdir(folder)):
        system, _, _ = file.rpartition(".part")
        if system not in passed:
            wrong.append("%s: of no system that was asked for" % file)
            continue
        with open(os.path.join(folder, file)) as f:
            passed[system].update(f.read().split())
    for system, times in passed.items():
        wrong += ["%s: %s did not pass" % (system, n) for n in SUITES if not times[n]]
        wrong += ["%s: %s ran %d times" % (system, n, c) for n, c in times.items() if c > 1]
        wrong += ["%s: %s is no suite" % (system, n) for n in times if n not in SUITES]
    return wrong


def main():
    if sys.argv[1:2] == ["--complete"]:
        if len(sys.argv) < 4:
            sys.exit("--complete DIR SYSTEM ...")
        wrong = incomplete(sys.argv[2], sys.argv[3:])
        print("\n".join(wrong) or "%d suites, each passed once on each of: %s" % (len(SUITES), ", ".join(sys.argv[3:])))
        sys.exit(1 if wrong else 0)
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--jobs", type=int, default=1, help="suites to run at once")
    ap.add_argument("--part", default="1/1", metavar="K/N", help="only the K-th of N parts of the suites")
    ap.add_argument("--passed", metavar="FILE", help="write the names of the suites that passed here")
    ap.add_argument("--keep", metavar="DIR", help="copy the folder of each suite that fails here: its nodes' logs and stores")
    ap.add_argument("only", nargs="*", help="run only these suites")
    a = ap.parse_args()
    root = tempfile.mkdtemp(prefix="currents-tests-")
    repo = os.path.dirname(HERE)
    k, n = map(int, a.part.split("/"))
    if not 1 <= k <= n:
        ap.error("--part %s: K is 1 to N" % a.part)
    names = part_of(a.only or SUITES, k, n)

    def argv_of(name):
        file, _, half = name.partition(":")
        argv = [sys.executable, os.path.join(HERE, file + ".py")] + (["--half", half] if half else [])
        if name != "client":
            argv += ["--bin", a.bin, "--workdir", os.path.join(root, name.replace(":", "-"))]
            argv += [] if name in ("api_guard", "gossip_churn") else ["--currents", os.path.join(repo, "clients", "currents.py")]
        return argv

    def report(name, rc, start):
        print("== %s: %s in %.0f s" % (name, "ok" if rc == 0 else "FAILED (exit %d)" % rc, time.time() - start), flush=True)
        there = os.path.join(root, name.replace(":", "-"))
        if rc and a.keep and os.path.isdir(there):
            to = os.path.join(a.keep, "%s-%d" % (os.path.basename(there), int(start)))

            def sockets(folder, names):
                return [f for f in names if stat.S_ISSOCK(os.lstat(os.path.join(folder, f)).st_mode)]
            try:
                shutil.copytree(there, to, symlinks=True, ignore=sockets)
            except (OSError, shutil.Error) as e:
                print("not all of it could be kept: %s" % str(e)[:300], flush=True)
            print("kept: %s" % to, flush=True)

    failed = []
    if a.jobs <= 1:
        for name in names:
            start = time.time()
            rc = subprocess.run(argv_of(name)).returncode
            report(name, rc, start)
            if rc:
                failed.append(name)
    else:
        def one(name):
            start = time.time()
            p = subprocess.run(argv_of(name), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            return name, p.returncode, p.stdout, start

        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as pool:
            for fut in concurrent.futures.as_completed([pool.submit(one, n) for n in longest_first(names)]):
                name, rc, out, start = fut.result()
                sys.stdout.flush()
                sys.stdout.buffer.write(b"\n==== %s\n" % name.encode() + out)
                sys.stdout.buffer.flush()
                report(name, rc, start)
                if rc:
                    failed.append(name)
    if a.passed:
        with open(a.passed, "w") as f:
            f.write("".join(n + "\n" for n in names if n not in failed))
    print("\n%d suites, %d failed%s; logs in %s" % (len(names), len(failed),
                                                     ": " + ", ".join(failed) if failed else "", root))
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
