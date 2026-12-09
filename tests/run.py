#!/usr/bin/env python3
"""Every test: the client on its own, then each scenario on real nodes (loopback, throwaway keys and folders).

  python3 tests/run.py --bin target/debug/islandmail-node [--jobs N] [ONLY ...]

Each suite has its own folders and free ports, so --jobs N runs N suites at once (most of their time is waiting on
timers); a suite's output is printed whole when it ends.
"""
import argparse
import concurrent.futures
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = ["client", "two_nodes", "phase2", "network", "client_wake", "big_files", "sync_peers", "rooms",
          "invite", "hub_rooms", "late_rooms", "privacy", "notify", "api_guard", "gossip_churn", "receipts", "readers"]


# The longest suites (about 90 s each), started first when suites run in parallel.
SLOW = ["gossip_churn", "receipts", "notify", "rooms"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--jobs", type=int, default=1, help="suites to run at once")
    ap.add_argument("only", nargs="*", help="run only these suites")
    a = ap.parse_args()
    root = tempfile.mkdtemp(prefix="islandmail-tests-")
    repo = os.path.dirname(HERE)
    names = a.only or SUITES

    def argv_of(name):
        argv = [sys.executable, os.path.join(HERE, name + ".py")]
        if name != "client":
            argv += ["--bin", a.bin, "--workdir", os.path.join(root, name)]
            argv += ["--repo", repo] if name == "phase2" else [] if name in ("api_guard", "gossip_churn") \
                else ["--islandmail", os.path.join(repo, "clients", "islandmail.py")]
        return argv

    def report(name, rc, start):
        print("== %s: %s in %.0f s" % (name, "ok" if rc == 0 else "FAILED (exit %d)" % rc, time.time() - start), flush=True)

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

        order = sorted(names, key=lambda n: n not in SLOW)
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as pool:
            for fut in concurrent.futures.as_completed([pool.submit(one, n) for n in order]):
                name, rc, out, start = fut.result()
                sys.stdout.flush()
                sys.stdout.buffer.write(b"\n==== %s\n" % name.encode() + out)
                sys.stdout.buffer.flush()
                report(name, rc, start)
                if rc:
                    failed.append(name)
    print("\n%d suites, %d failed%s; logs in %s" % (len(names), len(failed),
                                                     ": " + ", ".join(failed) if failed else "", root))
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
