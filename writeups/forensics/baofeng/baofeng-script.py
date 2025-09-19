#!/usr/bin/env python3
"""
solve_ctf_rng.py

Usage examples:
  1) Use an already-captured JSON line:
     python3 solve_ctf_rng.py --json '{"ciphertext_hex":"...","leak32":[...],"pid":1234}'

  2) Connect to remote service and get one line (then search around now):
     python3 solve_ctf_rng.py --host ctf.example.com --port 9655 --auto

  3) Provide explicit scan window:
     python3 solve_ctf_rng.py --json '...' --start 1690000000 --end 1690003600

Notes:
 - The script assumes the server used Python's random.Random seeded with (t ^ pid).
 - The keystream bytes come from successive rng.getrandbits(8) calls.
 - After outputting the ciphertext bytes, the server printed some 32-bit leaks (leak32),
   which this script tries to reproduce for candidate seeds.
"""
import argparse
import ast
import binascii
import datetime
import json
import random
import socket
import time
from multiprocessing import Pool, cpu_count


def parse_server_line(sline):
    sline = sline.strip()
    # try Python literal first, then JSON
    try:
        d = ast.literal_eval(sline)
    except Exception:
        d = json.loads(sline)
    ct_hex = d["ciphertext_hex"]
    leak32 = list(map(int, d["leak32"]))
    pid = int(d["pid"])
    return ct_hex, leak32, pid


def fetch_remote(host, port, timeout=6):
    s = socket.create_connection((host, port), timeout=timeout)
    data = b""
    # read one line
    while True:
        ch = s.recv(1)
        if not ch:
            break
        data += ch
        if ch == b"\n":
            break
    s.close()
    return data.decode(errors="replace")


def rng_matches_seed(seed, ct_len, leak32):
    """
    For candidate seed (int), create Random(seed),
    consume ct_len getrandbits(8) calls (keystream),
    then produce len(leak32) getrandbits(32) and compare.
    Return True if equal.
    """
    r = random.Random(seed)
    # consume keystream bytes
    for _ in range(ct_len):
        r.getrandbits(8)
    got = [r.getrandbits(32) for _ in range(len(leak32))]
    return got == leak32


def try_seed_worker(args):
    seed, ct_len, leak32 = args
    try:
        if rng_matches_seed(seed, ct_len, leak32):
            return seed
    except Exception:
        return None
    return None


def find_seed_time_window(pid, ct_len, leak32, t_start, t_end, processes=None, chunk=100000):
    """
    Scan t in [t_start, t_end] (inclusive).
    For each t compute seed = t ^ pid and test.
    Uses multiprocessing Pool to parallelize. Returns seed or None.
    """
    if processes is None:
        processes = max(1, cpu_count() - 1)

    # We'll iterate in chunks to avoid building enormous lists in memory.
    pool = Pool(processes=processes)
    try:
        t = int(t_start)
        end = int(t_end)
        while t <= end:
            batch_end = min(end, t + chunk - 1)
            iterable = (( (tt ^ pid), ct_len, leak32) for tt in range(t, batch_end + 1))
            for res in pool.imap_unordered(try_seed_worker, iterable, chunksize=256):
                if res is not None:
                    pool.terminate()
                    return res
            t = batch_end + 1
    finally:
        pool.close()
        pool.join()
    return None


def decrypt_with_seed(seed, ct):
    r = random.Random(seed)
    ks = bytes(r.getrandbits(8) for _ in range(len(ct)))
    pt = bytes(x ^ y for x, y in zip(ct, ks))
    return pt


def parse_date_to_epoch(s):
    # Accepts epoch int, YYYY-MM-DD, or full ISO timestamp.
    try:
        return int(s)
    except Exception:
        try:
            dt = datetime.datetime.fromisoformat(s)
        except Exception:
            dt = datetime.datetime.strptime(s, "%Y-%m-%d")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return int(dt.timestamp())


def printable_ratio(b):
    if not b:
        return 0.0
    printable = sum(32 <= x < 127 for x in b)
    return printable / len(b)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", help="Use provided JSON string instead of connecting")
    ap.add_argument("--host", help="Remote host to connect to")
    ap.add_argument("--port", type=int, default=9655)
    ap.add_argument("--start", help="start epoch or date (YYYY-MM-DD or ISO)")
    ap.add_argument("--end", help="end epoch or date (YYYY-MM-DD or ISO)")
    ap.add_argument("--auto", action="store_true", help="auto windows around now and around leak32[0] if it looks like an epoch")
    ap.add_argument("--procs", type=int, default=None, help="number of worker processes")
    ap.add_argument("--chunk", type=int, default=200000, help="chunk size (seconds) per worker batch")
    args = ap.parse_args()

    if args.json:
        sline = args.json
    else:
        if not args.host:
            print("Either --json or --host must be provided.")
            return
        print(f"[+] Connecting to {args.host}:{args.port}")
        sline = fetch_remote(args.host, args.port)
        print("[+] Received:", sline.strip())

    ct_hex, leak32, pid = parse_server_line(sline)
    ct = binascii.unhexlify(ct_hex)
    ct_len = len(ct)
    print(f"[+] Ciphertext length (bytes): {ct_len}")
    print(f"[+] leak32 (len={len(leak32)}): {leak32}, pid: {pid}")

    # build windows to try
    windows = []
    if args.start and args.end:
        s = parse_date_to_epoch(args.start)
        e = parse_date_to_epoch(args.end)
        windows.append((s, e))

    if args.auto:
        now = int(time.time())
        # default +- 3 days
        windows.append((now - 3 * 86400, now + 3 * 86400))
        # if leak32[0] looks like epoch, try around it
        cand = leak32[0] if len(leak32) > 0 else None
        if isinstance(cand, int) and 1000000000 <= cand <= 2000000000:
            windows.append((cand - 3 * 86400, cand + 3 * 86400))

    if not windows:
        # default: last 7 days
        now = int(time.time())
        windows.append((now - 7 * 86400, now + 60))

    print("[+] Will scan time windows (epoch seconds):")
    for (s, e) in windows:
        print(f"    {s} -> {e}")

    found_seed = None
    for (s, e) in windows:
        if s > e:
            continue
        print(f"[+] Scanning {e - s + 1} seconds ...")
        seed = find_seed_time_window(pid, ct_len, leak32, s, e, processes=args.procs, chunk=args.chunk)
        if seed is not None:
            print("[+] Found seed:", seed)
            found_seed = seed
            break

    if found_seed is None:
        print("[-] No seed found in the scanned windows.")
        print("    Suggestions:")
        print("     - try wider time windows with --start/--end")
        print("     - use --auto to automatically add sensible windows")
        print("     - if server used a different seeding rule, adjust seed formula")
        return

    pt = decrypt_with_seed(found_seed, ct)
    print("[+] Decrypted plaintext (first 512 bytes shown if long):")
    display = pt[:512]
    try:
        print(display.decode("utf-8", errors="replace"))
    except Exception:
        print(display)
    print("[+] printable ratio:", f"{printable_ratio(pt):.3f}")
    # save
    fn = f"candidate_seed_{found_seed}.bin"
    with open(fn, "wb") as f:
        f.write(pt)
    print(f"[+] Saved plaintext -> {fn}")
    print("[+] hex:", pt.hex()[:200], "..." if len(pt.hex()) > 200 else "")


if __name__ == "__main__":
    main()
