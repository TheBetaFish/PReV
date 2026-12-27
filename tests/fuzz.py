"""Corrupt Mach-O files at random and require `prev --check` never to crash."""
import os, random, subprocess, sys, tempfile

prev, files = sys.argv[1], [f for f in sys.argv[2:] if not f.endswith(".dylib")]
rng = random.Random(int(os.environ.get("SEED", "1")))
runs = int(os.environ.get("RUNS", "1500"))
bad = 0
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "t")
    for i in range(runs):
        data = bytearray(open(rng.choice(files), "rb").read())
        cmds = 32 + int.from_bytes(data[20:24], "little")
        if rng.random() < 0.1:
            del data[rng.randrange(len(data)):]
        else:
            for _ in range(rng.randint(1, 6)):
                # half in the headers, half in __LINKEDIT at the end of the file
                hi = cmds if rng.random() < 0.5 else len(data)
                lo = 0 if hi == cmds else max(0, len(data) - 4096)
                data[rng.randrange(lo, hi)] = rng.choice([0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)])
        with open(path, "wb") as f:
            f.write(data)
        try:
            code = subprocess.run([prev, "--check", path], capture_output=True, timeout=10).returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        if code not in (0, 1, 127):
            bad += 1
            keep = "/tmp/prev-crash-%d" % i
            with open(keep, "wb") as f:
                f.write(data)
            print("run %d: %s, saved as %s" % (i, code, keep))
print("%d corrupted files, %d crashes" % (runs, bad))
sys.exit(bad != 0)
