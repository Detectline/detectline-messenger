"""Records two clients talking through a local relay, for assets/demo.gif.

Run from the repository root after `cargo build -p dlm -p dlm-relay`:

    target/debug/dlm-relay --listen 127.0.0.1:7799 &
    python3 scripts/demo/record.py && python3 scripts/demo/render.py

Needs tmux. render.py needs pyte, Pillow, ffmpeg and the Noto Color Emoji font.
"""

import json, os, re, subprocess, threading, time

W, H = 90, 26
RELAY = "ws://127.0.0.1:7799"
BIN = os.environ.get("DLM_BIN", "target/debug/dlm")
OUT = "target/demo"

def sh(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout

def cap(s, ansi=False):
    args = ["tmux", "capture-pane", "-p", "-t", s] + (["-e"] if ansi else [])
    return sh(*args)

def keys(s, *k):
    subprocess.run(["tmux", "send-keys", "-t", s, *k])

def typ(s, text, delay=0.045):
    for ch in text:
        subprocess.run(["tmux", "send-keys", "-t", s, "-l", ch])
        time.sleep(delay)

def wait_for(s, pattern, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if re.search(pattern, cap(s)):
            return
        time.sleep(0.1)
    raise SystemExit(f"timed out waiting for {pattern!r} in {s}:\n{cap(s)}")

def login(s):
    subprocess.run(["tmux", "new-session", "-d", "-s", s, "-x", str(W), "-y", str(H),
                    f"{BIN} --relay {RELAY} --ephemeral"])
    wait_for(s, "Create account")
    keys(s, "Enter")
    wait_for(s, "last group")
    groups = re.findall(r"\b[0-9A-Z]{4}(?:-[0-9A-Z]{4}){6}\b", cap(s))
    typ(s, groups[-1].split("-")[-1], 0)
    keys(s, "Enter")
    wait_for(s, "online")
    return re.search(r"ID ([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})", cap(s)).group(1)

alice_id = login("A")
bob_id = login("B")

frames = []
stop = False
def recorder():
    last = None
    t0 = time.time()
    while not stop:
        snap = (cap("A", True), cap("B", True))
        if snap != last:
            frames.append((time.time() - t0, snap[0], snap[1]))
            last = snap
        time.sleep(0.06)
th = threading.Thread(target=recorder); th.start()

def pause(x): time.sleep(x)

pause(1.2)
typ("A", f"/add {bob_id} Bob"); keys("A", "Enter"); pause(0.8)
typ("A", "hey, are you on the new version?"); keys("A", "Enter")
wait_for("B", r"version\?"); pause(0.8)
typ("B", "/rename Alice"); keys("B", "Enter"); pause(0.6)
typ("B", "yep. replies and reactions work"); keys("B", "Enter")
wait_for("A", r"work\b"); pause(0.8)
keys("A", "Up"); pause(0.7)
typ("A", "/react fire"); keys("A", "Enter")
wait_for("B", "🔥"); pause(0.9)
keys("B", "Up"); pause(0.4); keys("B", "Up"); pause(0.8)
typ("B", "and the relay can't see who sent what"); keys("B", "Enter")
wait_for("A", r"what\b"); pause(0.8)
typ("A", "/timer 1h"); keys("A", "Enter"); pause(0.8)
typ("A", "this one disappears in an hour"); keys("A", "Enter")
wait_for("B", r"hour\b"); pause(0.6)
keys("B", "Up"); pause(0.5)
typ("B", "/react like"); keys("B", "Enter")
wait_for("A", "👍"); pause(2.5)

stop = True; th.join()
os.makedirs(OUT, exist_ok=True)
json.dump(frames, open(f"{OUT}/frames.json", "w"))
subprocess.run(["tmux", "kill-session", "-t", "A"])
subprocess.run(["tmux", "kill-session", "-t", "B"])
print(len(frames), "frames,", round(frames[-1][0], 1), "s")
