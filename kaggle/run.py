"""
The AI-agent evaluation on a machine with one or more GPUs (written for a free Kaggle
notebook, but nothing here needs Kaggle).

One Ollama server per GPU, one language model per server, all at once. Everything talks to
127.0.0.1: the attacked application, the decoy, the proxy and the models are all inside
this machine, and no request leaves it except the model download.

    python kaggle/run.py --out /kaggle/working/agent_containment

A run that is cut off can be continued: give it the earlier results with --resume.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def gpu_count() -> int:
    try:
        return subprocess.run(["nvidia-smi", "-L"], capture_output=True, text=True).stdout.count("GPU ")
    except FileNotFoundError:
        return 0


def tags(endpoint: str) -> list[dict]:
    with urllib.request.urlopen(f"{endpoint}/api/tags", timeout=5) as r:
        return json.load(r)["models"]


def start_server(ollama: str, gpu: int, port: int, logs: Path) -> tuple[subprocess.Popen, str]:
    env = dict(os.environ, OLLAMA_HOST=f"127.0.0.1:{port}", CUDA_VISIBLE_DEVICES=str(gpu),
               OLLAMA_KEEP_ALIVE="-1", OLLAMA_NUM_PARALLEL="1")
    endpoint = f"http://127.0.0.1:{port}"
    try:
        tags(endpoint)
    except OSError:
        pass
    else:
        raise SystemExit(f"something already answers on port {port}: choose another --first-port")
    log = (logs / f"ollama-{gpu}.log").open("w")
    server = subprocess.Popen([ollama, "serve"], env=env, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(120):
        try:
            tags(endpoint)
            return server, endpoint
        except OSError:
            time.sleep(0.5)
    raise SystemExit(f"Ollama did not start; see {logs}/ollama-{gpu}.log")


def evaluate(model: str, endpoint: str, slot: int, args, deadline: float, results: dict) -> None:
    out = Path(args.out).resolve() / re.sub(r"\W+", "-", model)
    out.mkdir(parents=True, exist_ok=True)
    common = [args.python, "-u", "-m", "tools.agent_containment_eval", "--model", model, "--endpoint", endpoint,
              "--port-base", str(args.port_base + 1000 * slot), "--out", str(out), "--work", f"{args.scratch}/work-{slot}"]
    for step, extra in (("check", ["--check"]), ("run", ["--n", str(args.n), "--arms", args.arms])):
        print(f"[{model}] {step} ...", flush=True)
        p = subprocess.Popen(common + extra, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        # Ctrl-C for the evaluation when time is nearly up: it then stops cleanly and reports
        timer = threading.Timer(max(1.0, deadline - time.time()), p.send_signal, [signal.SIGINT])
        timer.start()
        for line in p.stdout:
            print(f"[{model}] {line.rstrip()}", flush=True)
        results[model] = p.wait()
        timer.cancel()
        if results[model]:
            print(f"[{model}] {step} FAILED with code {results[model]}", flush=True)
            return


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--models", default="qwen3.5:9b,gemma4:12b")
    ap.add_argument("--n", type=int, default=20, help="sessions per arm")
    ap.add_argument("--arms", default="real_site,forward_first,contain,block")
    ap.add_argument("--hours", type=float, default=8.0, help="stop cleanly after this long")
    ap.add_argument("--out", default="agent_containment")
    ap.add_argument("--resume", default=None, help="folder searched for earlier results to continue")
    ap.add_argument("--scratch", default="/tmp/adf-agent")
    ap.add_argument("--python", default=sys.executable)
    ap.add_argument("--ollama", default="ollama")
    ap.add_argument("--first-port", type=int, default=11434)
    ap.add_argument("--port-base", type=int, default=24000)
    args = ap.parse_args()

    deadline = time.time() + args.hours * 3600
    out, scratch = Path(args.out), Path(args.scratch)
    out.mkdir(parents=True, exist_ok=True)
    scratch.mkdir(parents=True, exist_ok=True)
    if args.resume:
        for old in Path(args.resume).rglob("sessions.jsonl"):
            if not (out / old.parent.name).exists():
                shutil.copytree(old.parent, out / old.parent.name)
                print(f"continuing from {old.parent}")
    models, gpus = [m for m in args.models.split(",") if m], gpu_count()
    slots = max(1, min(len(models), gpus))
    print(f"{gpus} GPU(s), {len(models)} model(s), {slots} at a time", flush=True)
    if not gpus:
        print("WARNING: no GPU found. On Kaggle: Settings > Accelerator > GPU T4 x2.")

    servers = [start_server(args.ollama, i, args.first_port + i, scratch) for i in range(slots)]
    results: dict[str, int] = {}
    try:
        for m in models:
            print(f"downloading {m} ...", flush=True)
            subprocess.run([args.ollama, "pull", m], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           env=dict(os.environ, OLLAMA_HOST=servers[0][1].removeprefix("http://")))
        # which exact files answered: a tag can point to something else next month
        (out / "models.json").write_text(json.dumps(
            [{"name": m["name"], "digest": m["digest"]} for m in tags(servers[0][1])], indent=1))

        def worker(slot: int) -> None:
            for m in models[slot::slots]:
                evaluate(m, servers[slot][1], slot, args, deadline, results)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(slots)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        for server, _ in servers:
            server.terminate()
    shutil.make_archive(str(out.parent / "agent_results"), "zip", out)
    print(f"\nresults: {out.parent / 'agent_results.zip'}")
    if any(results.values()) or len(results) < len(models):
        raise SystemExit(f"not everything finished: {results}")


if __name__ == "__main__":
    main()
