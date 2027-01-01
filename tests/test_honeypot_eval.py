"""The reader of a web honeypot's file, on a file of our own."""

from __future__ import annotations

import csv
import io
import json
import sys
import zipfile

from tools import honeypot_eval as H

HEAD = ["id", "time_utc", "host", "method", "path", "query", "status", "kind", "ua", "asn", *H.THEIR_OWN]


def _file(tmp_path, asked):
    text = io.StringIO()
    out = csv.DictWriter(text, HEAD)
    out.writeheader()
    for n, (minute, ua, path, status, kind, *own) in enumerate(asked):
        out.writerow(dict.fromkeys(H.THEIR_OWN, "0") | {"id": n, "time_utc": f"2026-11-12T0{minute // 60}:{minute % 60:02}:00.000Z", "host": "archive.D1", "method": "GET", "path": path, "query": "", "status": status, "kind": kind,
                                                        "ua": ua, "asn": "1"} | dict.fromkeys(own, "1"))
    with zipfile.ZipFile(tmp_path / "x.zip", "w") as z:
        z.writestr("v1/requests_exact.csv", text.getvalue())
    return tmp_path / "x.zip"


def test_scanners_and_crawlers(tmp_path, monkeypatch, capsys):
    scan = [(n, "Mozilla/5.0 scan", p, 404, "other") for n, p in enumerate(("/wp-login.php", "/cgi-bin/luci", "/.env"))]
    crawl = [(n, "Goodbot", p, s, k) for n, (p, s, k) in enumerate((("/robots.txt", 200, "robots"), ("/p/1", 200, "hp"), ("/p/2", 200, "hp"), ("/favicon.ico", 404, "other")))]
    file = _file(tmp_path, [*scan, *crawl, (5, "me", "/.env", 404, "other", "self_check"), (200, "Mozilla/5.0 scan", "/old", 404, "other")])
    monkeypatch.setattr(sys, "argv", ["x", str(file), "--out", str(tmp_path / "o.json"), "--read", str(tmp_path / "r.jsonl")])
    H.main()
    r = json.loads((tmp_path / "o.json").read_text())
    assert r["requests"] == 8, "the maker's own are left out"
    assert {k: (v["visits"], v["keen"]) for k, v in r["visits"].items()} == {"a scan": (1, 1), "one or two made-up pages": (1, 0), "only what is listed": (1, 0)}
    read = [json.loads(x) for x in (tmp_path / "r.jsonl").read_text().splitlines()]
    assert [x["made_up"] for x in read] == [3, 1] and read[0]["moved_by"]["keen"] == 1, "after half an hour it is another visit"
