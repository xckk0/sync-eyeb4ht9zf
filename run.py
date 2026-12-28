#!/usr/bin/env python3
"""Pipeline ready to run once direct TCP/UDP permission is set to Ask.
Subcommands: nodes | warp | assemble
- nodes: mihomo delay-test Asia candidates vs cp.cloudflare generate_204
- warp: ping-scan 162.159.192/193/195.0/24, mihomo delay-test WARP entries
        sequentially (shared key: no concurrent handshakes), 4x for finalists
- assemble: build final subscription YAML
"""
import concurrent.futures as cf, json, os, statistics, subprocess, sys, time
import urllib.parse
import requests, yaml

BASE = os.environ.get("FREE_NODES_BASE", os.path.expanduser("~/workspace/free-nodes"))
WORK = os.environ.get("FREE_NODES_WORK", f"{BASE}/work")
PRIV = os.environ.get("FREE_NODES_PRIV", f"{BASE}/private")
MIHOMO = os.environ.get("MIHOMO_BIN", f"{BASE}/tools/mihomo")
TEST_URL = "https://cp.cloudflare.com/generate_204"
CTRL = "http://127.0.0.1:9099"

def start_mihomo(proxies, groups, fname):
    cfg = {"mixed-port": 7899, "external-controller": "127.0.0.1:9099",
           "mode": "rule", "log-level": "warning", "ipv6": True,
           "proxies": proxies, "proxy-groups": groups, "rules": ["MATCH," + groups[0]["name"]]}
    path = f"{WORK}/{fname}"
    yaml.safe_dump(cfg, open(path, "w"), allow_unicode=True, sort_keys=False)
    proc = subprocess.Popen([MIHOMO, "-f", path, "-d", WORK],
                            stdout=open(f"{WORK}/mihomo-{fname}.log", "w"),
                            stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            requests.get(CTRL + "/version", timeout=2); return proc
        except Exception: time.sleep(0.5)
    raise RuntimeError("mihomo did not start")

def delay(name, timeout_ms=6000):
    try:
        r = requests.get(f"{CTRL}/proxies/{urllib.parse.quote(name, safe='')}/delay",
                         params={"url": TEST_URL, "timeout": timeout_ms}, timeout=timeout_ms/1000 + 5)
        return r.json().get("delay") if r.status_code == 200 else None
    except Exception:
        return None

def friendly(n):
    """Score for survivability from CN networks: TLS on 443-like ports,
    ws/grpc transport; plain ss on odd ports scores 0 (easily blocked)."""
    score = 0
    if n.get("port") in (443, 8443, 2053, 2083, 2087, 2096): score += 2
    if n.get("tls"): score += 2
    if n.get("network") in ("ws", "grpc"): score += 2
    if n.get("type") in ("trojan", "anytls") and n.get("tls"): score += 1
    if n.get("type") == "ss": score -= 2
    return score

# ---------------- nodes ----------------
def cmd_nodes(cap=320):
    import glob as _g
    nodes = [n for f in sorted(_g.glob(f"{WORK}/nodes*.json")) for n in json.load(open(f))]
    # dedupe same server:port:type, TCP types first, round-robin by region
    seen, uniq = set(), []
    for n in sorted(nodes, key=lambda x: x["type"] == "hysteria2"):
        k = (n["server"], n.get("port"), n["type"])
        if k in seen: continue
        seen.add(k); uniq.append(n)
    by_reg = {r: sorted([n for n in uniq if n["_region"] == r], key=friendly, reverse=True) for r in ("JP", "HK", "SG", "KR")}
    sel = []
    while len(sel) < cap and any(by_reg.values()):
        for r in ("JP", "HK", "SG", "KR"):
            if by_reg[r] and len(sel) < cap: sel.append(by_reg[r].pop(0))
    proxies, meta = [], {}
    for i, n in enumerate(sel):
        p = {k: v for k, v in n.items() if not k.startswith("_")}
        p["name"] = f"cand-{i}-{n['_region']}-{n['type']}"
        proxies.append(p); meta[p["name"]] = n
    print(f"testing {len(proxies)} candidates")
    proc = start_mihomo(proxies, [{"name": "G", "type": "select",
                                   "proxies": [p["name"] for p in proxies]}], "test-nodes.yaml")
    try:
        with cf.ThreadPoolExecutor(24) as ex:
            results = dict(zip([p["name"] for p in proxies],
                               ex.map(lambda p: delay(p["name"]), proxies)))
        alive = {k: v for k, v in results.items() if v}
        print(f"pass1 alive {len(alive)}/{len(proxies)}")
        # retest best 90 to confirm stability
        best = sorted(alive, key=lambda k: (-friendly(meta[k]), alive[k]))[:120]
        with cf.ThreadPoolExecutor(24) as ex:
            second = dict(zip(best, ex.map(lambda n: delay(n), best)))
        final = []
        for name in best:
            if second.get(name):
                n = dict(meta[name]); n["_delay1"] = alive[name]; n["_delay2"] = second[name]
                final.append(n)
        final.sort(key=lambda n: (n["_delay1"] + n["_delay2"]) / 2)
        # keep ~40 balanced by region (runner location skews raw ranking)
        quota = {"JP": 14, "HK": 10, "SG": 10, "KR": 6}
        final.sort(key=lambda n: (-friendly(n), (n["_delay1"] + n["_delay2"]) / 2))
        keep, counts = [], {}
        for n in final:
            if counts.get(n["_region"], 0) < quota.get(n["_region"], 0):
                keep.append(n); counts[n["_region"]] = counts.get(n["_region"], 0) + 1
        for n in final:  # fill any shortfall with best remaining
            if len(keep) >= 40: break
            if n not in keep: keep.append(n)
        keep.sort(key=lambda n: (n["_delay1"] + n["_delay2"]) / 2)
        json.dump(keep, open(f"{WORK}/selected.json", "w"), ensure_ascii=False)
        for n in keep:
            print(n["_region"], n["type"], n["server"], n.get("port"), n["_delay1"], n["_delay2"])
        print(f"selected {len(keep)}")
    finally:
        proc.terminate()

# ---------------- warp ----------------
def warp_account():
    if os.path.exists(f"{PRIV}/account.json"):
        return json.load(open(f"{PRIV}/account.json"))
    d = json.load(open(f"{PRIV}/register-response.json"))
    acct = {}
    for line in open(f"{PRIV}/wgcf-account.toml"):
        if "=" in line:
            k, v = line.split("=", 1); acct[k.strip()] = v.strip().strip('"')
    cfg = d["config"]; peer = cfg["peers"][0]
    return {"private_key": acct["private_key"], "public_key": peer["public_key"],
            "v4": cfg["interface"]["addresses"]["v4"],
            "v6": cfg["interface"]["addresses"]["v6"]}

def warp_proxy(name, server, acct, dialer=None):
    p = {"name": name, "type": "wireguard", "server": server, "port": 2408,
         "ip": acct["v4"], "ipv6": acct["v6"], "private-key": acct["private_key"],
         "public-key": acct["public_key"], "allowed-ips": ["0.0.0.0/0", "::/0"],
         "mtu": 1280, "remote-dns-resolve": True, "dns": ["1.1.1.1", "8.8.8.8"],
         "udp": True}
    if dialer: p["dialer-proxy"] = dialer
    return p

def cmd_warp():
    ips = [f"162.159.{b}.{i}" for b in (192, 193, 195) for i in range(1, 255)]
    def ping(ip):
        r = subprocess.run(["sudo", "-n", "ping", "-c", "2", "-W", "1", "-i", "0.2", ip],
                           capture_output=True, text=True)
        if r.returncode != 0: return None
        for line in r.stdout.splitlines():
            if "rtt" in line or "round-trip" in line:
                return float(line.split("=")[1].split("/")[1])
        return 9999.0
    with cf.ThreadPoolExecutor(64) as ex:
        pings = {ip: v for ip, v in zip(ips, ex.map(ping, ips)) if v}
    print(f"ping alive {len(pings)}/{len(ips)}")
    if pings:
        shortlist = [ip for ip, _ in sorted(pings.items(), key=lambda x: x[1])[:36]]
    else:  # ICMP unavailable: stride-sample, real handshake test decides
        print("ping unavailable, stride sampling for handshake test")
        shortlist = ips[::16]
    acct = warp_account()
    proxies = [warp_proxy(f"warp-cand-{i}", ip, acct) for i, ip in enumerate(shortlist)]
    proc = start_mihomo(proxies, [{"name": "G", "type": "select",
                                   "proxies": [p["name"] for p in proxies]}], "test-warp.yaml")
    try:
        first = {}
        for p, ip in zip(proxies, shortlist):      # sequential: shared key
            d = delay(p["name"], 8000); print(ip, d)
            if d: first[ip] = d
        finalists = [ip for ip, _ in sorted(first.items(), key=lambda x: x[1])[:10]]
        scores = {}
        for ip in finalists:
            name = f"warp-cand-{shortlist.index(ip)}"
            runs = [delay(name, 8000) for _ in range(4)]   # sequential 4x
            ok = [r for r in runs if r]
            scores[ip] = {"runs": runs, "ok": len(ok),
                          "median": statistics.median(ok) if ok else None}
            print("finalist", ip, scores[ip])
        ranked = sorted((s for s in scores.items() if s[1]["ok"] >= 3),
                        key=lambda x: x[1]["median"])
        chosen = [ip for ip, _ in ranked[:3]]
        # colo via best entry through mihomo mixed port
        colo = None
        if chosen:
            sel = requests.put(f"{CTRL}/proxies/G", json={"name": f"warp-cand-{shortlist.index(chosen[0])}"})
            print("select warp for trace:", sel.status_code)
            try:
                sess = requests.Session(); sess.trust_env = False
                t = sess.get("https://cp.cloudflare.com/cdn-cgi/trace",
                             proxies={"http": "http://127.0.0.1:7899",
                                      "https": "http://127.0.0.1:7899"}, timeout=20).text
                colo = dict(l.split("=", 1) for l in t.strip().splitlines() if "=" in l)
            except Exception as e: print("trace fail", e)
        json.dump({"pings": pings, "first": first, "scores": scores,
                   "chosen": chosen, "trace": colo},
                  open(f"{WORK}/scan.json", "w"))
        print("chosen", chosen, "trace", colo)
    finally:
        proc.terminate()


# ---------------- refresh candidates ----------------
def cmd_refresh():
    import re
    sources = [
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-JP.yaml",
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-KR.yaml",
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-HK.yaml",
        "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/by-country/clash-SG.yaml",
        "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",
        "https://raw.githubusercontent.com/free-nodes/clashfree/main/sub.yml",
        "https://raw.githubusercontent.com/clashv2ray-hub/clashfree/main/clash.yaml",
    ]
    region_pats = [("JP", r"日本|东京|大阪|🇯🇵|\bJP\b|Japan|Tokyo|Osaka"),
                   ("KR", r"韩国|首尔|🇰🇷|\bKR\b|Korea|Seoul"),
                   ("HK", r"香港|🇭🇰|\bHK\b|Hong\s?Kong"),
                   ("SG", r"新加坡|狮城|🇸🇬|\bSG\b|Singapore")]
    def region(name, url):
        for code, pat in region_pats:
            if re.search(pat, name, re.I): return code
        return next((c for c in ("JP","KR","HK","SG") if f"clash-{c}.yaml" in url), None)
    nodes, seen = [], set()
    for url in sources:
        try:
            r = requests.get(url, timeout=30); r.raise_for_status()
            doc = yaml.safe_load(r.content.decode("utf-8", "ignore"))
            proxies = (doc or {}).get("proxies") or []
        except Exception as e:
            print("source fail", url, e); continue
        kept = 0
        for px in proxies:
            if not isinstance(px, dict) or not px.get("server") or not px.get("type"): continue
            reg = region(str(px.get("name", "")), url)
            if not reg: continue
            key = json.dumps({k: v for k, v in px.items() if k != "name"}, sort_keys=True, default=str)
            if key in seen: continue
            seen.add(key); px = dict(px); px["_region"] = reg; nodes.append(px); kept += 1
        print(url, "proxies", len(proxies), "asia_new", kept)
    if len(nodes) < 50:
        raise SystemExit(f"refresh got only {len(nodes)} candidates, keeping old files")
    chunks = [nodes[i::3] for i in range(3)]
    for i, c in enumerate(chunks):
        json.dump(c, open(f"{WORK}/nodes-{i}.json", "w"), ensure_ascii=False, separators=(",", ":"))
    print("refreshed candidates:", len(nodes))

# ---------------- assemble ----------------
def cmd_assemble(out=None):
    out = out or os.environ.get("SUB_OUT", f"{WORK}/subscription.yaml")
    nodes = json.load(open(f"{WORK}/selected.json"))
    warp = json.load(open(f"{WORK}/scan.json"))
    acct = warp_account()
    proxies, free_names, jp_names = [], [], []
    counters = {}
    for n in nodes:
        counters[n["_region"]] = counters.get(n["_region"], 0) + 1
        p = {k: v for k, v in n.items() if not k.startswith("_")}
        p["name"] = f"{n['_region']}-{n['type']}-{counters[n['_region']]}"
        proxies.append(p); free_names.append(p["name"])
        if n["_region"] == "JP" and friendly(n) >= 4: jp_names.append(p["name"])
    if not jp_names:
        jp_names = [p["name"] for p in proxies if p["name"].startswith("JP-")]
    warp_names = []
    for i, ip in enumerate(warp["chosen"], 1):
        proxies.append(warp_proxy(f"WARP-{i}", ip, acct)); warp_names.append(f"WARP-{i}")
    if warp["chosen"] and jp_names:   # borrowed path first, direct as fallback
        proxies.append(warp_proxy("WARP-JP", warp["chosen"][0], acct, dialer="日本借道"))
        warp_names = ["WARP-JP"] + warp_names
    cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule", "log-level": "info",
        "ipv6": True,
        "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "nameserver": ["223.5.5.5", "119.29.29.29"],
                "proxy-server-nameserver": ["https://dns.alidns.com/dns-query", "223.5.5.5"],
                "fallback": ["1.1.1.1", "8.8.8.8"]},
        "proxies": proxies,
        "proxy-groups": [
            {"name": "节点选择", "type": "select",
             "proxies": ["自动优选", "WARP优选"] + free_names + warp_names + ["DIRECT"]},
            {"name": "自动优选", "type": "url-test", "proxies": free_names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50, "lazy": True},
            {"name": "日本借道", "type": "url-test", "proxies": jp_names,
             "url": "http://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50, "lazy": True},
            {"name": "WARP优选", "type": "fallback", "proxies": warp_names,
             "url": "http://www.gstatic.com/generate_204", "interval": 600, "lazy": True},
        ],
        "rules": ["GEOIP,CN,DIRECT", "MATCH,节点选择"],
    }
    yaml.safe_dump(cfg, open(out, "w"), allow_unicode=True, sort_keys=False)
    os.chmod(out, 0o600)
    report = {"free_nodes": len(free_names), "jp_dialer_pool": len(jp_names),
              "regions": counters,
              "nodes": [{"name": f"{n['_region']}-{n['type']}", "server": n["server"],
                         "port": n.get("port"), "delay1": n.get("_delay1"),
                         "delay2": n.get("_delay2")} for n in nodes],
              "warp_chosen": warp["chosen"], "warp_scores": warp.get("scores"),
              "warp_trace": warp.get("trace"), "warp_ping_alive": len(warp.get("pings", {}))}
    json.dump(report, open(f"{WORK}/summary.json", "w"), ensure_ascii=False, indent=1)
    print(f"wrote {out}: {len(free_names)} free + {warp_names}, JP dialer pool {len(jp_names)}")

if __name__ == "__main__":
    {"nodes": cmd_nodes, "warp": cmd_warp, "assemble": cmd_assemble, "refresh": cmd_refresh}[sys.argv[1]]()
