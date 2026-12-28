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

def start_mihomo(proxies, groups, fname, ctrl_port=9099, mixed_port=7899):
    cfg = {"mixed-port": mixed_port, "external-controller": f"127.0.0.1:{ctrl_port}",
           "mode": "rule", "log-level": "warning", "ipv6": True,
           "proxies": proxies, "proxy-groups": groups, "rules": ["MATCH," + groups[0]["name"]]}
    path = f"{WORK}/{fname}"
    yaml.safe_dump(cfg, open(path, "w"), allow_unicode=True, sort_keys=False)
    proc = subprocess.Popen([MIHOMO, "-f", path, "-d", WORK],
                            stdout=open(f"{WORK}/mihomo-{fname}.log", "w"),
                            stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            requests.get(f"http://127.0.0.1:{ctrl_port}/version", timeout=2); return proc
        except Exception: time.sleep(0.5)
    raise RuntimeError("mihomo did not start")

def delay(name, timeout_ms=6000, ctrl=CTRL):
    try:
        r = requests.get(f"{ctrl}/proxies/{urllib.parse.quote(name, safe='')}/delay",
                         params={"url": TEST_URL, "timeout": timeout_ms}, timeout=timeout_ms/1000 + 5)
        return r.json().get("delay") if r.status_code == 200 else None
    except Exception:
        return None

def friendly(n):
    """Empirical score from the user's CN network test (2026-12-28):
    http proxy and vless-ws connected; reality, hysteria2, vmess-tls on
    odd ports and plain ss all timed out."""
    t = n.get("type")
    if t == "http": return 6
    if t == "socks5": return 4
    score = 0
    if n.get("network") == "ws": score += 4
    if n.get("network") == "grpc": score += 2
    if n.get("port") in (443, 8443, 2053, 2083, 2087, 2096): score += 1
    if n.get("tls") and t in ("trojan", "vless", "vmess"): score += 1
    if n.get("reality-opts"): score -= 5
    if t in ("hysteria2", "tuic"): score -= 3
    if t == "ss": score -= 2
    return score


# ---------------- open http/socks proxy pool ----------------
# User network test: http/socks5 connect, most v2ray types time out.
# Scan public proxy lists, delay-test with mihomo, keep Asia (JP/HK/SG/KR).
PROXY_LISTS = [
    ("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("http", "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt"),
    ("http", "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/https.txt"),
    ("socks5", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"),
    ("socks5", "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt"),
    ("socks5", "https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt"),
    ("socks5", "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt"),
    ("socks5", "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt"),
    ("http", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt"),
    ("socks5", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt"),
    ("http", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt"),
    ("socks5", "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt"),
]

def fetch_open_proxies(cap=2600):
    import re as _re
    seen, out = set(), []
    for typ, url in PROXY_LISTS:
        try:
            r = requests.get(url, timeout=30); r.raise_for_status()
        except Exception as e:
            print("proxy list fail", url, e); continue
        n0 = len(out)
        for line in r.text.splitlines():
            m = _re.search(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})", line.strip())
            if not m: continue
            ip, port = m.group(1), int(m.group(2))
            if port < 1 or port > 65535: continue
            key = (typ, ip, port)
            if key in seen: continue
            seen.add(key)
            out.append({"type": typ, "server": ip, "port": port})
        print(url, "new", len(out) - n0)
    # interleave http/socks so cap keeps both types
    http = [x for x in out if x["type"] == "http"]
    socks = [x for x in out if x["type"] == "socks5"]
    mixed = []
    for i in range(max(len(http), len(socks))):
        if i < len(http): mixed.append(http[i])
        if i < len(socks): mixed.append(socks[i])
    return mixed[:cap]

def _geo_reader():
    try:
        import maxminddb
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "maxminddb"], check=False)
        import maxminddb
    path = f"{WORK}/Country.mmdb"
    if not os.path.exists(path) or os.path.getsize(path) < 1000000:
        r = requests.get("https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb",
                         timeout=60)
        r.raise_for_status(); open(path, "wb").write(r.content)
    return maxminddb.open_database(path)

OPEN_STATS = {}
def scan_open_proxies(exclude_keys, want=30):
    all_cands = fetch_open_proxies(cap=30000)
    OPEN_STATS["fetched"] = len(all_cands)
    reader = _geo_reader()
    def cc(ip):
        try:
            r = reader.get(ip)
            return (r or {}).get("country", {}).get("iso_code")
        except Exception:
            return None
    cands = []
    for c in all_cands:
        reg = cc(c["server"])
        if reg in ("JP", "HK", "SG", "KR", "TW", "MY", "TH", "VN", "ID", "PH") and (c["server"], c["port"], c["type"]) not in exclude_keys:
            c = dict(c); c["_region"] = reg; cands.append(c)
    # interleave regions/types, cap delay-test load
    cands.sort(key=lambda c: (c["_region"], c["type"]))
    mixed, buckets = [], {}
    for c in cands: buckets.setdefault((c["_region"], c["type"]), []).append(c)
    while buckets and len(mixed) < 2600:
        for k in list(buckets):
            if buckets[k]: mixed.append(buckets[k].pop(0))
            if not buckets[k]: del buckets[k]
            if len(mixed) >= 2600: break
    cands = mixed
    OPEN_STATS["asia_candidates"] = len(cands)
    print(f"open proxy asia candidates {len(cands)} (from {len(all_cands)})")
    if not cands: return []
    proxies = []
    for i, c in enumerate(cands):
        px = {"name": f"op-{i}", "type": c["type"], "server": c["server"], "port": c["port"]}
        if c["type"] == "socks5": px["udp"] = True
        proxies.append(px)
    proc = start_mihomo(proxies, [{"name": "G", "type": "select",
                                   "proxies": [p["name"] for p in proxies]}], "test-open.yaml",
                        ctrl_port=9100, mixed_port=7900)
    try:
        def one(i):
            return i, delay(f"op-{i}", 7000, ctrl="http://127.0.0.1:9100")
        alive = {}
        with cf.ThreadPoolExecutor(64) as ex:
            for i, d in ex.map(one, range(len(cands))):
                if d: alive[i] = d
        OPEN_STATS["alive"] = len(alive)
        print(f"open proxies alive {len(alive)}/{len(cands)}")
        best = sorted(((d, i) for i, d in alive.items()))[:120]
        def two(item):
            d, i = item
            return i, d, delay(f"op-{i}", 6000, ctrl="http://127.0.0.1:9100")
        kept = []
        with cf.ThreadPoolExecutor(48) as ex:
            for i, d1, d2 in ex.map(two, best):
                if d2 or d1 < 1500:
                    c = dict(cands[i]); c["_delay1"], c["_delay2"] = d1, d2 or d1
                    kept.append(c)
        kept.sort(key=lambda c: (c["_delay1"] + c["_delay2"]) / 2)
        OPEN_STATS["kept"] = len(kept)
        print(f"open proxies kept {len(kept)}")
        return kept[:want]
    finally:
        proc.terminate()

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
        # user test 2026-12-28: only http/socks5/ws connected, vmess/vless-tcp
        # all timed out -> keep friendly>=4 only, up to 40
        quota = {"JP": 16, "HK": 12, "SG": 10, "KR": 8}
        final.sort(key=lambda n: (-friendly(n), (n["_delay1"] + n["_delay2"]) / 2))
        pool = [n for n in final if friendly(n) >= 4]
        keep, counts = [], {}
        for n in pool:
            if counts.get(n["_region"], 0) < quota.get(n["_region"], 0):
                keep.append(n); counts[n["_region"]] = counts.get(n["_region"], 0) + 1
        for n in pool:
            if len(keep) >= 40: break
            if n not in keep: keep.append(n)
        if len(keep) < 12:  # too few usable types: top up with next best
            for n in final:
                if len(keep) >= 12: break
                if n not in keep: keep.append(n)
        try:
            exclude = {(n["server"], n.get("port"), n["type"]) for n in keep}
            extra = scan_open_proxies(exclude, want=max(0, 40 - len(keep)))
            print(f"merging {len(extra)} open proxies")
            keep = keep + extra
        except Exception as e:
            OPEN_STATS["error"] = f"{type(e).__name__}: {e}"
            print("open proxy scan failed, keeping node selection only:", e)
        json.dump(OPEN_STATS, open(f"{WORK}/open-stats.json", "w"))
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
        "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml",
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

    # link-format sources (vmess/trojan/ss/vless share links)
    import base64 as _b64, urllib.parse as _up
    def parse_link(line):
        try:
            if line.startswith("vmess://"):
                d = json.loads(_b64.b64decode(line[8:] + "==").decode("utf-8", "ignore"))
                px = {"name": d.get("ps", ""), "type": "vmess", "server": d.get("add"),
                      "port": int(d.get("port", 0)), "uuid": d.get("id"),
                      "alterId": int(d.get("aid", 0)), "cipher": d.get("scy", "auto"),
                      "tls": d.get("tls") == "tls", "network": d.get("net", "tcp"),
                      "servername": d.get("sni") or d.get("host", "")}
                if d.get("net") == "ws":
                    px["ws-opts"] = {"path": d.get("path", "/"),
                                     "headers": {"Host": d.get("host", "")}}
                return px
            u = _up.urlparse(line); q = dict(_up.parse_qsl(u.query))
            name = _up.unquote(u.fragment)
            if line.startswith("trojan://"):
                return {"name": name, "type": "trojan", "server": u.hostname,
                        "port": u.port, "password": _up.unquote(u.username or ""),
                        "sni": q.get("sni", ""), "skip-cert-verify": True}
            if line.startswith("vless://"):
                px = {"name": name, "type": "vless", "server": u.hostname,
                      "port": u.port, "uuid": u.username,
                      "tls": q.get("security") in ("tls", "reality"),
                      "network": q.get("type", "tcp"), "servername": q.get("sni", "")}
                if q.get("type") == "ws":
                    px["ws-opts"] = {"path": q.get("path", "/"),
                                     "headers": {"Host": q.get("host", "")}}
                if q.get("security") == "reality":
                    px["reality-opts"] = {"public-key": q.get("pbk", ""),
                                          "short-id": q.get("sid", "")}
                    px["client-fingerprint"] = q.get("fp", "chrome")
                return px
            if line.startswith("ss://"):
                body = line[5:].split("#")[0]
                if "@" in body:
                    cred, hostport = body.rsplit("@", 1)
                    try: cred = _b64.b64decode(cred + "==").decode()
                    except Exception: cred = _up.unquote(cred)
                    method, _, password = cred.partition(":")
                    host, _, port = hostport.rpartition(":")
                    return {"name": name, "type": "ss", "server": host,
                            "port": int(port), "cipher": method, "password": password}
            if line.startswith("hysteria2://") or line.startswith("hy2://"):
                return {"name": name, "type": "hysteria2", "server": u.hostname,
                        "port": u.port, "password": _up.unquote(u.username or ""),
                        "sni": q.get("sni", ""), "skip-cert-verify": True}
        except Exception:
            return None
        return None
    for url in ["https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
                "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"]:
        try:
            r = requests.get(url, timeout=30); r.raise_for_status(); txt = r.text
            if "://" not in txt[:300]:
                txt = _b64.b64decode(txt).decode("utf-8", "ignore")
        except Exception as e:
            print("source fail", url, e); continue
        kept = 0
        for line in txt.splitlines():
            px = parse_link(line.strip())
            if not px or not px.get("server") or not px.get("port"): continue
            reg = region(str(px.get("name", "")), url)
            if not reg: continue
            key = json.dumps({k: v for k, v in px.items() if k != "name"}, sort_keys=True, default=str)
            if key in seen: continue
            seen.add(key); px["_region"] = reg; nodes.append(px); kept += 1
        print(url, "links asia_new", kept)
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
        if p["type"] == "socks5": p["udp"] = True
        proxies.append(p); free_names.append(p["name"])
        if friendly(n) >= 4: jp_names.append(p["name"])
    if not jp_names:
        jp_names = [p["name"] for p in proxies if not p["name"].startswith("WARP")][:10]
    warp_names = []
    for i, ip in enumerate(warp["chosen"], 1):
        proxies.append(warp_proxy(f"WARP-{i}", ip, acct)); warp_names.append(f"WARP-{i}")
    if warp["chosen"] and jp_names:   # direct first (719ms on user net), borrowed last
        proxies.append(warp_proxy("WARP-JP", warp["chosen"][0], acct, dialer="借道优选"))
        warp_names = warp_names + ["WARP-JP"]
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
            {"name": "借道优选", "type": "url-test", "proxies": jp_names,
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
              "warp_trace": warp.get("trace"), "warp_ping_alive": len(warp.get("pings", {})),
              "open_proxy_stats": (json.load(open(f"{WORK}/open-stats.json"))
                                   if os.path.exists(f"{WORK}/open-stats.json") else None)}
    json.dump(report, open(f"{WORK}/summary.json", "w"), ensure_ascii=False, indent=1)
    print(f"wrote {out}: {len(free_names)} free + {warp_names}, JP dialer pool {len(jp_names)}")

if __name__ == "__main__":
    {"nodes": cmd_nodes, "warp": cmd_warp, "assemble": cmd_assemble, "refresh": cmd_refresh}[sys.argv[1]]()
