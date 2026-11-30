"""
generate_logs.py - Synthetic log generator for mini-siem.

Writes realistic SSH auth logs and web server access logs with attacks
mixed into normal traffic, plus a ground-truth labels file so detections
can be measured later.

Outputs (in --out folder):
    auth.log    - OpenSSH logs in classic syslog format
    access.log  - Web server logs in Apache/Nginx "combined" format
    labels.csv  - Which IPs carried out which attack, and when

All IPs come from ranges reserved for documentation (RFC 5737) or private
networks (RFC 1918), so no real address is ever implicated.

Usage:
    python src/generate_logs.py --days 3 --seed 42 --out data
    python src/generate_logs.py --hard      # add evasive attacks designed to beat simple rules
    python src/generate_logs.py --baseline  # normal traffic only (for training ML on "normal")
"""

import argparse
import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOST = "web01"
TZ = timezone(timedelta(hours=4))  # Gulf Standard Time

STAFF = ["alice", "bob", "carol", "dave", "erin", "farah", "omar"]
STAFF_IPS = [f"10.0.0.{i}" for i in range(10, 30)]          # office network
VISITOR_NETS = ["192.0.2.", "198.51.100."]                   # normal web visitors
ATTACKER_NET = "203.0.113."                                  # attackers
BOTNET_NET = "198.18."                                       # botnet (RFC 2544 benchmark range)

COMMON_USERNAMES = ["root", "admin", "test", "user", "oracle", "postgres",
                    "ubuntu", "guest", "ftp", "deploy", "pi", "git"]

PAGES = ["/", "/index.html", "/about", "/contact", "/products", "/products/1",
         "/products/2", "/products/3", "/blog", "/blog/post-1", "/blog/post-2",
         "/login", "/search?q=shoes", "/search?q=bags", "/cart"]
ASSETS = ["/static/css/main.css", "/static/js/app.js", "/static/img/logo.png",
          "/favicon.ico"]

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]

SQLI_PAYLOADS = ["' OR '1'='1", "1' OR 1=1--", "' UNION SELECT username,password FROM users--",
                 "1; DROP TABLE users--", "admin'--", "' AND SLEEP(5)--"]
XSS_PAYLOADS = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
                "javascript:alert(document.cookie)", "<svg/onload=alert(1)>"]
TRAVERSAL_PAYLOADS = ["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd",
                      "....//....//etc/shadow", "..\\..\\windows\\win.ini"]
SCAN_PATHS = ["/admin", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/.env",
              "/.git/config", "/backup.zip", "/config.php", "/server-status",
              "/admin.php", "/db.sql", "/api/v1/users", "/console", "/shell.php",
              "/cgi-bin/test.cgi", "/.aws/credentials", "/debug", "/old", "/test"]
SCANNER_UAS = ["Nikto/2.5.0", "sqlmap/1.8.11#stable (https://sqlmap.org)",
               "Mozilla/5.0 (compatible; Nmap Scripting Engine)", "gobuster/3.6",
               "python-requests/2.32.3"]


class LogGenerator:
    def __init__(self, start, days, seed):
        self.rng = random.Random(seed)
        self.start = start
        self.end = start + timedelta(days=days)
        self.auth = []     # (datetime, line)
        self.access = []   # (datetime, line)
        self.labels = []   # dicts
        self.next_attack_id = 1
        self.used_attacker_ips = set()

    # ---------- helpers ----------
    def rand_time(self, business_hours=False):
        """Random timestamp in range; optionally weighted to 08:00-18:00."""
        span = (self.end - self.start).total_seconds()
        while True:
            t = self.start + timedelta(seconds=self.rng.uniform(0, span))
            if not business_hours or 8 <= t.hour < 18 or self.rng.random() < 0.1:
                return t

    def attacker_ip(self):
        while True:
            ip = ATTACKER_NET + str(self.rng.randint(1, 254))
            if ip not in self.used_attacker_ips:
                self.used_attacker_ips.add(ip)
                return ip

    def visitor_ip(self):
        return self.rng.choice(VISITOR_NETS) + str(self.rng.randint(1, 254))

    def pid(self):
        return self.rng.randint(1000, 65000)

    def port(self):
        return self.rng.randint(32768, 60999)

    def new_attack_id(self):
        attack_id = f"ATK-{self.next_attack_id:03d}"
        self.next_attack_id += 1
        return attack_id

    def label(self, attack, source, ip, t0, t1, detail="", attack_id=None):
        """Record ground truth. A distributed attack has several rows (one per IP)
        that share one attack_id, so it still counts as ONE attack when scoring."""
        self.labels.append({
            "attack_id": attack_id or self.new_attack_id(), "attack_type": attack, "log_source": source, "src_ip": ip,
            "start": t0.isoformat(), "end": t1.isoformat(), "detail": detail,
        })

    # ---------- SSH (auth.log) ----------
    def ssh_line(self, t, msg):
        # Classic syslog timestamp: "Nov  8 09:01:02" (day padded to 2 chars)
        stamp = f"{t.strftime('%b')} {t.day:>2} {t.strftime('%H:%M:%S')}"
        return (t, f"{stamp} {HOST} sshd[{self.pid()}]: {msg}")

    def ssh_success(self, t, user, ip, method="password"):
        port = self.port()
        self.auth.append(self.ssh_line(t, f"Accepted {method} for {user} from {ip} port {port} ssh2"))
        self.auth.append(self.ssh_line(t + timedelta(seconds=1),
                         f"pam_unix(sshd:session): session opened for user {user}(uid=1000) by (uid=0)"))

    def ssh_fail(self, t, user, ip, invalid=False):
        port = self.port()
        if invalid:
            self.auth.append(self.ssh_line(t, f"Invalid user {user} from {ip} port {port}"))
            self.auth.append(self.ssh_line(t, f"Failed password for invalid user {user} from {ip} port {port} ssh2"))
        else:
            self.auth.append(self.ssh_line(t, f"Failed password for {user} from {ip} port {port} ssh2"))

    def normal_ssh(self, count):
        for _ in range(count):
            t = self.rand_time(business_hours=True)
            user = self.rng.choice(STAFF)
            ip = self.rng.choice(STAFF_IPS)
            # People mistype passwords now and then
            if self.rng.random() < 0.12:
                for i in range(self.rng.randint(1, 2)):
                    self.ssh_fail(t, user, ip)
                    t += timedelta(seconds=self.rng.randint(3, 15))
            method = "publickey" if self.rng.random() < 0.6 else "password"
            self.ssh_success(t, user, ip, method)

    def ssh_brute_force(self, succeed=False):
        """One IP hammers one account with many fast guesses."""
        ip = self.attacker_ip()
        user = self.rng.choice(["root", "admin"] + STAFF[:2])
        t0 = t = self.rand_time()
        for _ in range(self.rng.randint(40, 150)):
            self.ssh_fail(t, user, ip, invalid=user not in STAFF and user != "root")
            t += timedelta(seconds=self.rng.uniform(0.5, 4))
        if succeed:
            self.ssh_success(t, user, ip)
        self.label("ssh_brute_force", "auth", ip, t0, t,
                   f"target={user}; succeeded={succeed}")

    def ssh_password_spray(self):
        """One IP tries a few passwords against many accounts, slowly."""
        ip = self.attacker_ip()
        users = self.rng.sample(STAFF + COMMON_USERNAMES, k=self.rng.randint(10, 16))
        t0 = t = self.rand_time()
        for _round in range(self.rng.randint(2, 3)):
            for user in users:
                self.ssh_fail(t, user, ip, invalid=user not in STAFF and user != "root")
                t += timedelta(seconds=self.rng.uniform(20, 90))
        self.label("ssh_password_spray", "auth", ip, t0, t, f"accounts={len(users)}")

    def ssh_user_enum(self):
        """One IP probes for which usernames exist."""
        ip = self.attacker_ip()
        t0 = t = self.rand_time()
        for user in self.rng.sample(COMMON_USERNAMES, k=len(COMMON_USERNAMES)):
            self.ssh_fail(t, user, ip, invalid=user != "root")
            t += timedelta(seconds=self.rng.uniform(1, 6))
        self.label("ssh_user_enumeration", "auth", ip, t0, t)

    # ---------- Web (access.log) ----------
    def web_line(self, t, ip, method, path, status, size, ua, referer="-"):
        stamp = t.strftime("%d/%b/%Y:%H:%M:%S %z")
        return (t, f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" "{ua}"')

    def normal_web(self, sessions):
        for _ in range(sessions):
            ip = self.visitor_ip()
            ua = self.rng.choice(BROWSER_UAS)
            t = self.rand_time(business_hours=True)
            prev = "-"
            for _ in range(self.rng.randint(2, 10)):
                page = self.rng.choice(PAGES)
                status = 200 if self.rng.random() > 0.03 else 404
                self.access.append(self.web_line(t, ip, "GET", page, status,
                                                 self.rng.randint(2000, 40000), ua, prev))
                for asset in self.rng.sample(ASSETS, k=self.rng.randint(0, 3)):
                    self.access.append(self.web_line(t + timedelta(milliseconds=200), ip, "GET",
                                                     asset, 200, self.rng.randint(500, 90000), ua,
                                                     f"https://shop.example{page}"))
                if page == "/login" and self.rng.random() < 0.5:
                    t += timedelta(seconds=self.rng.randint(5, 20))
                    self.access.append(self.web_line(t, ip, "POST", "/login",
                                                     302, 0, ua, "https://shop.example/login"))
                prev = f"https://shop.example{page}"
                t += timedelta(seconds=self.rng.randint(5, 120))

    def web_payload_attack(self, kind, payloads, param_paths):
        ip = self.attacker_ip()
        ua = self.rng.choice(SCANNER_UAS[1:] + BROWSER_UAS[:1])
        t0 = t = self.rand_time()
        for _ in range(self.rng.randint(8, 30)):
            payload = self.rng.choice(payloads)
            base = self.rng.choice(param_paths)
            # URL-encode a few characters the way a real client would
            enc = payload.replace(" ", "%20").replace("<", "%3C").replace(">", "%3E").replace('"', "%22")
            status = self.rng.choice([200, 400, 403, 500])
            self.access.append(self.web_line(t, ip, "GET", f"{base}{enc}", status,
                                             self.rng.randint(0, 5000), ua))
            t += timedelta(seconds=self.rng.uniform(0.3, 5))
        self.label(kind, "access", ip, t0, t)

    def web_scan(self):
        """Directory / vulnerability scanner: lots of requests, mostly 404."""
        ip = self.attacker_ip()
        ua = self.rng.choice(SCANNER_UAS)
        t0 = t = self.rand_time()
        paths = SCAN_PATHS * self.rng.randint(2, 5)
        self.rng.shuffle(paths)
        for path in paths:
            status = 404 if self.rng.random() < 0.85 else self.rng.choice([200, 301, 403])
            self.access.append(self.web_line(t, ip, "GET", path, status,
                                             self.rng.randint(0, 800), ua))
            t += timedelta(seconds=self.rng.uniform(0.05, 0.6))
        self.label("web_scan", "access", ip, t0, t, f"ua={ua}")

    def web_login_brute_force(self):
        ip = self.attacker_ip()
        ua = "python-requests/2.32.3"
        t0 = t = self.rand_time()
        for _ in range(self.rng.randint(50, 200)):
            self.access.append(self.web_line(t, ip, "POST", "/login", 401, 312, ua))
            t += timedelta(seconds=self.rng.uniform(0.2, 2))
        self.label("web_login_brute_force", "access", ip, t0, t)

    # ---------- Evasive attacks (--hard) ----------
    def botnet_ip(self):
        while True:
            ip = f"{BOTNET_NET}{self.rng.randint(0, 1)}.{self.rng.randint(1, 254)}"
            if ip not in self.used_attacker_ips:
                self.used_attacker_ips.add(ip)
                return ip

    def ssh_low_and_slow(self):
        """Brute force, but one guess every 10-25 minutes so it never forms a burst."""
        ip = self.attacker_ip()
        user = self.rng.choice(["root", "admin"] + STAFF[:3])
        t0 = t = self.rand_time()
        guesses = self.rng.randint(30, 50)
        for _ in range(guesses):
            self.ssh_fail(t, user, ip, invalid=user not in STAFF and user != "root")
            t += timedelta(minutes=self.rng.uniform(10.5, 25))
        self.label("ssh_low_and_slow", "auth", ip, t0, t, f"target={user}; guesses={guesses}")

    def ssh_distributed_brute_force(self):
        """A botnet: many IPs, each making only 1-3 guesses at the same account."""
        attack_id = self.new_attack_id()
        user = self.rng.choice(["root"] + STAFF[:3])
        t_start = self.rand_time()
        n_ips = self.rng.randint(25, 45)
        for _ in range(n_ips):
            ip = self.botnet_ip()
            t0 = t = t_start + timedelta(minutes=self.rng.uniform(0, 40))
            for _ in range(self.rng.randint(1, 3)):
                self.ssh_fail(t, user, ip, invalid=user not in STAFF and user != "root")
                t += timedelta(seconds=self.rng.uniform(5, 60))
            self.label("ssh_distributed_brute_force", "auth", ip, t0, t,
                       f"target={user}; botnet_size={n_ips}", attack_id=attack_id)

    def web_obfuscated_payloads(self, kind, payloads, param_paths):
        """Same attacks as before, written to dodge simple text patterns,
        and sent with a normal browser user agent."""
        ip = self.attacker_ip()
        ua = self.rng.choice(BROWSER_UAS)
        t0 = t = self.rand_time()
        for _ in range(self.rng.randint(6, 15)):
            payload = self.rng.choice(payloads)
            self.access.append(self.web_line(t, ip, "GET", f"{self.rng.choice(param_paths)}{payload}",
                                             self.rng.choice([200, 400, 403, 500]),
                                             self.rng.randint(0, 5000), ua))
            t += timedelta(seconds=self.rng.uniform(2, 20))
        self.label(kind, "access", ip, t0, t, "obfuscated")

    def web_stealth_scan(self):
        """Scanner disguised as Chrome, requesting one path every 6-20 minutes."""
        ip = self.attacker_ip()
        ua = BROWSER_UAS[0]
        t0 = t = self.rand_time()
        paths = self.rng.sample(SCAN_PATHS, k=len(SCAN_PATHS)) + self.rng.sample(SCAN_PATHS, k=10)
        for path in paths:
            status = 404 if self.rng.random() < 0.85 else self.rng.choice([200, 301, 403])
            self.access.append(self.web_line(t, ip, "GET", path, status, self.rng.randint(0, 800), ua))
            t += timedelta(minutes=self.rng.uniform(6, 20))
        self.label("web_stealth_scan", "access", ip, t0, t, f"requests={len(paths)}")

    def build_hard(self, days):
        # Payloads use SQL comments instead of spaces, odd operators and
        # double URL-encoding (%2527 decodes to %27, which decodes to ').
        sqli_obf = ["1'/**/OR/**/'1'='1", "1'/**/UnIoN/**/SeLeCt/**/username,password/**/FROM/**/users--",
                    "1'||'1'='1", "admin'%23", "1%2527%2520OR%25201%253D1", "1'%0aOR%0a1=1%23"]
        xss_obf = ["%253Cscript%253Ealert(1)%253C/script%253E", "%3Cbody%20onpageshow=alert(1)%3E",
                   "%3Ciframe%20src=javascript%26colon;alert(1)%3E", "%3Cdetails%20open%20ontoggle=alert(1)%3E"]
        self.ssh_low_and_slow()
        self.web_stealth_scan()
        for _ in range(max(1, days)):
            self.ssh_distributed_brute_force()
            self.web_obfuscated_payloads("web_sqli_obfuscated", sqli_obf,
                                         ["/products?id=", "/search?q=", "/login?user="])
            self.web_obfuscated_payloads("web_xss_obfuscated", xss_obf,
                                         ["/search?q=", "/contact?msg=", "/blog?comment="])

    # ---------- run ----------
    def build(self, days, attacks=True):
        self.normal_ssh(count=60 * days)
        self.normal_web(sessions=400 * days)
        if not attacks:
            return

        for _ in range(2 * days):
            self.ssh_brute_force(succeed=False)
        self.ssh_brute_force(succeed=True)   # one that gets in: highest severity
        for _ in range(max(1, days)):
            self.ssh_password_spray()
            self.ssh_user_enum()

        sqli_targets = ["/products?id=", "/search?q=", "/login?user="]
        xss_targets = ["/search?q=", "/contact?msg=", "/blog?comment="]
        trav_targets = ["/download?file=", "/static/", "/view?page="]
        for _ in range(max(1, days)):
            self.web_payload_attack("web_sqli", SQLI_PAYLOADS, sqli_targets)
            self.web_payload_attack("web_xss", XSS_PAYLOADS, xss_targets)
            self.web_payload_attack("web_path_traversal", TRAVERSAL_PAYLOADS, trav_targets)
            self.web_scan()
            self.web_login_brute_force()

    def write(self, out):
        out.mkdir(parents=True, exist_ok=True)
        for name, rows in (("auth.log", self.auth), ("access.log", self.access)):
            rows.sort(key=lambda r: r[0])
            with open(out / name, "w", encoding="utf-8", newline="\n") as f:
                f.writelines(line + "\n" for _, line in rows)
        self.labels.sort(key=lambda r: r["start"])
        fields = ["attack_id", "attack_type", "log_source", "src_ip", "start", "end", "detail"]
        with open(out / "labels.csv", "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            w.writerows(self.labels)


def main():
    p = argparse.ArgumentParser(description="Generate synthetic security logs.")
    p.add_argument("--days", type=int, default=3, help="days of logs to generate (default 3)")
    p.add_argument("--seed", type=int, default=42, help="random seed for repeatable output")
    p.add_argument("--out", type=Path, default=Path("data"), help="output folder (default data/)")
    p.add_argument("--start", help="start date YYYY-MM-DD (default: N days before today)")
    p.add_argument("--hard", action="store_true", help="also add evasive attacks")
    p.add_argument("--baseline", action="store_true", help="normal traffic only, no attacks")
    args = p.parse_args()

    if args.start:
        start = datetime.strptime(args.start, "%Y-%m-%d").replace(tzinfo=TZ)
    else:
        start = datetime.now(TZ).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=args.days)
    gen = LogGenerator(start, args.days, args.seed)
    if args.baseline and args.hard:
        p.error("--baseline and --hard can't be used together")
    gen.build(args.days, attacks=not args.baseline)
    if args.hard:
        gen.build_hard(args.days)
    gen.write(args.out)

    print(f"Wrote {len(gen.auth):,} auth lines, {len(gen.access):,} access lines, "
          f"{len({l['attack_id'] for l in gen.labels})} labelled attacks to {args.out.resolve()}")


if __name__ == "__main__":
    main()
