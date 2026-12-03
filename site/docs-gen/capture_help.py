#!/usr/bin/env python3
"""Capture every services HELP text for the docs, from a throwaway server.

  python capture_help.py <repo> <ver>      e.g. ../../.wt/stage3 1.1

Builds beeircd from <repo>, starts it on 127.0.0.1 with a new database and a
random admin password, registers the admin nick, asks each service for HELP,
HELP ALL and HELP <command>, stops the server and writes data/<ver>/help.json.
"""
import json, os, re, secrets, shutil, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = ["NickServ", "ChanServ", "MemoServ", "HostServ", "BotServ", "OperServ", "AdminServ", "Global"]
NICK = "DocsBee"

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

class IRC:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port)); self.s.settimeout(0.3)
    def w(self, line):
        self.s.sendall((line + "\r\n").encode())
    def rd(self, t=1.0):
        buf, end, last = "", time.time() + t, time.time()
        while time.time() < end:
            try:
                d = self.s.recv(65536).decode(errors="replace")
                if not d: break
                buf += d; last = time.time()
                for l in d.split("\r\n"):
                    if l.startswith("PING"): self.w("PONG" + l[4:])
            except socket.timeout:
                if buf and time.time() - last > 0.6: break
        mark = " NOTICE %s :" % NICK
        return [l.split(mark, 1)[1] for l in buf.split("\r\n") if mark in l and not l.startswith(":irc.docs.test")]

def capture(port, pw):
    c = IRC(port)
    c.w("NICK " + NICK); c.w("USER d 0 * :docs"); time.sleep(2); c.rd(1)
    c.w("PRIVMSG NickServ :REGISTER %s docs@example.org" % pw); time.sleep(1.5); c.rd(1)
    c.w("OPER %s %s" % (NICK, pw)); time.sleep(1); c.rd(1)
    res = {}
    for svc in SERVICES:
        c.w("PRIVMSG %s :HELP" % svc); idx = c.rd(2.5)
        c.w("PRIVMSG %s :HELP ALL" % svc); allx = c.rd(3)
        cmds, group = [], ""
        for l in allx:
            if l and not l.startswith(" ") and not l.startswith("Every") and not l.startswith("More"):
                group = l.rstrip(":")
            m = re.match(r"^  ([A-Z][A-Z0-9]+)\s{1,}(.*)$", l)
            if m: cmds.append([m.group(1), m.group(2), group])
        full = {}
        for cmd, *_ in cmds:
            c.w("PRIVMSG %s :HELP %s" % (svc, cmd)); full[cmd] = c.rd(2.5)
        res[svc] = {"index": idx, "all": allx, "commands": cmds, "oper": [], "help": full}
        print(svc, len(cmds), "commands", file=sys.stderr)
    c.w("QUIT")
    return res

def main():
    repo, ver = os.path.abspath(sys.argv[1]), sys.argv[2]
    tmp = tempfile.mkdtemp(prefix="beeircd-docs-")
    exe = os.path.join(tmp, "beeircd.exe" if os.name == "nt" else "beeircd")
    proc = None
    try:
        subprocess.run(["go", "build", "-o", exe, "./cmd/beeircd"], cwd=repo, check=True)
        pw = secrets.token_urlsafe(18)
        hashed = subprocess.run([exe, "mkpasswd"], input=pw + "\n", capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1]
        port = free_port()
        with open(os.path.join(tmp, "beeircd.conf"), "w", encoding="utf-8") as f:
            f.write('[server]\nname = "irc.docs.test"\nnetwork = "DocsTest"\nsid = "0DT"\n'
                    '[[listen]]\naddress = "127.0.0.1:%d"\n'
                    '[services]\ndatabase = "services.db"\nadmin = "%s"\nadmin_password = "%s"\n'
                    'admin_hosts = ["*@127.0.0.1"]\nreg_delay = "0s"\n'
                    '[cloak]\nenabled = false\n' % (port, NICK, hashed))
        proc = subprocess.Popen([exe, "run", "-config", "beeircd.conf"], cwd=tmp,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try: socket.create_connection(("127.0.0.1", port), 0.2).close(); break
            except OSError: time.sleep(0.2)
        res = capture(port, pw)
        if sum(len(v["commands"]) for v in res.values()) < 50:
            sys.exit("too few commands captured, help.json not written")
        os.makedirs(os.path.join(HERE, "data", ver), exist_ok=True)
        with open(os.path.join(HERE, "data", ver, "help.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(res, f, indent=1, ensure_ascii=False)
        print("help.json for", ver, "written")
    finally:
        if proc:
            proc.terminate()
            try: proc.wait(10)
            except subprocess.TimeoutExpired: proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
