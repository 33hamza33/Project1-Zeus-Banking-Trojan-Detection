#!/usr/bin/env python3
"""endpoint_sensor.py - lightweight Sysmon-like sensor for the Linux lab container.
It OBSERVES the real system (polling /proc and the file system) and writes one JSON
event per line, using Sysmon event IDs so the Splunk searches look familiar:
  EventID 1  = process creation        EventID 3  = network connection
  EventID 11 = file created            EventID 13 = registry value set (emulated hive file)
"""
import os, time, json, socket
OUT = "/logs/endpoint/sysmon.json"; WATCH = "/victim/C"; REG = "/victim/C/registry"
HOST = socket.gethostname()
def emit(ev):
    ev.update({"host": HOST, "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z")})
    with open(OUT, "a") as f: f.write(json.dumps(ev) + "\n")
def procs():
    r = {}
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open(f"/proc/{p}/cmdline","rb") as f: cmd = f.read().replace(b"\0", b" ").decode(errors="replace").strip()
                with open(f"/proc/{p}/stat") as f: st = f.read()
                comm = st[st.find("(")+1:st.rfind(")")]; ppid = int(st[st.rfind(")")+2:].split()[1])
                try: exe = os.readlink(f"/proc/{p}/exe")
                except OSError: exe = ""
                r[int(p)] = (comm, ppid, cmd, exe)
            except Exception: pass
    return r
def tcp_conns():
    out = set()
    for fn in ("/proc/net/tcp",):
        try:
            for line in open(fn).readlines()[1:]:
                f = line.split(); st = f[3]
                if st not in ("01", "02"): continue  # ESTABLISHED / SYN_SENT
                def dec(x):
                    ip, port = x.split(":"); return socket.inet_ntoa(bytes.fromhex(ip)[::-1]), int(port, 16)
                (lip, lp), (rip, rp) = dec(f[1]), dec(f[2]); out.add((lip, lp, rip, rp, int(f[9])))
        except Exception: pass
    return out
def inode_owner():
    m = {}
    for p in os.listdir("/proc"):
        if not p.isdigit(): continue
        try:
            for fd in os.listdir(f"/proc/{p}/fd"):
                l = os.readlink(f"/proc/{p}/fd/{fd}")
                if l.startswith("socket:["): m[int(l[8:-1])] = int(p)
        except Exception: pass
    return m
def files():
    s = {}
    for d, _, fs in os.walk(WATCH):
        for x in fs:
            p = os.path.join(d, x)
            try: s[p] = os.stat(p).st_size
            except OSError: pass
    return s
os.makedirs(os.path.dirname(OUT), exist_ok=True)
emit({"EventID": 4, "EventType": "SensorStarted", "Message": "endpoint sensor started"})
seen_p, seen_f, seen_c, reg_lines = procs(), files(), set(), 0
while True:
    time.sleep(0.5)
    cur = procs()
    for pid, (comm, ppid, cmd, exe) in cur.items():
        if pid not in seen_p or seen_p[pid][0] != comm:
            par = cur.get(ppid, seen_p.get(ppid, ("?",0,"","")))
            emit({"EventID": 1, "EventType": "ProcessCreate", "ProcessId": pid, "Image": exe, "ProcessName": comm,
                  "CommandLine": cmd, "ParentProcessId": ppid, "ParentImage": par[3], "ParentProcessName": par[0]})
    seen_p = cur
    fs = files()
    for p in fs:
        if p not in seen_f:
            emit({"EventID": 11, "EventType": "FileCreate", "TargetFilename": p, "Size": fs[p]})
            if p.startswith(REG):
                pass
    seen_f = fs
    for d, _, xs in os.walk(REG):
        for x in xs:
            lines = open(os.path.join(d, x)).read().splitlines()
            key = None
            for ln in lines[reg_lines:]:
                if ln.startswith("["): key = ln.strip("[]")
                elif "=" in ln and key:
                    name, val = ln.split("=", 1)
                    emit({"EventID": 13, "EventType": "RegistryValueSet", "TargetObject": key + "\\" + name.strip('"'),
                          "Details": val.strip('"').replace("\\\\", "\\")})
            reg_lines = len(lines)
    owners = inode_owner(); cc = tcp_conns()
    for c in cc - seen_c:
        pid = owners.get(c[4]); comm = cur.get(pid, ("?",))[0] if pid else "?"
        if c[3] in (80, 443, 8080):
            emit({"EventID": 3, "EventType": "NetworkConnect", "ProcessId": pid, "ProcessName": comm,
                  "SourceIp": c[0], "SourcePort": c[1], "DestinationIp": c[2], "DestinationPort": c[3]})
    seen_c = cc
