#!/usr/bin/python3
"""Read-only Ubuntu triage. No uploads, active probes, repairs or external dependencies.

Run as the normal operator with /usr/bin/python3 -I -S -B. Optionally run
sudo -v first and pass --system for the fixed privileged queries below.
--local reveals login and account details. Keep that output on the host.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time


ROOT = Path("/home/ubuntu/carz")
WINDOW = 30 * 86400
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
DB_PORTS = {3306, 5432, 5433, 6379, 6380, 9200, 27017}
BINARIES = {
    "74f7a5fb805e836ff141df1aea2d2ad817286d889c4e6bd380a93bf8fb40f1fb": "v0.1.0/1",
    "4d92a3b9665df7a6de5c9840412798b9d14d9629dda05c075563ed20f5934bbc": "v0.2.0",
    "ffee422303c1fe411dd8e576981ddcad17138559eecc9f69fbb7cfb8b98cc800": "v0.2.1",
}
# Static deployment files common to the verified public Carz releases.
CONTROL = {
    "compose.yaml": "332420839659fd382f505a600668d0fe65200e35be6c5f796a7e34a93d1807a8",
    "Dockerfile": "feb65f643b02c8e7f74a7af602a2710d673c88b61ba58d6ba49f17e65da05a85",
    ".dockerignore": "059b5aca0c7edafee5d9a7003f4391bf6444afc46b134046f05b8e334187648c",
    "install-server.sh": "48e751c832bbe10d4f5bc8d49188700a09626108e7350859d04e7c78f6bff3c0",
    "scripts/install-server.py": "e88f4032054518f18b73fde1852188264f0396c27706c02130c959274b42e0af",
    "deploy/init-runtime.sql": "cb514f11d36e55da6f5cde34e762b20b6ed9885afe69a0c91577fb4249146f78",
}


def read_command(*args, admin=False):
    # Do not execute a shell, source .env or pass the operator's environment.
    prefix = ["/usr/bin/sudo", "-n", "--"] if admin else []
    try:
        p = subprocess.run([*prefix, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, cwd="/", env=ENV, timeout=12)
        if p.returncode == 0:
            return p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def stamp(seconds):
    return datetime.fromtimestamp(seconds).astimezone().strftime("%Y-%m-%d %H:%M:%S%z")


def journal(tags, pattern, limit, admin, messages=True):
    fields = "_BOOT_ID,_PID,_AUDIT_SESSION" + (",MESSAGE" if messages else "")
    flags = [flag for tag in tags for flag in ("-t", tag)]
    data = read_command("/usr/bin/journalctl", "--no-pager", "-q", "--since=30 days ago",
                        "-n", str(limit), "-o", "json", "--output-fields=" + fields,
                        *flags, "--grep=" + pattern, admin=admin)
    if data is None:
        return None
    rows = [json.loads(line) for line in data.splitlines() if line.strip()]
    if len(rows) >= limit:
        print("수집 상한 도달 ·", tags[0], limit, "건, 이전 기록 생략 가능")
    return rows


def session(row):
    boot = row.get("_BOOT_ID")
    sid = row.get("_AUDIT_SESSION")
    if boot and isinstance(sid, str) and sid.isdigit() and sid != "4294967295":
        return boot, sid
    return None


def logins(rows):
    # Accepted can precede pam_loginuid. Only associate an opened session on
    # the same boot, sshd PID and account, within 60 seconds, with one candidate.
    accepted = []
    opened = defaultdict(list)
    for row in rows:
        msg = row.get("MESSAGE")
        if not isinstance(msg, str):
            continue
        ts = int(row["__REALTIME_TIMESTAMP"]) / 1e6
        process = (row.get("_BOOT_ID"), row.get("_PID"))
        m = re.match(r"^Accepted (\S+) for (\S+) from (\S+) port \d+", msg)
        if m:
            method, user, peer = m.groups()
            key = re.search(r"\bSHA256:([A-Za-z0-9+/=]+)", msg)
            accepted.append((ts, method, user, peer, key[1] if key else None, session(row), process))
        else:
            m = re.match(r"^pam_unix\(sshd:session\): session opened for user ([^(\s]+)", msg)
            if m and session(row) and all(process):
                opened[process, m[1]].append((ts, session(row)))
    for ts, method, user, peer, key, sid, process in sorted(accepted, key=lambda x: x[0]):
        candidates = {s for t, s in opened[process, user] if 0 <= t - ts <= 60}
        if not sid and len(candidates) == 1:
            sid = candidates.pop()
        yield ts, method, user, peer, key, sid


def authentication(args):
    tags = ["sshd", "sshd-session", "sshd-auth"]
    rows = journal(tags, r"^(Accepted |pam_unix\(sshd:session\): session opened)", 4000, args.system)
    failed = journal(tags, "^Failed ", 5000, args.system, False)
    sudo = journal(["sudo", "sudo-rs"], r"COMMAND=", 4000, args.system, False)
    changed = journal(["useradd", "usermod", "userdel", "groupadd", "gpasswd", "passwd"],
                      ".", 1000, args.system, False)
    def count(items):
        return len(items) if items is not None else "?"
    print("30일 journal · SSH Failed", count(failed), "· sudo COMMAND", count(sudo),
          "· 계정 관리 이벤트", count(changed))
    events = list(logins(rows or []))
    if not events:
        print("SSH 성공 기록 확인 불가 · 로그 보존 기간, 권한, auth.log와 외부 보관본 확인")
        return
    print("SSH 성공", len(events), "· 출발지", len({e[3] for e in events}),
          "· root", sum(e[2] == "root" for e in events),
          "· password", sum(e[1] == "password" for e in events))
    print("수집된 첫 성공", stamp(events[0][0]), "· 마지막", stamp(events[-1][0]))
    counters = Counter(session(row) for row in sudo or [] if session(row))
    keys = {}
    sources = {}
    matches = Counter()
    for ts, method, user, peer, key, sid in events:
        if key:
            keys.setdefault(key, f"K{len(keys) + 1}")
        sources.setdefault(peer, f"IP{len(sources) + 1}")
        if peer in args.watch:
            matches[peer] += 1
        elif not args.local and user != "root":
            continue
        label = f"대상{args.watch.index(peer) + 1}" if peer in args.watch else sources[peer]
        role = user if user in ("root", "ubuntu") else "기타"
        kind = method if method in ("password", "publickey", "keyboard-interactive/pam") else "기타"
        if args.local:
            label = ascii(peer)
            role = ascii(user)
        # Absence of a join is not evidence that privileges were never used.
        uses = counters[sid] if sid and counters[sid] else "미확인"
        print(label, stamp(ts), role, kind, keys.get(key, "-"), "같은 세션 sudo", uses)
    for i, peer in enumerate(args.watch, 1):
        print(f"대상{i} 성공 기록", matches[peer], "건")
    current = os.environ.get("SSH_CONNECTION", "").split()
    if current and current[0] in sources:
        same_keys = sorted({keys[e[4]] for e in events if e[3] == current[0] and e[4]})
        print("현재 출발지와 같은 IP에서 기록된 공개키 그룹", ",".join(same_keys) or "없음")
    print("K번호는 이번 조회의 동일 키 그룹 · 사용자 신원은 별도 확인")


def auth_files(args):
    """Independent cross-check. Never add overlapping file and journal counts."""
    now = time.time()
    checked = truncated = successes = 0
    hits = Counter()
    for suffix in ("", ".1", ".2.gz", ".3.gz", ".4.gz", ".5.gz"):
        path = Path("/var/log/auth.log" + suffix)
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            with (gzip.open if suffix.endswith(".gz") else open)(path, "rb") as stream:
                sample = stream.read(8 * 1024 * 1024 + 1)
        except (OSError, EOFError):
            continue
        checked += 1
        if len(sample) > 8 * 1024 * 1024:
            truncated += 1
            sample = sample.rpartition(b"\n")[0]
        for line in sample.splitlines():
            if b"Accepted " not in line:
                continue
            m = re.match(rb"^(\d{4}-\S+) \S+ sshd(?:-session|-auth)?\[\d+\]: "
                         rb"Accepted (\S+) for (\S+) from (\S+) port \d+", line)
            if not m:
                continue
            try:
                when = datetime.fromisoformat(m[1].decode("ascii")).timestamp()
                peer = str(ipaddress.ip_address(m[4].decode("ascii")))
            except (ValueError, OverflowError):
                continue
            if not now - WINDOW <= when <= now:
                continue
            successes += 1
            if peer in args.watch:
                hits[args.watch.index(peer) + 1] += 1
    if checked:
        print("auth.log 별도 대조 (ISO 시각, journal과 합산 금지) · 파일", checked,
              "· 일부만 읽은 파일", truncated, "· 성공", successes, "· 대상별", dict(hits))
    else:
        print("auth.log 별도 대조 미확인 · 파일 없음 또는 접근 제한")


def web_logs(args):
    # Inspect a bounded tail. Do not emit client addresses, URLs or headers.
    for name in ("access.log", "carz-access.log"):
        path = Path("/var/log/nginx") / name
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            with path.open("rb") as stream:
                start = max(0, os.fstat(stream.fileno()).st_size - 1024 * 1024)
                stream.seek(start)
                rows = stream.read(1024 * 1024).splitlines()[int(start > 0):]
        except OSError:
            print("Nginx", name, "미확인 또는 없음")
            continue
        status = Counter()
        for row in rows:
            m = re.search(rb'^\S+ \S+ \S+ \[[^]]+\] "[^"]+" (\d{3}) ', row)
            if not m:
                m = re.search(rb'^carz \S+ \S+ \S+ \S+ (\d{3}) ', row)
            if m:
                status[int(m[1]) // 100] += 1
        print("Nginx", name, "끝 1MiB 해석", sum(status.values()), "· 4xx", status[4], "· 5xx", status[5])


def listeners(data):
    result = set()
    for line in data.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            continue
        addr, _, port = fields[4].rpartition(":")
        addr = addr.split("%")[0].strip("[]")
        if port.isdigit() and (addr == "*" or not ipaddress.ip_address(addr).is_loopback):
            result.add((fields[0], int(port)))
    return result


def network(args):
    data = read_command("/usr/bin/ss", "-H", "-lntu")
    if data is None:
        print("리스닝 포트 확인 불가")
    else:
        ports = listeners(data)
        db = sorted(p for proto, p in ports if proto == "tcp" and p in DB_PORTS)
        print("비루프백 TCP/UDP", len(ports), "· DB 후보 TCP", db,
              "· Carz 기본 포트 비루프백", ("tcp", 7360) in ports)
        if args.local:
            print("로컬 확인용", sorted(ports))
    if args.system:
        nft = read_command("/usr/sbin/nft", "-n", "list", "ruleset", admin=True)
        if nft is None:
            print("nft 정책 확인 불가")
        else:
            for hook in ("input", "forward"):
                policy = re.findall(r"\bhook " + hook + r"\b[^{}]*?\bpolicy (accept|drop)\b", nft)
                print("nft", hook, "기본 정책", ",".join(sorted(set(policy))) or "미확인")
        ssh = read_command("/usr/sbin/sshd", "-T", admin=True)
        print("SSH 기본값 (Match 예외 제외)", " / ".join(re.findall(
            r"^(?:permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication) [a-z-]+$",
            ssh or "", flags=re.M)) or "확인 불가")
    print("실제 외부 접근성은 공유기·IPv6·Docker 전달 정책 별도 확인")


def containers(args):
    docker = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock"]
    ids = read_command(*docker, "ps", "--no-trunc", "--format", "{{.ID}}")
    if ids is None:
        print("로컬 Docker 조회 불가 · 소켓 권한 또는 다른 엔진 확인")
        return
    ids = ids.splitlines()
    if not ids:
        print("실행 중인 Docker 컨테이너 없음")
        return
    if len(ids) > 200 or not all(re.fullmatch("[0-9a-f]{64}", cid) for cid in ids):
        print("Docker 개수 또는 ID 확인 필요")
        return
    # Restrict output at Docker CLI, never request Config.Env or command lines.
    fmt = ('{{.HostConfig.Privileged}} {{.HostConfig.NetworkMode}} '
           '{{range .Mounts}}{{if eq .Source "/var/run/docker.sock"}}socket{{end}}'
           '{{if eq .Source "/run/docker.sock"}}socket{{end}}{{end}} '
           '{{json .NetworkSettings.Ports}}')
    output = read_command(*docker, "inspect", "--type=container", "--format", fmt, *ids)
    if output is None or len(output.splitlines()) != len(ids):
        print("Docker 구성 확인 불가")
        return
    warnings = Counter()
    for cid, line in zip(ids, output.splitlines()):
        privileged, net, socket, mappings = line.split(" ", 3)
        flags = []
        if privileged == "true":
            flags.append("privileged")
        if net == "host":
            flags.append("host-network")
        if socket:
            flags.append("docker.sock")
        for target, bindings in (json.loads(mappings) or {}).items():
            for b in bindings or []:
                ip = ipaddress.ip_address(b["HostIp"] or "0.0.0.0")
                if not ip.is_loopback:
                    flags.append("비루프백")
                    if int(target.split("/")[0]) in DB_PORTS:
                        flags.append("DB후보")
        warnings.update(set(flags))
        if args.local and flags:
            print("Docker", cid[:12], sorted(set(flags)))
    print("Docker 실행", len(ids), "· 점검 대상 컨테이너 수", dict(warnings))


def accounts(args):
    passwd = [l.split(":") for l in Path("/etc/passwd").read_text().splitlines()]
    uid0 = [row[0] for row in passwd if row[2] == "0"]
    print("UID 0 계정", len(uid0))
    if args.local:
        print("UID 0", ascii(uid0))
    for line in Path("/etc/group").read_text().splitlines():
        group, _, gid, members = line.split(":")
        if group in ("sudo", "docker"):
            names = set(filter(None, members.split(","))) | {x[0] for x in passwd if x[3] == gid}
            print(group, "로컬 그룹 인원", len(names), ascii(sorted(names)) if args.local else "")
    for base in ("/etc/cron.d", "/etc/systemd/system", "/etc/sudoers.d", "/etc/ssh/sshd_config.d",
                 "/var/spool/cron/crontabs", "/home/ubuntu/.config/systemd/user"):
        try:
            recent = [f.name for f in Path(base).iterdir() if time.time() - f.lstat().st_ctime <= WINDOW]
            print(base, "30일 내 메타데이터 변경", len(recent), ascii(recent[:30]) if args.local else "")
        except OSError:
            print(base, "미확인 또는 없음")
    for path in (Path("/home/ubuntu/.ssh/authorized_keys"), Path("/root/.ssh/authorized_keys")):
        info = read_command("/usr/bin/stat", "-c", "%a %Z", str(path), admin=args.system)
        if info:
            mode, when = info.split()
            print(path.parent.parent.name, "authorized_keys", mode, "변경", stamp(int(when)))
        else:
            print(path.parent.parent.name, "authorized_keys 미확인 또는 없음")
    flags = Counter()
    for f in Path("/proc").glob("[0-9]*/exe"):
        try:
            exe = os.readlink(f)
        except OSError:
            continue
        flags["확인"] += 1
        flags["임시경로"] += exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/memfd:"))
        flags["삭제표시"] += exe.endswith(" (deleted)")
    print("접근 가능한 실행 경로 집계", dict(flags))


def digest(path):
    if path.resolve(strict=True) != path:
        return "link"
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16 * 1024**2:
        return "unexpected"
    with path.open("rb") as stream:
        return hashlib.sha256(stream.read(16 * 1024**2 + 1)).hexdigest()


def integrity(args):
    try:
        sha = digest(ROOT / "carz")
        print("Carz 디스크 실행 파일", BINARIES.get(sha, "공식 목록 불일치"), sha)
    except OSError:
        print("Carz 실행 파일 미확인 또는 없음")
    mismatch, missing = [], []
    for name, expected in CONTROL.items():
        try:
            if digest(ROOT / name) != expected:
                mismatch.append(name)
        except OSError:
            missing.append(name)
    print("배포 제어 파일 불일치", mismatch, "· 미확인", missing)
    env = ROOT / ".env"
    if env.resolve(strict=True) == env and stat.S_ISREG(env.lstat().st_mode):
        info = env.lstat()
        print("Carz .env 권한", oct(stat.S_IMODE(info.st_mode)), "· 실행 계정 소유", info.st_uid == os.getuid(),
              "· 단일 링크", info.st_nlink == 1)
    else:
        print("Carz .env 경로 확인 필요")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--system", action="store_true", help="use sudo -n for fixed read-only queries")
    parser.add_argument("--local", action="store_true", help="private local review only")
    parser.add_argument("--watch", nargs="+", type=lambda address: str(ipaddress.ip_address(address)), default=[])
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.error("Ubuntu 일반 계정으로 실행하세요. 스크립트 자체에 sudo를 붙이지 마세요.")
    os.nice(10)
    print("로컬 전용 · 외부 공유 금지" if args.local else "Carz · 공유용 요약", stamp(time.time()))
    os_release = Path("/etc/os-release").read_text()
    version = re.search(r'^VERSION_ID="?([0-9.]+)"?$', os_release, re.M)
    print("OS", version[1] if version else "?", "· 재부팅 필요 표시", Path("/run/reboot-required").exists())
    for check in (authentication, auth_files, web_logs, network, containers, accounts, integrity):
        try:
            check(args)
        except (OSError, ValueError, KeyError, TypeError, IndexError, OverflowError):
            print(check.__name__, "일부 확인 불가")
    print("요약 끝 · 기록 누락 및 변조 가능, 결과만으로 침입 여부 확정 불가")


if __name__ == "__main__":
    main()
