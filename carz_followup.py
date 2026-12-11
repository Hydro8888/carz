#!/usr/bin/python3
"""Carz follow-up for Ubuntu. Read existing host logs as the operator, never as root.
No network requests, configuration changes, command line dumps or raw event output.
"""
import argparse
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
import gzip
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import zlib

FILES = re.compile(r"^auth\.log(?:[.-]\d+)?(?:\.gz)?$")
ENTRY = re.compile(
    rb"^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) "
    rb"\S+ (sshd(?:-session|-auth)?|useradd|usermod|userdel|groupadd|gpasswd|passwd)"
    rb"(?:\[\d+\])?: (.*)")
ACCEPT = re.compile(rb"^Accepted (\S+) for (\S+) from (\S+) port (\d+)\b")
FINGERPRINT = re.compile(rb"\bSHA256:([A-Za-z0-9+/]{43})(?:=|\s|$)")
FAILED = re.compile(rb"^Failed \S+ for (?:invalid user )?(\S+) from (\S+) port \d+\b")
LIMIT = 65536
WINDOW = 30 * 86400


def stamp(epoch):
    return datetime.fromtimestamp(epoch).strftime("%m-%d %H:%M:%S")


def address(raw):
    ip = ipaddress.ip_address(raw.decode("ascii"))
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def timestamp(raw, now):
    text = raw.decode("ascii")
    if text[0].isdigit():
        return datetime.fromisoformat(text).timestamp()
    current = datetime.fromtimestamp(now)
    when = datetime.strptime(f"{current.year} {text}", "%Y %b %d %H:%M:%S")
    if when.timestamp() > now + 86400:
        when = when.replace(year=current.year - 1)
    return when.timestamp()


def accepted(msg):
    match = ACCEPT.match(msg)
    if not match:
        return None
    method, account, source, port = match.groups()
    fingerprint = FINGERPRINT.search(msg)
    role = account.decode() if account in (b"ubuntu", b"root") else "other"
    kind = method.decode() if method in (b"publickey", b"password", b"keyboard-interactive/pam") else "other"
    return role, kind, address(source), int(port), fingerprint[1] if fingerprint else None


def query(*cmd):
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=18, cwd="/",
                                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
        if not result.returncode:
            return result.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def registered_keys():
    path = Path("/home/ubuntu/.ssh/authorized_keys")
    try:
        if path.resolve(strict=True) != path or not stat.S_ISREG(path.stat().st_mode):
            return set()
    except OSError:
        return set()
    output = query("/usr/bin/ssh-keygen", "-E", "sha256", "-l", "-f", str(path)) or b""
    return set(re.findall(rb"(?m)^\d+\s+SHA256:([A-Za-z0-9+/]{43})\s", output))


class Review:
    def __init__(self, watch, day, now):
        self.watch, self.day, self.now = watch, day, now
        self.files = self.partial = self.errors = self.skipped = 0
        self.total = self.byte_count = self.fail = self.day_lines = 0
        self.min_time, self.max_time = float("inf"), 0
        self.fail_users = Counter()
        self.fail_watch = Counter()
        self.management = Counter()
        self.success = []
        self.unparsed = 0

    def consume(self, line):
        if not any(marker in line for marker in (b": Accepted ", b": Failed ", b"useradd[",
                                                b"usermod[", b"userdel[", b"groupadd[",
                                                b"gpasswd[", b"passwd[")):
            return
        m = ENTRY.match(line)
        if not m:
            if b"sshd" in line and b": Accepted " in line:
                self.unparsed += 1
            return
        when = timestamp(m[1], self.now)
        if not self.now - WINDOW <= when <= self.now:
            return
        self.min_time, self.max_time = min(when, self.min_time), max(when, self.max_time)
        if datetime.fromtimestamp(when).date() == self.day:
            self.day_lines += 1
        if not m[2].startswith(b"sshd"):
            self.management[m[2].decode()] += 1
            return
        msg = m[3]
        if msg.startswith(b"Failed "):
            self.fail += 1
            fail = FAILED.match(msg)
            if fail:
                if fail[1] in (b"root", b"ubuntu"):
                    self.fail_users[fail[1].decode()] += 1
                if self.watch:
                    raw = fail[2].decode("ascii")
                    if raw in self.watch or raw.startswith("::ffff:"):
                        self.fail_watch[address(fail[2])] += 1
        elif msg.startswith(b"Accepted "):
            login = accepted(msg)
            if login:
                self.total += 1
                if len(self.success) < 30000:
                    self.success.append((when, *login))
                else:
                    self.skipped += 1
            else:
                self.unparsed += 1

    def scan(self, directory, seconds=180):
        end = time.monotonic() + seconds
        paths = [p for p in directory.iterdir() if FILES.fullmatch(p.name)]
        seen = set()
        for path in sorted(paths, key=lambda p: (p.name != "auth.log", p.name)):
            try:
                if time.monotonic() >= end:
                    self.partial += 1
                    continue
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    self.errors += 1
                    continue
                with path.open("rb") as handle:
                    info = os.fstat(handle.fileno())
                    identity = (info.st_dev, info.st_ino)
                    if identity in seen:
                        self.errors += 1
                        continue
                    seen.add(identity)
                    self.files += 1
                    stream = gzip.GzipFile(fileobj=handle) if path.suffix == ".gz" else handle
                    with stream:
                        discard = False
                        while True:
                            if time.monotonic() >= end:
                                self.partial += 1
                                break
                            line = stream.readline(LIMIT)
                            if not line:
                                break
                            self.byte_count += len(line)
                            if len(line) == LIMIT or discard:
                                if not discard:
                                    self.skipped += 1
                                discard = not line.endswith(b"\n")
                                continue
                            try:
                                self.consume(line)
                            except (ValueError, OSError, OverflowError):
                                self.unparsed += 1
            except (OSError, EOFError, zlib.error):
                self.errors += 1

    def report(self, known, current):
        print("auth.log 파일", self.files, "· 읽은 MiB", round(self.byte_count / 1048576, 1),
              "· 시간제한", self.partial, "· 읽기오류", self.errors, "· 생략/해석오류", self.skipped + self.unparsed)
        if self.max_time:
            print("30일 내 일치 이벤트 범위", stamp(self.min_time), "~", stamp(self.max_time),
                  "· 지정일 이벤트", self.day_lines)
        else:
            print("분석 가능한 기록 미확인")
        print("SSH 실패", self.fail, "· ubuntu", self.fail_users["ubuntu"], "· root", self.fail_users["root"])
        print("계정관리 관련 로그 수", dict(self.management) or "관측 없음")
        events = sorted(self.success, key=lambda e: e[0])
        keys = {}
        for _, _, _, _, _, fp in events:
            if fp:
                keys.setdefault(fp, f"K{len(keys)+1}")
        refs = [e for e in events if (e[3], str(e[4])) == current and e[1] == "ubuntu"]
        reference = refs[0][-1] if len(refs) == 1 else None
        print("현재 SSH 연결과 주소·포트가 일치하는 ubuntu 기록", len(refs),
              "· 키 후보", keys.get(reference, "미확인"), "· 등록 키 수", len(known) or "미확인")
        print("SSH 성공", self.total, "· 관측 출발지 수", len({e[3] for e in events}),
              "· root", sum(e[1] == "root" for e in events),
              "· ubuntu 비밀번호", sum(e[1:3] == ("ubuntu", "password") for e in events))
        groups = Counter((u, method, keys.get(fp, "-")) for _, u, method, _, _, fp in events)
        for (user, method, key), count in groups.most_common(15):
            print("성공 그룹", user, method, key, count)
        if len(groups) > 15:
            print("추가 그룹 생략", len(groups)-15)
        for i, peer in enumerate(self.watch, 1):
            all_peer = [e for e in events if e[3] == peer]
            focused = [e for e in all_peer if datetime.fromtimestamp(e[0]).date() == self.day]
            print(f"대상{i} 30일 실패", self.fail_watch[peer], "· 성공", len(all_peer), "· 지정일 성공", len(focused))
            for when, user, method, _, _, fp in focused[:30]:
                reg = ("일치" if fp in known else "불일치") if known and fp and user == "ubuntu" else "미확인"
                same = ("같음" if fp == reference else "다름") if reference and fp else "미확인"
                print(f"대상{i}", stamp(when), user, method, keys.get(fp, "-"), "등록 키", reg, "현재 키 후보와", same)
            if len(focused) > 30:
                print("상세 표시 생략", len(focused)-30)
        return keys


def journal(day, tags, pattern, messages):
    fields = "_BOOT_ID,_PID,_AUDIT_SESSION" + (",MESSAGE" if messages else "")
    options = [part for tag in tags for part in ("-t", tag)]
    data = query("/usr/bin/journalctl", "-q", "--no-pager", "--since=" + day.isoformat(),
                 "--until=" + (day+timedelta(days=1)).isoformat(), "-n", "4000",
                 "-o", "json", "--output-fields=" + fields, *options, "--grep=" + pattern)
    if not data:
        return []
    rows = [json.loads(line) for line in data.splitlines() if line.strip()]
    if len(rows) >= 4000:
        print("journal 표시 한도 도달", tags[0])
    return rows


def journal_review(review, keys):
    entries = journal(review.day, ["sshd", "sshd-session", "sshd-auth"],
                      r"^(Accepted |pam_unix\(sshd:session\): session opened)", True)
    if not entries:
        print("지정일 journal 미확인 (권한·보존·검색 범위) · auth.log 결과와 별도")
        return
    commands = journal(review.day, ["sudo", "sudo-rs"], "COMMAND=", False)

    def session(row):
        sid = row.get("_AUDIT_SESSION")
        if row.get("_BOOT_ID") and isinstance(sid, str) and sid.isdigit() and sid != "4294967295":
            return row["_BOOT_ID"], sid

    counts = Counter(session(row) for row in commands if session(row))
    opened = defaultdict(list)
    logins = []
    for row in entries:
        if not isinstance(row.get("MESSAGE"), str):
            continue
        when = int(row["__REALTIME_TIMESTAMP"]) / 1e6
        if datetime.fromtimestamp(when).date() != review.day:
            continue
        message = row["MESSAGE"].encode()
        proc = row.get("_BOOT_ID"), row.get("_PID")
        m = re.match(rb"^pam_unix\(sshd:session\): session opened for user ([^(\s]+)", message)
        if m and all(proc) and session(row):
            opened[proc, m[1]].append((when, session(row)))
        match = ACCEPT.match(message)
        if match:
            logins.append((when, accepted(message), session(row), (proc, match[2])))
    print("지정일 journal 성공", len(logins), "· auth.log와 합산 금지")
    for when, (user, method, peer, _, key), sid, ident in sorted(logins, key=lambda item: item[0]):
        if peer not in review.watch:
            continue
        candidates = {s for t, s in opened[ident] if 0 <= t-when <= 60}
        if not sid and len(candidates) == 1:
            sid = candidates.pop()
        print(f"journal 대상{review.watch.index(peer)+1}", stamp(when), user, method,
              keys.get(key, "-"), "동일 감사 세션 sudo 명령 기록", counts.get(sid, "미확인"))


def units(folder, now):
    recent, writable, temp_paths = Counter(), 0, 0
    for p in folder.iterdir():
        info = p.lstat()
        if info.st_ctime < now - WINDOW:
            continue
        if stat.S_ISLNK(info.st_mode):
            recent["링크"] += 1
            target = os.path.realpath(p)
            temp_paths += target.startswith(("/tmp/", "/var/tmp/", "/dev/shm/"))
        elif stat.S_ISDIR(info.st_mode):
            recent["디렉터리"] += 1
        elif stat.S_ISREG(info.st_mode):
            recent[p.suffix if p.suffix in (".service", ".timer", ".socket") else "기타"] += 1
            writable += bool(info.st_mode & 0o022)
            with p.open("rb") as file:
                content = file.read(131072)
            temp_paths += bool(re.search(rb"(?m)^\s*Exec\w*\s*=.*(?:/tmp/|/dev/shm/)", content))
    print("systemd 최상위 변경", dict(recent), "· 그룹/기타 쓰기 가능 파일", writable,
          "· 임시 경로 참조", temp_paths)


def web(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError
    with path.open("rb") as f:
        start = max(0, os.fstat(f.fileno()).st_size - 1048576)
        f.seek(start)
        rows = f.read(1048576).splitlines()[int(start > 0):]
    codes = Counter()
    carz = 0
    for row in rows:
        m = re.match(rb'^\S+ \S+ \S+ \[[^]]+\] "\S+ (\S+) [^"]*" (5\d\d) ', row)
        if m:
            codes[int(m[2])] += 1
            path_only = m[1].split(b"?", 1)[0]
            carz += path_only == b"/carz" or path_only.startswith(b"/carz/")
    print("기본 Nginx 로그 끝 1MiB 5xx", dict(codes), "· /carz 경로 5xx", carz)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("day", type=date.fromisoformat)
    parser.add_argument("watch", nargs="+", type=lambda s: address(s.encode("ascii")))
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() == 0:
        parser.error("Ubuntu 일반 사용자로 실행하세요. sudo 불필요")
    os.nice(12)
    now = time.time()
    print("Carz 2차 요약", datetime.fromtimestamp(now).astimezone().isoformat(timespec="seconds"),
          "· 지정일", args.day, flush=True)
    review = Review(args.watch, args.day, now)
    review.scan(Path("/var/log"))
    connection = os.environ.get("SSH_CONNECTION", "").split()
    current = (address(connection[0].encode("ascii")), connection[1]) if len(connection) == 4 else None
    keys = review.report(registered_keys(), current)
    for name, function, params in (
        ("journal", journal_review, (review, keys)),
        ("systemd", units, (Path("/etc/systemd/system"), now)),
        ("nginx", web, (Path("/var/log/nginx/access.log"),)),
    ):
        try:
            function(*params)
        except (ValueError, TypeError, KeyError, OSError, OverflowError):
            print(name, "확인 불가")
    print("2차 요약 끝 · 기록과 키 일치만으로 본인 여부 확정 불가")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, OverflowError):
        sys.exit("수집 중단 · 접근 권한 또는 자료 형식 확인 필요")
