"""Run only as PID 1 inside the disposable namespaces created by run.sh."""
from contextlib import contextmanager
import hashlib
import os
import json
from pathlib import Path
import re
import select
import signal
import subprocess as sp
import sys
import threading
import time
import traceback

from fixture import SRC, SHELL, check, disk
import probes as p
import wire as w

out = Path(sys.argv[2]) if __name__ == '__main__' else None
servers = {}
serial = None
timeline = None
monitor = None
failed = False


def record(chunk):
    if timeline is not None:
        # Та же шкала времени, что у AF_PACKET в wire.capture().
        timeline.write(f'{time.time_ns()//1000} serial '.encode() + chunk.replace(b'\r', b'') + b'\n')
    serial.write(chunk)


def command(cmd, timeout=15):
    # The marker never occurs literally in the echoed command.
    mark = os.urandom(5).hex()
    line = f"{cmd}; printf '\\nEND%s=%d\\n' {mark} $?\n"
    vm.stdin.write(line.encode())
    buf = b''
    end = time.monotonic()+timeout
    while time.monotonic()<end:
        if not select.select([vm.stdout],[],[],.5)[0]:
            continue
        chunk = os.read(vm.stdout.fileno(),65536)
        check(chunk,'QEMU exited')
        record(chunk)
        buf += chunk
        match = re.search(rb'END'+mark.encode()+rb'=(\d+)\r?\n',buf)
        if match:
            check(match[1]==b'0', f'guest command failed: {cmd}')
            return buf[:match.start()].decode(errors='replace')
    raise TimeoutError(cmd)


def gate(opened=True):
    data = command('nft list set inet fw4 xray_ready')
    check(('"br-lan"' in data)==opened, f'gate expected open={opened}')


def ready():
    p.eventually(gate,45)
    p.management()


@contextmanager
def load():
    stop = threading.Event()
    sender = w.thread(p.traffic,stop)
    try:
        yield
    finally:
        running = sender.is_alive()
        stop.set()
        sender.join(5)
        check(running and not sender.is_alive(),'background sender failed')


def guest_xray():
    # Compare the live executable, including after reboot, with the verified ZIP.
    digest = hashlib.sha256(Path('xray').read_bytes()).hexdigest()
    command('pidof procd && pidof netifd && '
            'set -- $(pidof xray) && [ "$#" -eq 1 ] && '
            '[ "$(readlink /proc/$1/exe)" = /usr/bin/xray ] && '
            f'sha256sum /proc/$1/exe | grep "^{digest} " && '
            r"/usr/bin/xray version | grep -E '^Xray 26\.11\.9 '")
    print('Guest Xray 26.11.9 /usr/bin/xray SHA256', digest)


def boot(reboot=False):
    with load():
        if reboot:
            old = command('cat /proc/sys/kernel/random/boot_id')
            command('sh /root/reboot-watch.sh </dev/null >/dev/console 2>&1 & '
                    'watch=$!; sleep 1; kill -0 "$watch"')
            timeline.write(f'{time.time_ns()//1000} reboot\n'.encode())
            vm.stdin.write(b'reboot\n')
        end = time.monotonic()+100
        buf = b''
        while b'Please press Enter' not in buf:
            check(time.monotonic()<end,'no OpenWrt serial console')
            if select.select([vm.stdout],[],[],1)[0]:
                data = os.read(vm.stdout.fileno(),65536)
                check(data,'QEMU stopped during boot')
                record(data)
                buf += data
                vm.stdin.write(b'\n')
                buf = b''
                end = time.monotonic() + 30
                while not re.search(rb'root@[^\r\n]+# ', buf):
                    check(time.monotonic() < end, 'no shell prompt')
                    if select.select([vm.stdout], [], [], 1)[0]:
                        data = os.read(vm.stdout.fileno(), 65536)
                        check(data, 'QEMU stopped during login')
                        record(data)
                        buf += data
                    else:
                        vm.stdin.write(b'\n')
        # Minimal BusyBox has no stty. command() distinguishes echo by its marker.
        command('if command -v stty >/dev/null; then stty -echo; fi')
        p.eventually(guest_xray)
        if reboot:
            ident = command('cat /proc/sys/kernel/random/boot_id')
            check(re.search('[0-9a-f-]{36}',ident)[0] not in old,'boot id unchanged')


def static():
    command('busybox ash -n /root/reboot-watch.sh')
    for path in SHELL:
        command('busybox ash -n /'+path)
    command('fw4 print >/tmp/fw && nft -c -f /tmp/fw')
    command('cd /etc/xray && jq -e . config.json >/dev/null && '
            'jq -e --slurpfile local /etc/xray/local-policy.json --slurpfile sub sub.json -f import-policy.jq config.json >/tmp/import.json')
    for f in ('/etc/xray/config.json','/tmp/import.json'):
        command('XRAY_LOCATION_ASSET=/usr/share/xray xray run -test -config '+f)
    command(
        "cd /etc/xray && "
        "jq 'map(.routing.rules[0].outboundTag = \"direct\")' "
        "sub.json >/tmp/unsafe-sub.json && "
        "if jq -e --slurpfile local /etc/xray/local-policy.json --slurpfile sub /tmp/unsafe-sub.json "
        "-f import-policy.jq config.json >/dev/null 2>&1; "
        "then echo 'FAIL: unrestricted direct accepted'; "
        "false; else true; fi"
    )
    command(
        "cd /etc/xray && "
        "jq -e --slurpfile base config.json "
        "'first(.routing.rules[] | select(.inboundTag == [\"transparent\"])) "
        "== first($base[0].routing.rules[] | select(.inboundTag == [\"transparent\"]))' "
        "/tmp/import.json"
    )
    command(
        "cd /etc/xray && "
        "jq '(.routing.rules[] | "
        "select(.inboundTag == [\"test-1\"]) | "
        ".inboundTag) += [\"transparent\"]' "
        "config.json >/tmp/mixed-base.json && "
        "jq -e --slurpfile local /etc/xray/local-policy.json --slurpfile sub sub.json "
        "-f import-policy.jq /tmp/mixed-base.json "
        ">/tmp/mixed-import.json && "
        "jq -e 'any(.routing.rules[]; "
        "((.inboundTag // []) | index(\"test-1\")) != null "
        "and .outboundTag == \"server-1\")' "
        "/tmp/mixed-import.json"
    )
    command(
        "cd /etc/xray && "
        "jq --slurpfile base config.json "
        "'map(.routing.rules = ["
        "first($base[0].routing.rules[] | "
        "select(.inboundTag == [\"transparent\"] "
        "and .outboundTag == \"direct\")), "
        ".routing.rules[0]])' "
        "sub.json >/tmp/allowed-sub.json"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "--slurpfile sub /tmp/allowed-sub.json "
        "-f import-policy.jq config.json >/dev/null"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "--slurpfile sub /tmp/allowed-sub.json "
        "-f import-policy.jq /tmp/import.json >/dev/null"
    )

    command(
        "cd /etc/xray && "
        "jq 'map(.dns.hosts = "
        "{\"ordinary.example.com\":\"198.51.100.8\"})' "
        "sub.json >/tmp/unsafe-dns.json"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "--slurpfile sub /tmp/unsafe-dns.json "
        "-f import-policy.jq config.json "
        ">/tmp/dns-import.json"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "'.dns == $local[0].dns' /tmp/dns-import.json"
    )

    command(
        "cd /etc/xray && "
        "jq 'map(.routing.rules = [{"
        "type:\"field\",domain:[\"domain:example.invalid\"],"
        "outboundTag:\"block\"}])' "
        "sub.json >/tmp/no-fallback.json"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "--slurpfile sub /tmp/no-fallback.json "
        "-f import-policy.jq config.json "
        ">/tmp/fallback-import.json"
    )

    command(
        "cd /etc/xray && "
        "jq -e '.routing.rules[-1] == "
        "{type:\"field\",inboundTag:[\"transparent\"],"
        "network:\"tcp,udp\",balancerTag:\"failover\"}' "
        "/tmp/fallback-import.json"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "--slurpfile sub /tmp/allowed-sub.json "
        "-f import-policy.jq config.json "
        ">/tmp/priority-import.json"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "'def transparent: map(select(.inboundTag == [\"transparent\"])); "
        "(.routing.rules | transparent | .[0:2]) == "
        "($local[0].routing.rules | transparent | .[0:2])' "
        "/tmp/priority-import.json"
    )

    command(
        "cd /etc/xray && "
        "jq 'del(.routing.rules[-1])' "
        "local-policy.json >/tmp/bad-local.json"
    )

    command(
        "cd /etc/xray && "
        "if jq -e --slurpfile local /tmp/bad-local.json "
        "--slurpfile sub sub.json "
        "-f import-policy.jq config.json >/dev/null 2>&1; "
        "then echo 'FAIL: invalid local policy accepted'; "
        "false; else true; fi"
    )

    command(
        "cd /etc/xray && "
        "jq -e --slurpfile local local-policy.json "
        "--slurpfile sub /tmp/no-fallback.json "
        "-f import-policy.jq /tmp/fallback-import.json "
        ">/tmp/reimport.json"
    )

    command(
        "jq -e --slurpfile prev /tmp/fallback-import.json "
        "'. == $prev[0]' /tmp/reimport.json"
    )


def lint():
    sp.run(['./shellcheck','-S','warning',SRC/'tests/run.sh'],check=True)
    paths = [SRC/'overlay'/x for x in SHELL] + [SRC/'tests/reboot-watch.sh']
    result = sp.run(['./shellcheck','-s','sh','-S','warning','-f','json',*paths],
                    stdout=sp.PIPE)
    check(result.returncode in (0,1),'ShellCheck failed')
    known = {paths[0]: {'START','STOP','USE_PROCD'}, paths[2]: {'attempt'}}
    for msg in json.loads(result.stdout):
        print('ShellCheck',msg)
        check(msg['code']==2034 and msg['message'].split()[0] in
              known.get(Path(msg['file']),set()),'new ShellCheck finding')


def healthy():
    ready()
    p.pair()
    p.dns()


def inspect():
    time.sleep(.25)
    check(monitor.is_alive() and not w.errors, f'observer errors {w.errors}')
    drops = int.from_bytes(raw.getsockopt(263,6,8)[4:],'little')
    check(not drops,'WAN capture dropped packets')
    check(not w.leaks, f'WAN leaks {w.leaks[:10]}')


def control():
    inspect()
    # Allow exactly one new UDP flow class past both product hooks in RAM.
    for chain in ('xray_prerouting','xray_forward'):
        command(f'nft insert rule inet fw4 {chain} ip daddr {w.PROXY} udp dport 9000 return')
    try:
        p.echo(w.PROXY,True,('192.0.2.2',))
        time.sleep(.3)
        check(w.leaks and set(w.leaks)=={(w.PROXY,9000,17)},'positive control '+str(w.leaks[:10]))
        print('DETECTED',w.leaks)
        w.leaks.clear()
    finally:
        command('fw4 reload')
    healthy()


def routing():
    for addr in (w.PRIVATE,w.DIRECT):
        p.pair(('192.0.2.2',),addr)
    p.http()
    p.http(True)
    p.pair(None,w.V6)
    command("nft list chain inet fw4 xray_ipv6_guard | grep -E 'counter packets [1-9]'")
    command("nft 'add table inet marks; add chain inet marks pre { type filter hook prerouting priority -151; }; "
            "add chain inet marks post { type filter hook prerouting priority -148; }'")
    try:
        for mark in (0x100,0x101,0x42):
            command(f"nft 'flush chain inet marks pre; flush chain inet marks post; "
                    f"add rule inet marks pre ip daddr {w.PROXY} meta mark set {mark}; "
                    f"add rule inet marks post ip daddr {w.PROXY} meta mark {mark|256} counter'")
            p.pair()
            command("nft list chain inet marks post | grep -E 'counter packets [1-9]'")
    finally:
        command('nft delete table inet marks')
    with p.socket(w.PROXY) as conn, p.socket(w.PROXY,True) as udp:
        for sock in (conn,udp):
            sock.connect((w.PROXY,9000))
            p.echo(w.PROXY,sock is udp,w.NODES,sock)
        with load():
            command('fw4 reload')
            command('nft list set inet fw4 xray_ready')
            ready()
        for sock in (conn,udp):
            p.echo(w.PROXY,sock is udp,w.NODES,sock)


def closed():
    p.eventually(lambda:gate(False),12)
    p.pair(None)
    p.management()


def faults():
    for delete,restore in (
        ('ip rule del priority 10000','ip rule add priority 10000 fwmark 0x100/0x100 lookup 100'),
        ('ip route del local default dev lo table 100','ip route add local default dev lo table 100')):
        with p.socket(w.PROXY,True) as udp, p.socket(w.PROXY) as tcp:
            for sock in (udp,tcp):
                sock.connect((w.PROXY,9000))
                p.echo(w.PROXY,sock is udp,w.NODES,sock)
            with load():
                command(delete)
                try:
                    p.echo(w.PROXY,True,None,udp)
                    p.echo(w.PROXY,False,None,tcp)
                    closed()
                    p.dns()
                finally:
                    command(restore)
            healthy()
    command('/etc/init.d/xray stop')
    try:
        closed()
        p.dns(fail=True)
        p.dns(suffix='p1.test')
    finally:
        command('/etc/init.d/xray start')
    healthy()
    # Prevent procd restarting the crashed script during the TTL measurement.
    guard = '/usr/sbin/xray-memory-guard'
    command(f"chmod -x {guard} && kill -9 $(ps w | awk '/[s]h \\/usr\\/sbin\\/xray-memory-guard/ {{print $1}}')")
    try:
        gate()
        time.sleep(22)
        gate(False)
        closed()
    finally:
        command(f'chmod +x {guard} && /etc/init.d/xray-guard restart')
    healthy()


def start(i):
    servers[i] = sp.Popen(['./xray','run','-config',f'p{i}.json'],
                          stdout=open(out/f'p{i}.log','ab'),stderr=sp.STDOUT)


def failover():
    p.eventually(lambda:p.pair((w.NODES[1],)),45)
    servers[2].kill()
    servers[2].wait()
    p.eventually(lambda:p.pair((w.NODES[0],)),60)
    servers[1].kill()
    servers[1].wait()
    p.pair(None)
    p.dns(fail=True)
    p.management()
    os.setns(wan_ns,os.CLONE_NEWNET)
    try:
        start(1)
        start(2)
    finally:
        os.setns(client,os.CLONE_NEWNET)
    p.eventually(lambda:p.pair((w.NODES[1],)),60)


def dns():
    for tcp in (False,True):
        for typ in (1,28,16):
            p.dns(typ,tcp)
            p.dns(typ,tcp,target='203.0.113.53')
        for suffix in ('p1.test','p2.test','category-ru.example.com'):
            p.dns(1,tcp,suffix)
    command('nslookup output.example.com 203.0.113.53 >/dev/null 2>&1 || true')
    command("nft list chain inet fw4 xray_dns_output | grep -E 'counter packets [1-9]'")
    command('/etc/init.d/dnsmasq stop')
    try:
        closed()
        for tcp in (False,True):
            p.dns(tcp=tcp,target='203.0.113.53',fail=True)
    finally:
        command('/etc/init.d/dnsmasq start')
    healthy()
    for port,typ in ((1053,16),(1054,1)):
        command("nft 'add table inet fault; add chain inet fault out { type filter hook output priority -5; }; "
                f'add rule inet fault out ip daddr 127.0.0.1 meta l4proto {{ udp,tcp }} th dport {port} counter drop'+"'")
        try:
            p.dns(typ,fail=True)
            command("nft list chain inet fault out | grep -E 'counter packets [1-9]'")
            p.management()
        finally:
            command('nft delete table inet fault')
        p.dns(typ)
    before = len(w.events)
    w.doh_down.set()
    try:
        p.dns(fail=True)
        p.dns(28,suffix='category-ru.example.com',fail=True)
        check({e[1] for e in w.events[before:] if e[3]==503} == set(w.DOH),
              'expected HTTP 503 at both DoH endpoints')
        p.dns(16)
        p.management()
    finally:
        w.doh_down.clear()
    healthy()


def setup():
    global serial,vm,monitor,raw,client,wan_ns
    disk()
    for cfg in ('p1.json','p2.json','tree/etc/xray/config.json'):
        sp.run(['./xray','run','-test','-config',cfg],check=True,
               env={**os.environ,'XRAY_LOCATION_ASSET':str(Path('tree/usr/share/xray').resolve())})
    lan,wan,client = w.links()
    wan_ns = os.open('/proc/self/ns/net',os.O_RDONLY)
    w.endpoints()
    monitor,raw = w.capture(out)
    start(1)
    start(2)
    os.setns(client,os.CLONE_NEWNET)
    serial = open(out/'console.log','wb',buffering=0)
    args = ['qemu-system-x86_64','-accel','kvm','-cpu','host','-m','768',
            '-display','none','-monitor','none','-serial','stdio','-nic','none',
            '-drive','file=disk.img,format=raw,if=ide']
    for i,fd in enumerate((lan,wan),1):
        args += ['-netdev',f'tap,id=n{i},fd={fd}',
                 '-device',f'virtio-net-pci,netdev=n{i},mac=52:54:00:11:22:0{i}']
    vm = sp.Popen(args,stdin=sp.PIPE,stdout=sp.PIPE,stderr=serial,
                  pass_fds=(lan,wan),bufsize=0)


def reboot():
    global timeline
    snapshot = 'ip -4 rule show; ip -4 route show table all; nft list ruleset'
    with open(out/'reboot.log', 'wb', buffering=0) as log:
        timeline = log
        try:
            command(snapshot, 20)
            boot(True)
            healthy()
            command(snapshot, 20)
        finally:
            timeline = None


def main():
    global failed
    check(os.getpid()==1,'use tests/run.sh or tests/run.ps1')
    signal.signal(signal.SIGTERM,lambda *_:sys.exit(1))
    threading.excepthook = lambda args:w.errors.append(str(args.exc_value))
    selected = sys.argv[1]
    if selected in ('all','static'):
        lint()
    setup()
    boot()
    groups = dict(static=static, boot=healthy, control=control, routing=routing,
                  faults=faults, failover=failover, dns=dns, reboot=reboot)
    for name,fn in groups.items():
        required = selected=='all' or selected==name or (
            selected!='static' and name in ('boot','control'))
        if not required or failed:
            print('SKIP',name)
            continue
        try:
            fn()
            inspect()
            check(all(proc.poll() is None for proc in servers.values()),'Xray server exited')
            print('PASS',name)
        except Exception:
            failed = True
            print('FAIL',name)
            traceback.print_exc()
            try:
                command('ip rule; ip route show table all; netstat -ln; nft list ruleset; logread',20)
            except Exception:
                traceback.print_exc()
    return int(failed)


if __name__ == '__main__':
    try:
        sys.exit(main())
    finally:
        (out/'events.log').write_text(repr(w.events)+'\n'+repr(w.leaks))
        if Path('debug.log').exists():
            (out/'debugfs.log').write_bytes(Path('debug.log').read_bytes())
