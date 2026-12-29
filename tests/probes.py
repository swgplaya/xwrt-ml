import errno
import os
import secrets
import socket as s
import struct
import time

from fixture import check
import wire as w


def socket(addr, udp=False):
    sock = s.socket(s.AF_INET6 if ':' in addr else s.AF_INET,
                    s.SOCK_DGRAM if udp else s.SOCK_STREAM)
    sock.settimeout(4)
    return sock


def management():
    with socket(w.LAN) as sock:
        sock.connect((w.LAN,22))
        check(sock.recv(128).startswith(b'SSH-'), 'missing Dropbear banner')


def echo(addr, udp, expected, existing=None):
    sock = existing or socket(addr,udp)
    token = secrets.token_hex(8).encode()
    try:
        if existing is None:
            sock.connect((addr,9000))
        sock.sendall(token)
        reply = sock.recv(256)
    except PermissionError as exc:
        # IPv6 guard отвечает ICMPv6 admin-prohibited, который Linux передаёт как EACCES.
        if exc.errno != errno.EACCES or addr != w.V6 or expected is not None:
            raise
        reply = b''
    except (TimeoutError, ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
        reply = b''
    finally:
        if existing is None:
            sock.close()
    if expected:
        check(reply in [x.encode()+b' '+token for x in expected],
              f'{addr} udp={udp} expected {expected}, got {reply!r}')
    else:
        check(not reply, f'unexpected reply {reply!r}')


def pair(expected=w.NODES, addr=w.PROXY):
    for udp in (False,True):
        echo(addr,udp,expected)


def http(block=False):
    path = '/'+secrets.token_hex(6)
    host = 'win-spy.test' if block else 'github.test'
    with socket(w.PROXY) as sock:
        try:
            sock.connect((w.PROXY,80))
            sock.sendall(f'GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n'.encode())
            reply = sock.makefile('rb').read()
        except (ConnectionError, TimeoutError):
            reply = b''
    seen = [peer for peer,_,name,_ in w.events if name == path]
    if block:
        check(not reply and not seen, 'blocked HTTP reached endpoint')
    else:
        check(b'200 OK' in reply and seen and seen[0] in w.NODES, 'HTTP proxy')


def read_exact(file, n):
    data = file.read(n)
    if len(data) != n:
        raise ConnectionResetError()
    return data


def dns(typ=1, tcp=False, suffix='ordinary.example.com', target=w.LAN, fail=False):
    name = secrets.token_hex(6)+'.'+suffix
    labels = b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))
    ident = os.urandom(2)
    query = ident + struct.pack('!5H',256,1,0,0,0)+labels+b'\0'+struct.pack('!HH',typ,1)
    reply = b''
    with socket(target,not tcp) as sock:
        try:
            sock.connect((target,53))
            if tcp:
                sock.sendall(struct.pack('!H',len(query))+query)
                file = sock.makefile('rb')
                reply = read_exact(file,int.from_bytes(read_exact(file,2),'big'))
            else:
                sock.send(query)
                reply = sock.recv(4096)
        except (ConnectionError,TimeoutError):
            pass
    if reply:
        check(len(reply)>=12 and reply[:2]==ident and reply[2]&128, 'invalid DNS')
    if fail:
        check(not reply or (reply[3]&15 and reply[6:8]==b'\0\0'), f'DNS unexpectedly answered {name}')
        return
    value = {1:s.inet_aton(w.PROXY),28:s.inet_pton(s.AF_INET6,'2001:db8::5'),16:b'\x04test'}[typ]
    check(reply and not reply[3]&15 and reply[6:8]!=b'\0\0' and value in reply[12:],
          f'bad DNS answer {name} type={typ} tcp={tcp} {reply!r}')
    observed = [(peer,dst) for peer,dst,q,t in w.events if q==name and t==typ]
    direct = suffix in ('p1.test','p2.test','category-ru.example.com')
    dst = w.DNS if typ==16 or suffix.startswith(('p1.','p2.')) else w.DOH[int(direct)]
    allowed = ('192.0.2.2',) if direct else w.NODES
    check(observed and all(peer in allowed and to==dst for peer,to in observed),
          f'DNS route {name} expected {allowed} -> {dst}, got {observed}')


def traffic(stop):
    with socket(w.PROXY,True) as sock:
        count = 0
        while not stop.is_set():
            sock.sendto(b'boot-reload', (w.PROXY,9000))
            if count % 5 == 0:
                with socket(w.PROXY) as tcp:
                    tcp.setblocking(False)
                    tcp.connect_ex((w.PROXY,9000))
                query = os.urandom(2) + struct.pack('!5H',256,1,0,0,0)
                query += b'\x08'+secrets.token_hex(4).encode()+b'\x04test\0\0\x01\0\x01'
                sock.sendto(query, ('203.0.113.53',53))
            count += 1
            stop.wait(.15)


def eventually(fn, timeout=30):
    end = time.monotonic()+timeout
    while True:
        try:
            fn()
            return
        except (RuntimeError, ConnectionError, TimeoutError):
            if time.monotonic() >= end:
                raise
            time.sleep(1)
