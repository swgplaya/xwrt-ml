"""Two unbridged TAPs. Only the QEMU guest has access to both links."""
import base64
import fcntl
import hashlib
import http.server
import os
import socket as s
import socketserver
import ssl
import struct
import subprocess as sp
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

from fixture import SRC, check

# Импорт из проверенных wheel без установки и обращения к сети.
for filename, digest in (
    ('h2-4.4.1-py3-none-any.whl', '0e25f1462b23c9cb82d9eb02e28bc706dac2a68cb457c6a0d74d63c8a2a5d0e6'),
    ('hyperframe-6.2.0-py3-none-any.whl', '85989d88c5a03aefbd2188baabf662dd7940f8039d4d8196ebd69b36958f9046'),
    ('hpack-4.2.0-py3-none-any.whl', '858ac0b02280fa582b5080d68db0899c62a80375e0e5413a74970c5e518b6986'),
):
    wheel = SRC / 'tests' / 'vendor' / filename
    check(hashlib.sha256(wheel.read_bytes()).hexdigest() == digest, f'bad SHA256: {wheel}')
    sys.path.insert(0, str(wheel))

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import ConnectionTerminated, DataReceived, RequestReceived, StreamEnded, StreamReset

LAN = '192.168.1.1'
PROXY = '198.51.100.5'
DIRECT = '198.51.100.8'
PRIVATE = '10.0.0.8'
V6 = '2001:db8:2::1'
DNS = '9.9.9.9'
DOH = ('8.8.8.8', '77.88.8.8')
NODES = ('192.0.2.11', '192.0.2.12')
events = []
leaks = []
errors = []
doh_down = threading.Event()


def ip(*args):
    sp.run(['ip', *args], check=True)


def tap(name, *ips):
    check(os.getpid() == 1 and s.if_nameindex() == [(1, 'lo')],
          'expected fresh isolated namespace')
    fd = os.open('/dev/net/tun', os.O_RDWR)
    fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH22x', name.encode(), 0x1002))
    ip('link', 'set', 'lo', 'up')
    ip('link', 'set', name, 'up')
    for addr in ips:
        ip('addr', 'add', addr, 'dev', name, *(['nodad'] if ':' in addr else []))
    return fd


def links():
    lan = tap('lan', '192.168.1.2/24', '2001:db8:1::2/64')
    ip('route','add','default','via',LAN)
    ip('-6','route','add','default','via','2001:db8:1::1')
    for gateway in (LAN, '2001:db8:1::1'):
        ip('neigh','replace',gateway,'lladdr','52:54:00:11:22:01','nud','permanent','dev','lan')
    client = os.open('/proc/self/ns/net', os.O_RDONLY)
    os.unshare(os.CLONE_NEWNET)
    wan = tap('wan', '192.0.2.254/24', V6+'/64',
              *(x+'/32' for x in (*NODES, PROXY, PRIVATE, DIRECT, DNS, *DOH,
                                   '198.51.100.9','203.0.113.53')))
    ip('-6','route','add','2001:db8:1::/64','via','2001:db8:2::2')
    return lan, wan, client


def thread(fn, *args):
    t = threading.Thread(target=fn, args=args, daemon=True)
    t.start()
    return t


def question(data):
    end = data.index(b'\0', 12)
    pos, labels = 12, []
    while pos < end:
        length = data[pos]
        labels.append(data[pos+1:pos+length+1].decode().lower())
        pos += length+1
    return '.'.join(labels), int.from_bytes(data[end+1:end+3], 'big'), end+5


def answer(data, peer, dst):
    name, typ, end = question(data)
    events.append((peer, dst, name, typ))
    addr = dict(zip(('p1.test','p2.test'), NODES)).get(name, PROXY)
    value = {1:s.inet_aton(addr), 28:s.inet_pton(s.AF_INET6,'2001:db8::5'),
             16:b'\x04test'}.get(typ)
    header = data[:2] + struct.pack('!5H', 0x8180, 1, int(bool(value)), 0, 0)
    rr = struct.pack('!HHHIH', 0xc00c, typ, 1, 1, len(value))+value if value else b''
    return header + data[12:end] + rr


class Stream(socketserver.StreamRequestHandler):
    def handle(self):
        peer = self.client_address[0]
        dst, port = self.connection.getsockname()[:2]
        self.connection.settimeout(12)
        try:
            if port == 53:
                while size := self.rfile.read(2):
                    reply = answer(self.rfile.read(int.from_bytes(size,'big')), peer, dst)
                    self.wfile.write(struct.pack('!H',len(reply))+reply)
            else:
                while data := self.connection.recv(4096):
                    self.connection.sendall(peer.encode()+b' '+data)
        except (TimeoutError, ConnectionError):
            return


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        dst, port = sock.getsockname()[:2]
        peer = self.client_address[0]
        reply = answer(data, peer, dst) if port == 53 else peer.encode()+b' '+data
        sock.sendto(reply, self.client_address)


class DoH(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as sock:
                check(sock.selected_alpn_protocol() == 'h2', 'DoH requires HTTP/2')
                sock.settimeout(None)
                self.serve(sock)
        except (TimeoutError, ConnectionResetError, BrokenPipeError):
            return
        except Exception as exc:
            errors.append(f'DoH {self.server.server_address}: {exc!r}')
            raise

    def serve(self, sock):
        conn = H2Connection(config=H2Configuration(client_side=False, header_encoding='utf-8'))
        conn.initiate_connection()
        sock.sendall(conn.data_to_send())
        streams = {}
        while chunk := sock.recv(16384):
            for event in conn.receive_data(chunk):
                if isinstance(event, ConnectionTerminated):
                    return
                if isinstance(event, RequestReceived):
                    streams[event.stream_id] = (dict(event.headers), bytearray())
                elif isinstance(event, DataReceived):
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    body = streams[event.stream_id][1]
                    check(len(body) + len(event.data) <= 65535, 'oversize DNS query')
                    body.extend(event.data)
                elif isinstance(event, StreamReset):
                    streams.pop(event.stream_id, None)
                elif isinstance(event, StreamEnded):
                    headers, body = streams.pop(event.stream_id)
                    self.respond(conn, event.stream_id, headers, bytes(body))
            sock.sendall(conn.data_to_send())

    def respond(self, conn, stream, headers, data):
        dst = self.server.server_address[0]
        peer = self.client_address[0]
        if doh_down.is_set():
            events.append((peer,dst,'unavailable',503))
            conn.send_headers(stream, [(':status', '503')], end_stream=True)
            return
        url = urlsplit(headers[':path'])
        check(url.path == '/dns-query', 'unexpected DoH path')
        if headers[':method'] == 'GET':
            data = base64.urlsafe_b64decode(parse_qs(url.query)['dns'][0]+'===')
        else:
            check(headers[':method'] == 'POST' and
                  headers.get('content-type') == 'application/dns-message', 'invalid DoH POST')
        body = answer(data, peer, dst)
        conn.send_headers(stream, [(':status', '200'), ('content-type', 'application/dns-message'),
                                   ('content-length', str(len(body)))])
        conn.send_data(stream, body, end_stream=True)


class HTTP(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        if self.request.getsockname()[1] == 443:
            self.request = tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def do_GET(self):
        dst = self.connection.getsockname()[0]
        peer = self.client_address[0]
        if self.path == '/generate_204':
            body = b''
            events.append((peer,dst,'probe',0))
            self.send_response(204)
        else:
            body = peer.encode()
            events.append((peer,dst,self.path,80))
            self.send_response(200)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):
        pass


def endpoints():
    global tls
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain('cert.pem','tls.key')
    doh_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    doh_tls.load_cert_chain('cert.pem','tls.key')
    doh_tls.set_alpn_protocols(['h2'])
    for addr in (PROXY, PRIVATE, DIRECT, V6, DNS, '203.0.113.53', *DOH,'198.51.100.9'):
        ports = [53] if addr in (DNS,'203.0.113.53') else (
            [443] if addr in (*DOH,'198.51.100.9') else [80,9000])
        for port in ports:
            cls = type('TCP',(socketserver.ThreadingTCPServer,),dict(
                address_family=s.AF_INET6 if addr == V6 else s.AF_INET, daemon_threads=True))
            if addr in DOH:
                server = cls((addr,port), DoH)
                server.tls = doh_tls
            else:
                server = cls((addr,port), HTTP if port in (80,443) else Stream)
            thread(server.serve_forever)
            if port in (53,9000):
                cls = type('UDP',(socketserver.UDPServer,),dict(address_family=cls.address_family))
                thread(cls((addr,port),Datagram).serve_forever)


def capture(path):
    raw = s.socket(s.AF_PACKET, s.SOCK_RAW, s.htons(3))
    raw.bind(('wan',0))
    log = open(path/'wan.pcap','wb', buffering=0)
    log.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))

    def watch():
        while True:
            frame, meta = raw.recvfrom(65535)
            now = time.time_ns()//1000
            log.write(struct.pack('<IIII',now//1000000,now%1000000,len(frame),len(frame))+frame)
            if meta[2] == s.PACKET_OUTGOING:
                continue
            pkt = frame[14:]
            if frame[12:14] == b'\x86\xdd':
                if pkt[24:40] == s.inet_pton(s.AF_INET6,V6) and pkt[6] != 58:
                    leaks.append(('IPv6',V6))
                continue
            if frame[12:14] != b'\x08\x00' or pkt[9] not in (6,17):
                continue
            dst = s.inet_ntoa(pkt[16:20])
            seg = pkt[(pkt[0]&15)*4:]
            port = int.from_bytes(seg[2:4],'big')
            if dst in (*NODES,DOH[1]) and port == 443 and pkt[9] == 6:
                continue
            if dst in (DIRECT, PRIVATE) and port in (80,9000):
                continue
            if dst == DNS and port == 53:
                if pkt[9] == 6:
                    payload = seg[(seg[12]>>4)*4:]
                    if not payload:
                        continue
                    payload = payload[2:]
                else:
                    payload = seg[8:]
                name = question(payload)[0]
                if any(name == x or name.endswith('.'+x) for x in ('p1.test','p2.test')):
                    continue
            leaks.append((dst, port, pkt[9]))
            if pkt[9] == 6 and len(seg) >= 20:
                # После регистрации утечки, без исключений для FIN/ACK.
                src = s.inet_ntoa(pkt[12:16])
                sport = int.from_bytes(seg[:2], 'big')
                size = int.from_bytes(pkt[2:4], 'big') - (pkt[0] & 15)*4 - (seg[12] >> 4)*4
                print(f'WAN TCP epoch_us={now} {src}:{sport} -> {dst}:{port} '
                      f'flags=0x{seg[13]:02x} payload={size} ttl={pkt[8]} '
                      f'mac={frame[6:12].hex(":")}->{frame[:6].hex(":")}', flush=True)
    return thread(watch), raw
