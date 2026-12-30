"""Build a disposable BIOS disk, without mounting it on the host."""
import gzip
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess as sp
import uuid

SRC = Path(__file__).resolve().parent.parent
SHELL = ['etc/init.d/xray-guard', 'usr/sbin/xray-memory-guard',
         'etc/xray/update-subscription.sh']


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def write(name, data):
    path = Path('tree') / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)


def profiles():
    sp.run(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-x509',
            '-days', '2', '-subj', '/CN=lab.test', '-addext',
            'subjectAltName=DNS:p1.test,DNS:p2.test,IP:8.8.8.8,IP:77.88.8.8,IP:198.51.100.9',
            '-keyout', 'tls.key', '-out', 'cert.pem'], check=True, stderr=sp.DEVNULL)
    write('etc/ssl/certs/ca-certificates.crt', Path('cert.pem').read_text())
    cfg = json.loads((SRC/'templates/config.json.example').read_text())
    cfg['observatory'].update(probeURL='https://198.51.100.9/generate_204', probeInterval='3s')
    for i in (1, 2):
        host = f'p{i}.test'
        ident = str(uuid.uuid4())
        client = cfg['outbounds'][i-1]
        client['settings'].update(address=host, port=443, id=ident)
        stream = client['streamSettings']
        stream['tlsSettings']['serverName'] = host
        stream['tlsSettings']['useSystemCA'] = True
        stream['xhttpSettings']['path'] = f'/test{i}'
        server = dict(inbounds=[dict(listen=f'192.0.2.{10+i}', port=443,
                      protocol='vless', settings=dict(clients=[dict(id=ident)], decryption='none'),
                      streamSettings={**stream, 'tlsSettings': dict(certificates=[
                          dict(certificateFile='cert.pem', keyFile='tls.key')])})],
                      outbounds=[dict(protocol='freedom', sendThrough=f'192.0.2.{10+i}',
                          settings=dict(finalRules=[
                              # Исключения из блокировки TEST-NET-2 для echo, HTTP и Observatory.
                              dict(action='allow', ip=['198.51.100.5/32'], network='tcp,udp', port=9000),
                              dict(action='allow', ip=['198.51.100.5/32'], network='tcp', port=80),
                              dict(action='allow', ip=['198.51.100.9/32'], network='tcp', port=443),
                          ]))])
        Path(f'p{i}.json').write_text(json.dumps(server))
    # Tiny deterministic protobuf fixtures. All messages and strings fit one-byte lengths.
    def field(n, b):
        check(len(b) < 128, 'oversize geodata record')
        return bytes([8*n+2, len(b)]) + b

    data = json.dumps(cfg)
    check('__' not in data, 'unfilled template')
    for kind in ('geosite', 'geoip'):
        file = 'roscom-' + kind + '.dat'
        blob = b''
        for tag in sorted(set(re.findall(re.escape(file)+r':([\w-]+)', data))):
            if kind == 'geosite':
                suffix = '.example.com' if tag == 'category-ru' else '.test'
                item = b'\x08\x02' + field(2, (tag+suffix).encode())
            else:
                item = field(1, bytes([198, 51, 100, 8 if tag == 'direct' else 7])) + b'\x10\x20'
            blob += field(1, field(1, tag.upper().encode()) + field(2, item))
        target = Path('tree/usr/share/xray') / file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
    write('etc/xray/config.json', data)
    sample = dict(dns=cfg['dns'], routing=dict(domainStrategy='IPIfNonMatch',
                  rules=[dict(type='field', network='tcp,udp', outboundTag='proxy')]))
    write('etc/xray/sub.json', json.dumps([sample, sample]))


def network():
    template = (SRC/'templates/openwrt.uci.example').read_text()
    template = template.replace('__BOOTSTRAP_1__', 'p1.test').replace('__BOOTSTRAP_2__', 'p2.test')
    net, fw, dns, xr = re.split(r'# /etc/config/(?:firewall|dhcp|xray) .*', template)
    write('etc/config/network', """
config interface 'loopback'
 option device 'lo'
 option proto 'static'
 option ipaddr '127.0.0.1/8'
config device
 option name 'br-lan'
 option type 'bridge'
 list ports 'eth0'
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 option ipaddr '192.168.1.1/24'
 option ip6addr '2001:db8:1::1/64'
config interface 'wan'
 option device 'eth1'
 option proto 'static'
 option ipaddr '192.0.2.2/24'
 option ip6addr '2001:db8:2::2/64'
 option gateway '192.0.2.254'
 option peerdns '0'
""" + net)
    # Deliberately permissive forwarding underneath the product chains.
    write('etc/config/firewall', fw + """
 option input 'REJECT'
 option output 'ACCEPT'
config zone
 option name 'lan'
 list network 'lan'
 option input 'ACCEPT'
 option output 'ACCEPT'
 option forward 'REJECT'
config zone
 option name 'wan'
 list network 'wan'
 option input 'REJECT'
 option output 'ACCEPT'
 option forward 'REJECT'
 option masq '1'
config forwarding
 option src 'lan'
 option dest 'wan'
config rule
 option src 'wan'
 option proto 'icmp'
 option family 'ipv6'
 option target 'ACCEPT'
""")
    # DNS-пробы вне локальной зоны .test используют штатный upstream guard.
    # Исключения rebind нужны для синтетических ответов с адресами TEST-NET.
    write('etc/config/dhcp', dns + """
 option rebind_protection '1'
 list rebind_domain '/p1.test/'
 list rebind_domain '/p2.test/'
 list rebind_domain '/ordinary.example.com/'
 list rebind_domain '/category-ru.example.com/'
 option localservice '1'
 option cachesize '0'
config dhcp 'lan'
 option interface 'lan'
 option ignore '1'
config dhcp 'wan'
 option interface 'wan'
 option ignore '1'
""")
    write('etc/config/xray', xr.replace("enabled '0'", "enabled '1'"))


def disk():
    profiles()
    network()
    write('root/reboot-watch.sh', (SRC/'tests/reboot-watch.sh').read_text())
    for name in SHELL + [
        'etc/xray/import-policy.jq',
        'etc/xray/local-policy.json',
        'etc/sysctl.d/99-xray-memory.conf',
    ]:
        write(name, (SRC/'overlay'/name).read_text())
    for path in (SRC/'overlay/etc/nftables.d').glob('*-xray-*.nft'):
        write('etc/nftables.d/'+path.name, path.read_text())
    Path('tree/usr/bin').mkdir(parents=True, exist_ok=True)
    shutil.copyfile('xray', 'tree/usr/bin/xray')
    with gzip.open('../base.gz') as src, open('disk.img', 'wb') as dst:
        shutil.copyfileobj(src, dst)
    with open('disk.img', 'r+b') as img:
        img.seek(446+16+8)
        start, size = struct.unpack('<II', img.read(8))
        check(start and size, 'missing MBR root partition')
        img.seek(start*512)
        with open('root.img', 'wb') as root:
            for offset in range(0, size, 2048):
                root.write(img.read(min(size-offset, 2048)*512))
        commands = []
        for f in sorted(Path('tree').rglob('*')):
            dest = '/' + str(f.relative_to('tree'))
            if f.is_dir():
                commands.append('mkdir '+dest)
                continue
            mode = '100755' if dest[1:] in SHELL or dest == '/usr/bin/xray' else '100600'
            commands += ['rm '+dest, f'write {f} {dest}', f'sif {dest} mode 0{mode}']
        commands.append('mkdir /etc/rc.d')
        for svc in ('xray', 'xray-guard'):
            link = '/etc/rc.d/S99'+svc
            commands += ['rm '+link, f'symlink {link} ../init.d/{svc}']
        commands.append(
            'symlink /etc/rc.d/K10xray-guard ../init.d/xray-guard'
        )
        sp.run(['debugfs', '-w', '-f', '-', 'root.img'], input='\n'.join(commands)+'\n',
               text=True, check=True, stdout=sp.DEVNULL, stderr=open('debug.log','w'))
        for svc in ('xray','xray-guard'):
            status = sp.check_output(['debugfs','-R','stat /etc/rc.d/S99'+svc,
                                      'root.img'], stderr=sp.DEVNULL, text=True)
            check(f'"../init.d/{svc}"' in status, 'missing startup link '+svc)
        for f in Path('tree').rglob('*'):
            if f.is_file():
                actual = sp.check_output(['debugfs','-R','cat /'+str(f.relative_to('tree')),
                                          'root.img'], stderr=sp.DEVNULL)
                check(actual == f.read_bytes(), 'disk injection '+str(f))
        img.seek(start*512)
        with open('root.img','rb') as root:
            shutil.copyfileobj(root, img)
