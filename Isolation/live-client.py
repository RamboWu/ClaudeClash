"""Pipe-only TLS client. Run only inside ClaudeClashLockedRun."""
import os, socket, ssl, errno, sys, hashlib

def checks():
    tested = 0
    for family, host in [(socket.AF_INET,'1.1.1.1'),(socket.AF_INET6,'2606:4700:4700::1111')]:
        for kind, port in [(socket.SOCK_STREAM,443),(socket.SOCK_DGRAM,53),(socket.SOCK_DGRAM,3478)]:
            try:
                with socket.socket(family,kind) as s:
                    s.settimeout(2)
                    s.connect((host,port))
                    raise RuntimeError("unexpected connection")
            except OSError as e:
                if e.errno not in (errno.EACCES, errno.EPERM):
                    raise
                tested += 1
    for ip, port, data in [('74.125.250.129',19302,b'\x00\x01\x00\x00\x21\x12\xa4\x42'+os.urandom(12)),
                          ('1.1.1.1',53,os.urandom(2)+bytes.fromhex('01000001000000000000')+b'\x07ccprobe\x07invalid\x00\x00\x01\x00\x01')]:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.sendto(data,(ip,port))
                raise RuntimeError('UDP datagram escaped')
        except OSError as e:
            if e.errno not in (errno.EACCES,errno.EPERM):raise
            tested+=1
    try:
        socket.getaddrinfo('www.cloudflare.com',443)
        raise RuntimeError('resolver returned address')
    except socket.gaierror:
        pass
    return tested

def flush():
    while outbound.pending:
        buf=outbound.read()
        while buf:
            buf=buf[os.write(1,buf):]

def tls(operation):
    while True:
        try:
            result=operation()
            flush()
            return result
        except ssl.SSLWantReadError:
            flush()
            packet=os.read(0,16384)
            if not packet: raise EOFError()
            inbound.write(packet)

before=checks()
inbound,outbound=ssl.MemoryBIO(),ssl.MemoryBIO()
ctx=ssl.create_default_context(cafile='/etc/ssl/cert.pem')
session=ctx.wrap_bio(inbound,outbound,server_hostname='www.cloudflare.com')
tls(session.do_handshake)
tls(lambda:session.write(b'GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: keep-alive\r\n\r\n'))
data=b''
while b'\nloc=' not in data or b'\nip=' not in data or not data.endswith(b'\n'):
    packet=tls(lambda:session.read(16384))
    assert packet and len(data)<32768
    data+=packet
assert data.startswith(b'HTTP/1.1 200 ')
ip=next(l[3:] for l in data.splitlines() if l.startswith(b'ip='))
country=next(l[4:] for l in data.splitlines() if l.startswith(b'loc='))
assert country.isalpha() and len(country)==2
print('TLS200',country.decode(),hashlib.sha256(ip).hexdigest()[:8],before,'blocked DNS-denied',file=sys.stderr,flush=True)
assert os.read(0,1)==b''
print('after-stop',checks(),'blocked DNS-denied',file=sys.stderr,flush=True)
