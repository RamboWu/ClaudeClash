"""Directly query only the numeric loopback listener. Never use the system resolver."""
import socket
import struct
import secrets
import sys

if sys.argv[1:] != ["--loopback"] or not __debug__:
    sys.exit("Expected --loopback with assertions enabled")

def read_exact(sock, n):
    data = b''
    while len(data) < n:
        block = sock.recv(n - len(data))
        if not block:
            raise EOFError()
        data += block
    return data

count = 0
for domain in ['claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com']:
    for host in [domain, 'sub.' + domain, 'not' + domain]:
        for kind in [1, 28, 65]:
            query = secrets.token_bytes(2) + struct.pack('!5H', 256, 1, 0, 0, 0)
            for label in host.split('.'):
                query += bytes([len(label)]) + label.encode()
            query += struct.pack('!BHH', 0, kind, 1)
            for typ in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
                with socket.socket(socket.AF_INET, typ) as sock:
                    sock.settimeout(1)
                    sock.connect(('127.0.0.1', 45873))
                    if typ == socket.SOCK_STREAM:
                        sock.sendall(struct.pack('!H', len(query)) + query)
                        length = struct.unpack('!H', read_exact(sock, 2))[0]
                        response = read_exact(sock, length)
                    else:
                        sock.send(query)
                        response = sock.recv(512)
                    code = 5 if host.startswith('not') else 3
                    assert response == query[:2] + bytes([129, 128 + code]) + query[4:]
                    count += 1
print(count, 'loopback DNS cases PASS')
