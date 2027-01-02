"""Manual IPv4 loopback only. Real sandboxed core, no subscriptions, no outside peer."""
import contextlib
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import tempfile

if not __debug__ or sys.argv[1:] != ['--local-only']:
    sys.exit('Use --local-only with assertions enabled')
os.chdir(Path(__file__).resolve().parents[1])
local = '127.0.0.1'


def listen(stack, port=0):
    server = stack.enter_context(socket.socket())
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((local, port))
    server.listen(4)
    server.settimeout(5)
    return server


with tempfile.TemporaryDirectory(dir='/tmp') as folder, contextlib.ExitStack() as stack:
    pins, test = folder + '/Pins.swift', folder + '/owned'
    with open(pins, 'w') as out:
        sp.run(['./runtime-pins.sh'], stdout=out, check=True)
    sp.run(['swiftc','-D','LOOPBACK_TEST','-parse-as-library',pins,'Filter/Decision.swift',
            'Engine.swift','Safety.swift','Route.swift','Isolation/Dedicated.swift',
            'Isolation/OwnedSocket.swift','Isolation/OwnedTests.swift','-o',test], check=True)
    sp.run(['Isolation/build.sh',folder + '/locked'], check=True)
    sp.run(['clang','-Wall','-Werror','Isolation/locked-fixture.c','-o',folder + '/fixture'],check=True)
    for event in ['stop-before-direct', 'crash']:
        print(event)
        upstream, foreign = listen(stack), listen(stack)
        with socket.socket() as reserve:
            reserve.bind((local,0))
            port = reserve.getsockname()[1]
        proc = sp.Popen([test,str(port),str(upstream.getsockname()[1]),str(foreign.getsockname()[1]),
                         folder,event],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
        try:
            with foreign.accept()[0] as wrong:
                wrong.settimeout(3)
                assert wrong.recv(1) == b''
                print('foreign listener: zero bytes PASS')
            with upstream.accept()[0] as peer:
                peer.settimeout(4)
                header = b''
                while not header.endswith(b'\r\n\r\n'):
                    chunk = peer.recv(1)
                    assert chunk and len(header)<4096
                    header += chunk
                assert header.startswith(b'CONNECT fixture.invalid:443 HTTP/1.')
                peer.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                assert peer.recv(5,socket.MSG_WAITALL) == b'probe'
                peer.sendall(b'!')
                assert peer.recv(1) == b''
            assert select.select([proc.stdout],[],[],4)[0] and proc.stdout.readline().strip()=='STOPPED'
            rebound = listen(stack, port)
            proc.stdin.write('rebound\n')
            proc.stdin.flush()
            assert proc.wait(timeout=4)==0
            assert not select.select([rebound],[],[],.2)[0]
            assert not select.select([upstream,foreign],[],[],.1)[0]
            print('locked child, direct denial and reused port PASS')
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()
            print(proc.stdout.read().strip())
            proc.stdout.close()
