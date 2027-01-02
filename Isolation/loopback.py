"""Manual integration stage. No automatic invocation by tests or the app."""
import json
import http.client
import secrets
import os
import pathlib
import select
import socket
import subprocess as sp
import sys
import tempfile
import time
import contextlib
import fcntl

if sys.argv[1:] != ['--local-only']:
    sys.exit('Manual stage only. Requires --local-only. Opens local sockets and runs Mihomo.')

root = pathlib.Path(__file__).resolve().parents[1]
os.chdir(root)
assets = pathlib.Path.home() / 'Library/Application Support/ClaudeClash/Engine'
local = '127.0.0.1'


def exact(stream, n):
    data = bytearray()
    while len(data) < n:
        if not select.select([stream], [], [], 4)[0]:
            raise TimeoutError('local handshake timeout')
        chunk = (stream.recv(n - len(data)) if isinstance(stream, socket.socket)
                 else os.read(stream if isinstance(stream, int) else stream.fileno(), n - len(data)))
        if not chunk:
            raise EOFError()
        data.extend(chunk)
    return bytes(data)


@contextlib.contextmanager
def managed(args, **kwargs):
    p = sp.Popen(args, **kwargs)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill()
        p.wait(timeout=3)
        for stream in (p.stdin, p.stdout, p.stderr):
            if stream:
                stream.close()


def api(path, secret, mode=None):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(2)
        channel.connect(path)
        conn = http.client.HTTPConnection("localhost")
        conn.sock = channel
        conn.request("PATCH" if mode else "GET", "/configs",
                     json.dumps({"mode": mode}) if mode else None,
                     {"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
        response = conn.getresponse()
        assert response.status in (200, 204), response.status
        data = response.read()
        if not mode:
            return json.loads(data)["mode"]


def verify(unit, relay, d, mock, test):
    with contextlib.ExitStack() as stack:
        control, writer = os.pipe()
        receiver, outgoing = os.pipe()
        incoming, sender = os.pipe()
        for fd in (control, writer, receiver, outgoing, incoming, sender):
            stack.callback(os.close, fd)
        inherited = (control, incoming, outgoing)
        gate = stack.enter_context(managed([relay, *map(str, inherited)], pass_fds=inherited,
                                          stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE))
        for fd in inherited:
            os.dup2(0, fd)
        os.write(writer, b'P')
        assert exact(gate.stderr, 6) == b'READY\n'
        client = stack.enter_context(managed([unit, '--pipe-fixture'], stdin=gate.stdout,
                                            stdout=gate.stdin, stderr=sp.DEVNULL))
        gate.stdout.close()
        gate.stdin.close()
        assert exact(receiver, 3) == bytes([5, 1, 2])
        os.write(sender, bytes([5, 2]))
        assert exact(receiver, 5) == bytes([1, 2, 99, 99, 36])
        password = exact(receiver, 36).decode('ascii')
        with socket.socket() as probe:
            probe.bind((local, 0))
            port = probe.getsockname()[1]
        upstream = mock.getsockname()[1]
        ctl = str(pathlib.Path(d).resolve() / (test + '.sock'))
        secret = secrets.token_hex(32)
        # Only the synthetic HTTP peer is permitted as an outbound destination.
        policy = ('(version 1)(allow default)(deny network*)'
                  f'(allow network-bind network-inbound (local tcp "localhost:{port}"))(allow network-bind (local udp "localhost:{port}"))'
                  f'(allow network-bind network-inbound (local unix-socket (path "{ctl}")))'
                  f'(allow network-outbound (remote tcp "localhost:{upstream}"))')
        target = b'fixture.invalid'
        spec = {'mode': 'rule', 'external-controller-unix': ctl, 'secret': secret, 'socks-port': port, 'allow-lan': False, 'bind-address': local,
                'authentication': ['cc:' + password], 'skip-auth-prefixes': [],
                'ipv6': False, 'geo-auto-update': False, 'log-level': 'silent',
                'dns': {'enable': False},
                'proxies': [{'name': 'CC-Pinned', 'type': 'http', 'server': local, 'port': upstream}],
                'rules': ['NETWORK,UDP,REJECT', 'IP-CIDR6,::/0,REJECT,no-resolve',
                          'AND,((DOMAIN,fixture.invalid),(DST-PORT,443)),CC-Pinned', 'MATCH,REJECT']}
        print(f'isolated ports: SOCKS={port} peer={upstream}', flush=True)
        if test == 'no-controller':
            del spec['external-controller-unix'], spec['secret']
        command = [str(assets / 'mihomo'), '-d', d, '-f', '/dev/stdin']
        if test == 'no-controller':
            command = [supervisor, str(os.getpid()), str(assets / 'mihomo'), d]
        core = stack.enter_context(managed(['/usr/bin/sandbox-exec', '-p', policy, *command],
                                           stdin=sp.PIPE, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
                                           env={'GODEBUG': 'netdns=go', 'HOME': d, 'PATH': '/usr/bin:/bin'}))
        core.stdin.write(json.dumps(spec).encode())
        core.stdin.close()
        for _ in range(80):
            if core.poll() is not None:
                raise RuntimeError('local core exited')
            try:
                sock = socket.create_connection((local, port), timeout=2)
                break
            except ConnectionRefusedError:
                time.sleep(.025)
        else:
            raise RuntimeError('local core did not start')
        stack.enter_context(sock)
        if test == 'no-controller':
            assert not os.path.exists(ctl)
        else:
            assert api(ctl, secret) == 'rule'
        with socket.create_connection((local, port), timeout=2) as anonymous:
            anonymous.sendall(bytes([5, 1, 0]))
            method = exact(anonymous, 2)
            assert method in (bytes([5, 255]), bytes([5, 2]))  # reject or require credentials
        with socket.create_connection((local, port), timeout=2) as wrong:
            wrong.sendall(bytes([5, 1, 2]))
            assert exact(wrong, 2) == bytes([5, 2])
            wrong.sendall(bytes([1, 2, 99, 99, 1, 120]))
            assert exact(wrong, 2)[1] != 0
        sock.sendall(bytes([5, 1, 2]))
        assert exact(sock, 2) == bytes([5, 2])
        sock.sendall(bytes([1, 2, 99, 99, 36]) + password.encode())
        auth = exact(sock, 2)
        assert auth == bytes([1, 0])
        os.write(sender, auth)
        request = exact(receiver, 24)
        assert request == bytes([5,1,0,3,17]) + b'api.anthropic.com' + bytes([1,187])
        # Never pass a real target name to the core even in an error path.
        sock.sendall(request[:4] + bytes([len(target)]) + target + request[-2:])
        # Some cores defer connecting to the upstream until receiving payload.
        def accept_reply():
            reply = exact(sock, 4)
            assert reply[:3] == bytes([5,0,0])
            os.write(sender, reply + exact(sock, {1: 6, 4: 18}[reply[3]]))
            sock.sendall(exact(receiver, 7))
        ready = select.select([sock, mock], [], [], 4)[0]
        if sock in ready:
            accept_reply()
        peer, _ = mock.accept()
        stack.enter_context(peer)
        header = bytearray()
        while not header.endswith(b'\r\n\r\n') and len(header) < 4096:
            header.extend(exact(peer, 1))
        assert header.startswith(b'CONNECT fixture.invalid:443 HTTP/1.')
        peer.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        if sock not in ready:
            accept_reply()
        assert exact(peer, 7) == b'fixture'
        peer.settimeout(2)
        if test == 'external-switch':
            # Diagnostic only. An out-of-band change has no pre-revocation barrier.
            api(ctl, secret, 'direct')
            assert api(ctl, secret) == 'direct'
            try:
                sock.sendall(b'x')
                print('existing TCP after uncoordinated switch:', peer.recv(1) == b'x')
            except (ConnectionError, socket.timeout):
                print('no post-switch byte observed')
            os.write(writer, b'D')
            assert gate.wait(timeout=1) == 1
            sock.close()
            assert peer.recv(1) == b''
        elif test == 'no-controller':
            os.write(writer, b'D')
            assert gate.wait(timeout=1) == 1
            sock.close()
            assert peer.recv(1) == b''
            directory = os.open(d, os.O_RDONLY)
            stack.callback(os.close, directory)
            try:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise AssertionError('live core missing lock')
            core.terminate()
            assert core.wait(timeout=3) == 73
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert not os.path.exists(ctl)
        elif test == 'direct':
            # Revoke first, including the owned TCP connection, then switch mode.
            os.write(writer, b'D')
            assert gate.wait(timeout=1) == 1
            sock.close()
            assert peer.recv(1) == b''
            api(ctl, secret, 'direct')
            assert api(ctl, secret) == 'direct'
        else:
            if test == 'crash':
                core.kill()
                core.wait(timeout=3)
            elif test == 'stop':
                core.terminate()
                core.wait(timeout=3)
            else:
                peer.close()
            assert sock.recv(1) == b''
            os.dup2(0, sender)
            assert gate.wait(timeout=1) == 1
        assert client.wait(timeout=2) == 0, client.returncode
        try:
            os.write(writer, b'P')
        except BrokenPipeError:
            pass
        else:
            raise AssertionError('revoked control accepted a new grant')
        if test in ('direct', 'no-controller'):
            try:
                os.write(sender, b'late')
            except BrokenPipeError:
                pass
            else:
                raise AssertionError('late peer bytes accepted')
        if core.poll() is None:
            core.terminate()
            core.wait(timeout=3)
        try:
            with socket.create_connection((local, port), timeout=1):
                raise AssertionError('old SOCKS port still open')
        except ConnectionRefusedError:
            pass
        assert not select.select([mock], [], [], .1)[0]
        if test != 'external-switch':
            print('local core / auth + revocation + port closure:', test, 'PASS')
        else:
            print('out-of-band switch diagnostic complete, socket closed by test owner')


if not __debug__:
    sys.exit('Assertions required')
with tempfile.TemporaryDirectory(dir='/tmp') as d, socket.socket() as mock:
    mock.bind((local, 0))
    mock.listen(1)
    mock.settimeout(4)
    unit, relay = d + '/unit', d + '/relay'
    supervisor = os.environ.get('CC_TEST_SUPERVISOR')
    if not supervisor:
        supervisor = d + '/supervisor'
        sp.run(['clang', '-Wall', '-Werror', 'Supervisor.c', '-o', supervisor], check=True)
    with open(d + '/Pins.swift', 'w') as out:
        sp.run(['./runtime-pins.sh', '--policy-only'], stdout=out, check=True)
    sp.run(['swiftc', '-D', 'POLICY_ONLY', '-parse-as-library', d + '/Pins.swift',
            'Filter/Decision.swift', 'Isolation/Dedicated.swift', 'Isolation/OwnedSocket.swift', 'Engine.swift', 'Safety.swift',
            'Route.swift', 'Isolation/DedicatedTests.swift', 'OfflineTests.swift', '-o', unit], check=True)
    sp.run(['clang', '-Wall', '-Werror', '-DLEASE_MS=12000', 'Isolation/relay.c', '-o', relay], check=True)
    with socket.socket() as control:
        control.bind((local, 0))
        control.listen(1)
        control.settimeout(2)
        with socket.create_connection(control.getsockname(), timeout=2) as baseline:
            with control.accept()[0] as echo:
                for test in ['direct', 'crash', 'stop', 'peer-loss', 'no-controller', 'external-switch']:
                    baseline.sendall(b'A')
                    verify(unit, relay, d, mock, test)
                    assert exact(echo, 1) == b'A'
                    echo.sendall(b'B')
                    assert exact(baseline, 1) == b'B'
                print('independent TCP connection survived all events PASS')
