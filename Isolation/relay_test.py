"""Simulated policy owner and pinned peer. No DNS, sockets or real client."""
import os
import select
import subprocess as sp
import tempfile
from pathlib import Path
from contextlib import contextmanager

os.chdir(Path(__file__).resolve().parent)


def receive(fd, expected):
    assert select.select([fd], [], [], 2)[0], 'read timeout'
    assert os.read(fd, 1024) == expected


@contextmanager
def session():
    control, tx = os.pipe()
    rx, upstream_out = os.pipe()
    upstream_in, reply = os.pipe()
    passed = (control, upstream_in, upstream_out)
    p = sp.Popen([relay, *map(str, passed)], pass_fds=passed,
                 stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, bufsize=0)
    for fd in passed:
        os.close(fd)
    try:
        yield p, tx, rx, reply
    finally:
        for fd in (tx, rx, reply):
            os.close(fd)
        if p.poll() is None:
            p.kill()
        p.wait(timeout=2)
        p.stdin.close()
        p.stdout.close()
        p.stderr.close()


with tempfile.TemporaryDirectory(dir='/tmp') as d:
    relay = d + '/relay'
    run = d + '/locked'
    sp.run(['./build.sh', run], check=True)
    sp.run(['clang', '-Wall', '-Wextra', '-Werror',
            'relay.c', '-o', relay], check=True)
    assert sp.run([relay]).returncode == 64
    sp.run([run, '/usr/bin/true'], check=True, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE)
    for invalid in [b'H', b'D', b'PH', b'?']:
        with session() as (p, tx, rx, reply):
            os.write(tx, invalid)
            assert p.wait(timeout=5) == 1
            receive(rx, b'')
    with session() as (p, tx, rx, reply):
        p.stdin.write(b'early')
        assert p.wait(timeout=5) == 1
        receive(rx, b'')
    print('no early data or malformed grants PASS')
    for action in ['direct', 'exit', 'peer-exit', 'timeout', 'bad', 'duplicate', 'backpressure']:
        with session() as (p, tx, rx, reply):
            os.write(tx, b'P')
            receive(p.stderr.fileno(), b'READY\n')
            p.stdin.write(b'request')
            receive(rx, b'request')
            os.write(tx, b'H')
            os.write(reply, b'response')
            receive(p.stdout.fileno(), b'response')
            if action == 'exit':
                os.dup2(0, tx)
            elif action == 'peer-exit':
                os.dup2(0, reply)
            elif action == 'backpressure':
                os.set_blocking(p.stdin.fileno(), False)
                for _ in range(1024):
                    if p.stdin.write(b'x'*4096) is None:
                        break
                else:
                    raise AssertionError('no backpressure')
                os.write(tx, b'D')
            elif action != 'timeout':
                os.write(tx, {'direct': b'D', 'bad': b'?', 'duplicate': b'P'}[action])
            assert p.wait(timeout=5) == (2 if action == 'timeout' else 1)
            receive(p.stdout.fileno(), b'')
            try:
                p.stdin.write(b'new request')
            except BrokenPipeError:
                pass
            else:
                raise AssertionError('new request accepted after shutdown')
            print('pipe relay:', action, 'PASS')

    # A locked echo process bridges only its inherited standard streams.
    with session() as (p, tx, rx, reply):
        with sp.Popen([run, '/bin/cat'], stdin=p.stdout, stdout=p.stdin, stderr=sp.PIPE) as child:
            try:
                p.stdout.close()
                p.stdin.close()
                os.write(tx, b'P')
                receive(p.stderr.fileno(), b'READY\n')
                os.write(reply, b'echo')
                try:
                    receive(rx, b'echo')
                except AssertionError:
                    print('relay', p.poll(), 'child', child.wait(timeout=2), child.stderr.read(200))
                    raise
                os.write(tx, b'D')
                assert p.wait(timeout=2) == 1
                assert child.wait(timeout=2) == 0
                receive(rx, b'')
                print('locked process + simulated direct switch PASS')
            finally:
                if child.poll() is None:
                    child.kill()

    import sys
    if len(sys.argv) == 2:
        def exact(fd, n):
            data = bytearray()
            while len(data) < n:
                assert select.select([fd], [], [], 3)[0], 'SOCKS timeout'
                block = os.read(fd, n - len(data))
                assert block, 'SOCKS EOF'
                data.extend(block)
            return bytes(data)

        for scenario in ['anonymous', 'auth-failure', 'direct', 'lost-owner', 'mid-handshake']:
            with session() as (p, tx, rx, reply):
                os.write(tx, b'P')
                receive(p.stderr.fileno(), b'READY\n')
                client = sp.Popen([sys.argv[1], '--pipe-fixture'], stdin=p.stdout, stdout=p.stdin,
                                  stderr=sp.PIPE)
                try:
                    p.stdout.close()
                    p.stdin.close()
                    assert exact(rx, 3) == bytes([5, 1, 2])
                    if scenario == 'anonymous':
                        os.write(reply, bytes([5, 0]))
                    else:
                        os.write(reply, bytes([5, 2]))
                        assert exact(rx, 5) == bytes([1, 2, 99, 99, 36])
                        exact(rx, 36)
                        if scenario == 'auth-failure':
                            os.write(reply, bytes([1, 1]))
                        elif scenario == 'mid-handshake':
                            os.write(tx, b'D')
                        else:
                            os.write(reply, bytes([1, 0]))
                            assert exact(rx, 24) == bytes([5,1,0,3,17]) + b'api.anthropic.com' + bytes([1,187])
                            os.write(reply, bytes([5,0,0,1,0,0,0,0,0,0]))
                            assert exact(rx, 7) == b'fixture'
                            if scenario == 'lost-owner':
                                os.dup2(0, tx)
                            else:
                                os.write(tx, b'D')
                    expected = 0 if scenario in ['direct', 'lost-owner'] else 77
                    assert client.wait(timeout=3) == expected, client.stderr.read(500)
                    assert p.wait(timeout=2) == 1
                    receive(rx, b'')
                    print('SOCKS over relay:', scenario, 'PASS')
                finally:
                    if client.poll() is None:
                        client.kill()
                        client.wait()
                    client.stderr.close()
