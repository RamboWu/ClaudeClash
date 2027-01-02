"""No sockets, DNS, browser, real proxy or Claude. Only kernel policy queries."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

os.chdir(Path(__file__).resolve().parent)
if len(sys.argv) > 1:
    child = sp.Popen(sys.argv[1:])
    child.wait()
    sys.exit(child.returncode)

with tempfile.TemporaryDirectory(dir='/tmp') as d:
    run, probe = d + '/locked-run', d + '/probe'
    sp.run(['./build.sh', run], check=True)
    sp.run(['clang', '-Wall', '-Werror', 'probe.c', '-o', probe], check=True)
    sp.run([probe, 'baseline'], check=True)
    for state in ['parent-alive', 'exit', 'crash']:
        owner = sp.Popen([sys.executable, __file__, run, probe], stdin=sp.PIPE, stdout=sp.PIPE)
        try:
            assert owner.stdout.readline() == b'locked\n'
            sp.run([probe, 'control'], check=True)
            if state != 'parent-alive':
                owner.kill() if state == 'crash' else owner.terminate()
                owner.wait(timeout=5)
            owner.stdin.write(b'x')
            owner.stdin.close()
            assert owner.stdout.read() == b'PASS\n'
            if state == 'parent-alive':
                assert owner.wait(timeout=5) == 0
            print('sandbox policy, fork, exec, unprotected control:', state, 'PASS')
        finally:
            owner.stdin.close()
            if owner.poll() is None:
                owner.kill()
                owner.wait()
