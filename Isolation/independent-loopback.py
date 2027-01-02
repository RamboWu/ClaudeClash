"""Compare an independently started local fixture and the exact same fixture under quarantine.
The fixture uses hard-coded numeric loopback endpoints. Never launches a real client.
"""
import pathlib
import socket
import tempfile
import subprocess as sp
import select
import sys

if not __debug__ or sys.argv[1:] != ['--local-only']:
    sys.exit('Manual loopback test only. Requires --local-only with assertions enabled.')
source = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/socket.h>
int main(int argc,char **argv) {
    if(argc!=4)return 64;
    int af=atoi(argv[1])==6?AF_INET6:AF_INET;
    int udp=atoi(argv[2]);
    int fd=socket(af,udp?SOCK_DGRAM:SOCK_STREAM,0);
    if(fd<0)return errno==EPERM||errno==EACCES?42:1;
    int port=atoi(argv[3]);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port),
                          .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 b={.sin6_family=AF_INET6,.sin6_port=htons(port),
                           .sin6_addr=IN6ADDR_LOOPBACK_INIT};
    int r=af==AF_INET?connect(fd,(void *)&a,sizeof a):connect(fd,(void *)&b,sizeof b);
    if(r<0)return errno==EPERM||errno==EACCES?42:2;
    if(write(fd,"x",1)!=1)return errno==EPERM||errno==EACCES?42:3;
    return 0;
}
"""
with tempfile.TemporaryDirectory(dir='/tmp') as folder:
    root = pathlib.Path(folder)
    executable = root/'Claude.app/Contents/MacOS/Fixture'
    executable.parent.mkdir(parents=True)
    sp.run(['clang','-Wall','-Werror','-x','c','-','-o',executable],input=source.encode(),check=True)
    locked = root/'locked'
    sp.run([pathlib.Path(__file__).resolve().parent/'build.sh', locked],check=True)
    for af, address, version in [(socket.AF_INET, '127.0.0.1', '4'), (socket.AF_INET6, '::1', '6')]:
        for udp in [False, True]:
            with socket.socket(af, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as server:
                server.bind((address, 0))
                if not udp:
                    server.listen(2)
                server.settimeout(2)
                args = [executable,version,str(int(udp)),str(server.getsockname()[1])]
                for guarded in [True, False]:
                    r = sp.run(([locked] if guarded else []) + args, timeout=5,
                               stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE)
                    ready = bool(select.select([server],[],[],.2)[0])
                    if guarded:
                        assert r.returncode == 42 and not ready, (r.returncode, ready)
                    else:
                        assert r.returncode in (0,42)
                        if r.returncode == 0:
                            assert ready
                            if udp:
                                assert server.recv(16) == b'x'
                            else:
                                with server.accept()[0] as peer:
                                    peer.settimeout(2)
                                    assert peer.recv(16) == b'x'
                        else:
                            assert not ready
                    print(address, 'UDP' if udp else 'TCP', 'locked' if guarded else 'independent',
                          'DENIED' if r.returncode == 42 else 'REACHED LOOPBACK')
