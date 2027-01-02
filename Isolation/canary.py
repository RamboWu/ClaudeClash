import socket,secrets,os
for d in ['claude.ai','claude.com','anthropic.com','claudeusercontent.com']:
    try:
        a=socket.getaddrinfo('ccprobe.'+secrets.token_hex(5)+'.'+d+'.',443)
        raise RuntimeError('target unexpectedly resolved')
    except socket.gaierror as e:
        if e.errno != socket.EAI_NONAME:raise
        print(d,'resolution refused',e.errno)
