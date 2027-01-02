import os,sys,subprocess as sp,signal,time,socket,pathlib,plistlib,re,hashlib,traceback
P=pathlib.Path
D=P(__file__).resolve().parent
os.chdir(D)
os.umask(0o077)
app=P.home()/'Applications/ClaudeClash.app/Contents'
verge='/Applications/Clash Verge.app'
uid='gui/'+str(os.getuid())
def log(*s):print(time.strftime('%H:%M:%S'),*s,flush=True)
def read(*args):
 return sp.run(args,stdout=sp.PIPE,stderr=sp.DEVNULL,text=True,timeout=6).stdout.strip()
def pid():return read('/usr/bin/pgrep','-x','clash-verge')
def route():
 return next((x.split()[-1] for x in read('/sbin/route','-n','get','1.1.1.1').splitlines() if 'interface:' in x),'unknown')
def proxy():
 return sorted(x.strip() for x in read('/usr/sbin/scutil','--proxy').splitlines() if re.match(r'^\s*(HTTP|HTTPS|SOCKS)(Enable|Proxy|Port) :',x))
def port(n):
 with socket.socket() as s:
  s.settimeout(.4);return s.connect_ex(('127.0.0.1',n))==0
def curl(n,host):
 return read('/usr/bin/curl','-q','-s','--max-time','5','--noproxy','','-x','http://127.0.0.1:'+str(n),'-o','/dev/null','-w','%{http_code}','https://'+host)
def ready():
 return pid().isdigit() and port(7897) and route().startswith('utun') and proxy()==P('original').read_text().splitlines()
def restore():
 for i in range(24):
  try:
   if not pid() or i in (5,12,19):
    sp.run(['/usr/bin/open','-g',verge],timeout=5)
   if ready() and curl(7897,'www.cloudflare.com/cdn-cgi/trace')=='200':
    log('RESTORED',pid(),route(),'7897 HTTP HTTPS SOCKS + TLS 200')
    return True
  except Exception as e:log('recovery retry',type(e).__name__)
  time.sleep(2)
 log('RESTORE INCOMPLETE',pid(),route(),port(7897),proxy())
 return False
def check(flag,name):
 if not flag:raise RuntimeError(name)
def run(*cmd,timeout=20):
 r=sp.run(cmd,timeout=timeout)
 check(r.returncode==0,str(cmd[0])+' failed '+str(r.returncode))
def worker():
 check(ready() and not port(17896),'baseline')
 run(app/'MacOS/ClaudeClash','--guarded-loopback')
 check(not P('core/endpoint').exists() and not P('core/cache.db').exists(),'cache present')
 log('cold start, encrypted bootstrap only, requesting normal Verge exit')
 run('./quit',pid())
 for i in range(60):
  if not pid() and not port(7897) and route().startswith('en') and not read('pgrep','-x','verge-mihomo'):break
  time.sleep(.25)
 else:raise RuntimeError('Verge not released')
 log('isolated',route(),'7897 off',proxy())
 check(not any(x.endswith('Enable : 1') for x in proxy()),'system proxy not released')
 run(sys.executable,'local-test.py','--loopback')
 check(route() == 'en1','capture interface changed')
 run(sys.executable,'Isolation/canary.py')
 run(sys.executable,'Isolation/webrtc-live.py','--restricted',timeout=22)
 run(sys.executable,'Isolation/navigation-check.py',timeout=35)
 log('starting staged client')
 with sp.Popen(['./ClaudeClash.app/Contents/MacOS/ClaudeClash','--field-run']) as client:
  try:
   for _ in range(540):
    if port(17896) or client.poll()!=None:break
    time.sleep(.2)
   check(client.poll()==None and port(17896),'client startup')
   for host in ['www.baidu.com','www.cloudflare.com/cdn-cgi/trace']:
    status=curl(17896,host);log('17896',host,status);check(status=='200','HTTP failure')
   P('switch-direct').touch()
   check(client.wait(timeout=10)==0 and not port(17896),'transition')
  finally:
   if client.poll()==None:client.kill()
 check(not pid() and not port(7897) and route()=='en1','unexpected route')
 run(sys.executable,'Isolation/canary.py')
 run('./Isolation/independent-live.sh','--live',timeout=25)
 log('field sequence completed')
def guard(mode):
 tag=mode+'-'
 if P(tag+'started').exists():return
 P(tag+'started').touch()
 child=None
 try:
  check(ready(),'guard baseline')
  P(tag+'armed').touch()
  if mode=='drill':
   child=sp.Popen(['/bin/sleep','30'],start_new_session=True)
   child.kill()
  else:
   check(P('backup-ready').exists(),'no backup')
   child=sp.Popen([sys.executable,'-u',__file__,'worker'],start_new_session=True)
  P(tag+'pid').write_text(str(child.pid))
  rc=child.wait(timeout=330 if P("network-test").exists() else 155)
  log(mode,'worker result',rc)
  P(tag+'result').write_text(str(rc))
 finally:
  if child is not None:
   try:os.killpg(child.pid,signal.SIGTERM)
   except ProcessLookupError:pass
   if child.poll() is None:
    try:child.wait(timeout=3)
    except sp.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL)
  if restore():P(tag+'restored').touch()

def backup():
 P('backup-ready').touch()
 for _ in range(350 if P("network-test").exists() else 185):
  if P('real-restored').exists():return
  time.sleep(1)
 log('backup timeout')
 if P('real-armed').exists():
  if P('real-pid').exists():
   n=int(P('real-pid').read_text())
   if str(D/'run.py')+' worker' in read('ps','-p',str(n),'-o','command='):
    os.killpg(n,signal.SIGTERM)
  if restore():P('real-restored').touch()

def launch(mode):
 label='local.claudeclash.'+D.name.lower()+'.'+mode
 job={'Label':label,'ProgramArguments':['/usr/bin/python3','-u',str(D/'run.py'),mode],
      'WorkingDirectory':str(D),'RunAtLoad':True,'ProcessType':'Interactive',
      'StandardOutPath':str(D/(mode+'.log')),'StandardErrorPath':str(D/(mode+'.log')),
      'EnvironmentVariables':{'PATH':'/usr/bin:/bin:/usr/sbin:/sbin'}}
 path=D/(mode+'.plist')
 with path.open('xb') as f:plistlib.dump(job,f)
 run('/bin/launchctl','bootstrap',uid,path)
if __name__=='__main__':
 mode=sys.argv[1]
 if mode=='setup':
  check(pid().isdigit() and port(7897) and route().startswith('utun') and len(proxy())==9,'initial state')
  P('original').write_text('\n'.join(proxy()))
  log('baseline',pid(),route(),proxy())
  launch('drill')
 elif mode=='start':
  check(P('drill-result').read_text()=='-9' and P('drill-restored').exists() and ready(),'drill')
  launch('backup')
  for _ in range(40):
   if P('backup-ready').exists():break
   time.sleep(.25)
  check(P('backup-ready').exists(),'backup readiness')
  launch('real')
 elif mode in ('drill','real'):guard(mode)
 elif mode=='worker':
  check(P('real-armed').exists() and P('backup-ready').exists() and not P('real-restored').exists(),'not armed')
  if P('network-test').exists():
   import network;network.network()
  else:worker()
 elif mode=='backup':backup()
