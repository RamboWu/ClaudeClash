import run as r
from run import sp,os,time,P,check,log,port,route,proxy,read,pid
def trace(proxyport=False,fixed=False,host='www.cloudflare.com/cdn-cgi/trace'):
 args=['/usr/bin/curl','-q','--max-time','6','-4','-sSf','-w','\n%{http_code} %{time_connect} %{time_appconnect}']
 args+=['--noproxy','','-x','http://127.0.0.1:17896'] if proxyport else ['--noproxy','*']
 if fixed:args+=['--resolve','www.cloudflare.com:443:104.16.123.96']
 res=sp.run(args+['https://'+host],timeout=9,capture_output=True)
 text=res.stdout.decode(errors='replace')
 meta=text.splitlines()[-1] if text else ''
 ip=next((r.hashlib.sha256(x.encode()).hexdigest()[:10] for x in text.splitlines() if x.startswith('ip=')),None)
 log(host,'proxy' if proxyport else 'fixed' if fixed else 'default',res.returncode,meta[:32],ip)
 return ip if 'trace' in host else meta[:3]
def network():
 check(r.ready() and not port(17896),'baseline')
 for f in ['armed','go','stop']:check(not P(f).exists(),'stale marker')
 client=sp.Popen(['./ClaudeClash.app/Contents/MacOS/ClaudeClash','--field-run','--network-test'])
 try:
  for _ in range(2700):
   if P('armed').exists() or client.poll()!=None:break
   time.sleep(.1)
  check(client.poll()==None and P('armed').exists(),'authorization')
  r.run('./quit',pid())
  for _ in range(50):
   if not pid() and not port(7897) and route().startswith('en') and not read('pgrep','-x','verge-mihomo'):break
   time.sleep(.2)
  else:raise RuntimeError('Verge still active')
  before=proxy();nic=route()
  log('before',before,nic)
  check(not any(x.endswith('Enable : 1') for x in before),'baseline changed')
  P('go').touch()
  for _ in range(90):
   if client.poll()!=None or (port(17896) and route().startswith('utun') and sum('Port : 17896' in x for x in proxy())==3):break
   time.sleep(.15)
  log('active',proxy(),route())
  check(port(17896) and route().startswith('utun') and sum('Port : 17896' in x for x in proxy())==3,'takeover')
  import concurrent.futures
  with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
   jobs=[pool.submit(trace,*args) for args in [(True,), (False,True),(False,), (True,False,'www.baidu.com'),(False,False,'www.baidu.com')]]
   time.sleep(1)
   log('interface stats',read('netstat','-ibn','-I',route()).splitlines()[1][:145])
   log('target route',next((x for x in read('/sbin/route','-n','get','104.16.123.96').splitlines() if 'interface' in x),'missing'))
   explicit,fixed,direct,domestic,domesticTun=[job.result() for job in jobs]
  log('TUN/explicit exits',direct,explicit)
  check(client.poll()==None,'client exited')
  log('domestic HTTP',domestic)
  client.kill();client.wait()
  for _ in range(50):
   if not port(17896) and route()==nic and proxy()==before:break
   time.sleep(.15)
  log('after forced exit',proxy(),route())
  check(not port(17896) and route()==nic and proxy()==before,'restore after crash')
  check(direct and direct==explicit==fixed and domestic==domesticTun=='200','traffic checks')
  log('PASS')
 finally:
  if client.poll()==None:
   P('stop').touch()
   try:client.wait(timeout=4)
   except sp.TimeoutExpired:client.kill();client.wait()
