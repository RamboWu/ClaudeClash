import tempfile,http.server,subprocess as sp,json,ipaddress,hashlib,os,sys
if sys.argv[1:] not in (['--live'],['--restricted']): sys.exit(64)
data=[]
class Test(http.server.BaseHTTPRequestHandler):
 def log_message(self,*args): pass
 def do_GET(self):
  self.send_response(200)
  self.send_header('Content-Type','text/html')
  self.end_headers()
  self.wfile.write(b"""<script>
let pc=new RTCPeerConnection({iceServers:[{urls:'stun:74.125.250.129:19302'}]});
let a=[],done=false;
function finish(){if(done)return;done=true;pc.close();fetch('/status',{method:'POST',body:JSON.stringify(a)})}
pc.onicecandidate=e=>{if(!e.candidate)return finish();let c=e.candidate;a.push([c.type,c.protocol,c.address])}
pc.createDataChannel("probe");pc.createOffer().then(o=>pc.setLocalDescription(o));setTimeout(finish,5000)
</script>""")
 def do_POST(self):
  if self.path=='/status':data.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
  self.send_response(204);self.end_headers()
with http.server.HTTPServer(('127.0.0.1',0),Test) as srv:
 srv.timeout=1
 for restricted in ([True] if sys.argv[1]=="--restricted" else [False,True]):
  data.clear()
  with tempfile.TemporaryDirectory() as d:
   opts=[]
   if restricted:
    opts=['--force-webrtc-ip-handling-policy=disable_non_proxied_udp']
    os.mkdir(d+'/Default')
    with open(d+'/Default/Preferences','w') as f:json.dump({'webrtc':{'ip_handling_policy':'disable_non_proxied_udp'}},f)
   p=sp.Popen(['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome','--headless=new','--no-first-run','--no-default-browser-check','--disable-background-networking','--disable-sync','--disable-extensions','--user-data-dir='+d,*opts,'http://127.0.0.1:%d/'%srv.server_port],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
   try:
    for i in range(14):
     srv.handle_request()
     if data: break
    print('restricted' if restricted else 'control', 'no report' if not data else len(data[0]))
    if restricted and (not data or data[0]):raise RuntimeError("WebRTC missing or unexpected candidates")
    for kind,proto,addr in (data[0] if data else []):
     try:
      ip=ipaddress.ip_address(addr)
      print(kind,proto,ip.version,ip.is_global,hashlib.sha256(addr.encode()).hexdigest()[:8])
     except ValueError: print(kind,proto,'masked')
   finally:
    p.terminate();p.wait(timeout=5)
