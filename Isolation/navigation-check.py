"""Local HTTP fixture only. Ephemeral Chrome, all HTTP via local stub, never forwards."""
import tempfile, http.server, threading, subprocess as sp, urllib.parse
received=[];connects=[]
class Stub(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_CONNECT(self):connects.append(self.path.split(':')[0]);self.send_error(403)
    def do_GET(self):
        if self.path.endswith('/cc-check'): received.append(urllib.parse.urlsplit(self.path).hostname)
        self.send_response(200)
        self.send_header('Content-Type','text/html')
        self.end_headers()
        self.wfile.write(b'<html><body>CC_LOCAL_STUB</body></html>')
with http.server.ThreadingHTTPServer(('127.0.0.1',0),Stub) as httpd:
    threading.Thread(target=httpd.serve_forever,daemon=True).start()
    for hostname in ['control.invalid','ccprobe.claude.ai','ccprobe.claude.com','ccprobe.anthropic.com','ccprobe.claudeusercontent.com']:
        with tempfile.TemporaryDirectory() as d:
            result=sp.run(['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome','--headless=new','--disable-features=HttpsUpgrades','--disable-background-networking','--no-first-run','--disable-extensions','--disable-sync','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--proxy-server=http://127.0.0.1:%d'%httpd.server_port,'--user-data-dir='+d,'--dump-dom','http://'+hostname+'/cc-check'],capture_output=True,timeout=14)

            print(hostname, result.returncode,'local stub reached',hostname in received, 'CONNECT observed',hostname in connects, 'page bytes',len(result.stdout),flush=True)
            if result.returncode or (hostname in received) != (hostname=='control.invalid'):
                raise RuntimeError('unexpected navigation result')
    httpd.shutdown()
