"""No sockets: use a local sleep process as a stand-in for the proxy core."""
import os,subprocess as sp,time,tempfile,pathlib,signal,sys
def alive(pid):
 return bool(sp.run(['/bin/ps','-p',str(pid),'-o','stat='],stdout=sp.PIPE).stdout.strip().strip(b'Z'))
def await_exit(pid):
 for i in range(100):
  if not alive(pid):return
  time.sleep(.025)
 raise AssertionError('orphaned child')
if len(sys.argv)>1:
 p=sp.Popen([sys.argv[1],str(os.getpid()),'/bin/sleep','15'])
 print(p.pid,flush=True)
 time.sleep(15)
 sys.exit()
with tempfile.TemporaryDirectory() as d:
 exe=d+'/supervisor'
 sp.run(['clang','-DCC_TEST','-Wall','-Werror','Supervisor.c','-o',exe],check=True)
 assert sp.run([exe,'0','/bin/sleep','1']).returncode==64
 assert sp.run([exe,str(os.getpid()),'/bin/false','1']).returncode!=0
 for action in ['stop','parent_crash','child_crash']:
  owner=sp.Popen([sys.executable,__file__,exe],stdout=sp.PIPE)
  try:
   sup=int(owner.stdout.readline())
   for _ in range(100):
    r=sp.run(['/usr/bin/pgrep','-P',str(sup),'-x','sleep'],stdout=sp.PIPE)
    if r.returncode==0:break
    time.sleep(.02)
   assert r.returncode==0
   child=int(r.stdout)
   if action=='stop':os.kill(sup,signal.SIGTERM)
   if action=='parent_crash':owner.kill();owner.wait()
   if action=='child_crash':os.kill(child,signal.SIGKILL)
   await_exit(child)
   await_exit(sup)
   print(action,'PASS')
  finally:
   if owner.poll() is None:owner.terminate();owner.wait()
