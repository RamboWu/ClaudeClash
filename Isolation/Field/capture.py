"""One short capture. Root only executes fixed system commands, never a staged binary."""
import os,pathlib,secrets,subprocess as sp,sys,time,shlex
P=pathlib.Path
os.chdir(P(__file__).resolve().parent)
os.umask(0o077)
if sys.argv[1:]!=['--start']:sys.exit(64)
assert P('drill-restored').exists() and not P('real-started').exists()
token=secrets.token_hex(12)
base='/var/run/ccfield-'+token
stop='/private/tmp/ccfield-stop-'+token
dns='((udp dst port 53 or udp dst port 45873) and udp[20:4] = 0x07636370 and udp[24:4] = 0x726f6265) or ((tcp dst port 53 or tcp dst port 45873) and tcp[((tcp[12] & 0xf0) >> 2) + 14:4] = 0x07636370)'
stun='udp dst port 19302 and dst host 74.125.250.129'
control='tcp dst port 443 and (tcp[13] & 2 != 0)'
filters=[('lo0','local_dns',dns),('en1','physical_dns',dns),('en1','physical_stun',stun),('en1','https_syn_total',control)]
shell='set -eu\numask 022\n/bin/mkdir '+base+'\n'
monitor = """
use strict;
my ($path,$stop,@cmd)=@ARGV;
my $pid=fork();
die unless defined $pid;
if (!$pid) {
 $SIG{INT}="DEFAULT"; $SIG{TERM}="DEFAULT";
 exec @cmd or die;
}
$SIG{TERM}=$SIG{HUP}=$SIG{INT}=sub{kill 9,$pid;waitpid($pid,0);exit 1;};
for (1..180) {
 sleep 1;
 if (waitpid($pid,1)!=0){exit 2}
 if ($_==1){mkdir $path or last}
 last if -e $stop;
}
kill 2,$pid;
for (1..20){select undef,undef,undef,.1;exit 0 if waitpid($pid,1)!=0;}
kill 9,$pid;waitpid($pid,0);exit 3;
"""
for dev,label,expr in filters:
 cmd=['/usr/bin/perl','-e',monitor,base+'/'+label,stop,'/usr/sbin/tcpdump','-n','-p','-i',dev,'-l','-nn','-tt','-q',expr]
 shell+=shlex.join(cmd)+""" 2>&1 | /usr/bin/awk '/^[0-9]+[.][0-9]+ / {n++} /dropped by kernel/ {print "LABEL drops", $1} /listening on/ {started=1} END {if(started)print "LABEL", n+0;else print "LABEL unavailable"}' &\n""".replace("LABEL",label)
shell+='wait\n/bin/rmdir '+ ' '.join(base+'/'+x[1] for x in filters)+' '+base
script='do shell script "'+shell.replace('\\','\\\\').replace('"','\\"')+'" with prompt "ClaudeClash 临时统计 en1 和 lo0 测试 DNS、STUN 与 HTTPS SYN 总数，不保存报文，上限 180 秒" with administrator privileges'
with open('capture.log','x') as out:
 proc=sp.Popen(['/usr/bin/osascript','-'],stdin=sp.PIPE,stdout=out,stderr=out,text=True)
 proc.stdin.write(script);proc.stdin.close()
 try:
  while proc.poll() is None and not P(base).exists():time.sleep(.25)
  for _ in range(32):
   if all(P(base,label).is_dir() for _,label,_ in filters):break
   time.sleep(.25)
  else:raise RuntimeError("not all capture filters active")
  if proc.poll()!=None:raise RuntimeError("capture not armed")
  print('All capture filters armed',flush=True)
  sp.run(['/usr/bin/python3','run.py','start'],check=True)
  for _ in range(176):
   if P('real-restored').exists():break
   time.sleep(1)
 finally:
  P(stop).touch(exist_ok=False)
  try:proc.wait(timeout=20)
  finally:P(stop).unlink(missing_ok=True)
print(P('capture.log').read_text(),flush=True)

lines=P('capture.log').read_text().splitlines()
counts={x.rsplit(' ',1)[0]:int(x.rsplit(' ',1)[1]) for x in lines if x.rsplit(' ',1)[-1].isdigit()}
if any(counts.get(label+' drops') != 0 for _,label,_ in filters) or not counts.get('https_syn_total') or not counts.get('local_dns'):
 raise RuntimeError('capture inconclusive')
if counts.get('physical_dns') != 0 or counts.get('physical_stun') != 0:
 raise RuntimeError('capture detected a leak or missing measurement')
print('capture checks PASS')
