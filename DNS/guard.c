#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <signal.h>
static int answer(unsigned char *b,int n){
 if(n<17 || (b[2]&0xf8) || b[4] || b[5]!=1 || b[6] || b[7] || b[8] || b[9])return 0;
 char host[256];int p=12,l=0;
 while(p<n && b[p]){
  int sz=b[p++];if(sz>63||p+sz>n||l+sz+1>255)return 0;
  if(l)host[l++]='.';
  while(sz--){int x=b[p++];if(x==0||x=='.')return 0;host[l++]=x;}
 }
 if(p+5>n||b[p+3]!=0||b[p+4]!=1)return 0;
 host[l]=0;
 const char *domains[]={"claude.ai","claude.com","anthropic.com","claudeusercontent.com",NULL};
 int denied=0;
 for(int i=0;domains[i];i++){
  int off=l-(int)strlen(domains[i]);
  if(off>=0&&(!off||host[off-1]=='.')&&!strcasecmp(host+off,domains[i]))denied=1;
 }
 b[2]=0x80|(b[2]&1);b[3]=denied?0x83:0x85;memset(b+6,0,6);
 return p+5;
}
#ifdef UNIT
#include <assert.h>
int main(void){
 char *names[]={"claude.ai","x.claude.com","a.b.Anthropic.com","claudeusercontent.com","notclaude.ai","claude.ai.example","example.org"};
 for(int i=0;i<7;i++)for(int type=1;type<=65;type+=type==1?27:37){
  unsigned char b[512]={0,1,1,0,0,1};int n=12;char h[256];strcpy(h,names[i]);
  for(char *t=strtok(h,".");t;t=strtok(NULL,".")){b[n++]=strlen(t);memcpy(b+n,t,strlen(t));n+=strlen(t);}
  n++;b[n+1]=type;b[n+3]=1;n+=4;
  for(int m=0;m<n;m++)assert(!answer(b,m));
  assert(answer(b,n)==n);assert(b[3]==(i<4?0x83:0x85));
 }
 puts("21 offline DNS cases passed; truncated inputs rejected");
}
#else
static int readn(int f,unsigned char *b,int n){
 while(n>0){ssize_t r=read(f,b,n);if(r<=0)return 0;n-=r;b+=r;}return 1;
}
int main(void){
 signal(SIGPIPE,SIG_IGN);
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(45873),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
 struct pollfd p[2]={{-1,POLLIN,0},{-1,POLLIN,0}};
 for(int i=0;i<2;i++){
  p[i].fd=socket(AF_INET,i?SOCK_STREAM:SOCK_DGRAM,0);
  if(p[i].fd<0||bind(p[i].fd,(void*)&a,sizeof(a))<0)return 1;
 }
 if(listen(p[1].fd,16))return 2;
 for(;;){
  if(poll(p,2,-1)<0){if(errno==EINTR)continue;return 3;}
  unsigned char b[4098];struct sockaddr_in src;socklen_t sl=sizeof(src);
  if(p[0].revents&POLLIN){
   int n=recvfrom(p[0].fd,b,sizeof(b),0,(void*)&src,&sl);
   if(n>0&&(n=answer(b,n)))sendto(p[0].fd,b,n,0,(void*)&src,sl);
  }
  if(p[1].revents&POLLIN){
   int f=accept(p[1].fd,NULL,NULL);if(f<0)continue;
   struct timeval tv={0,150000};setsockopt(f,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
   if(readn(f,b,2)){int n=b[0]*256+b[1];if(n<=4096&&readn(f,b+2,n)&&(n=answer(b+2,n))){b[0]=n>>8;b[1]=n;write(f,b,n+2);}}
   close(f);
  }
 }
}
#endif
