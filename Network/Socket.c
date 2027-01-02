#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if_utun.h>
#include <sys/un.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
int cc_link(const char *path,int server) {
 struct sockaddr_un a={.sun_len=sizeof(a),.sun_family=AF_UNIX};
 if(strlcpy(a.sun_path,path,sizeof(a.sun_path))>=sizeof(a.sun_path))return -1;
 int s=socket(AF_UNIX,SOCK_STREAM,0);
 if(s<0)return -1;
 if(fcntl(s,F_SETFD,FD_CLOEXEC)<0 || (server ? (bind(s,(void*)&a,sizeof(a)) || listen(s,1)) : connect(s,(void*)&a,sizeof(a)))){close(s);return -1;}
 return s;
}
int cc_peer(int s,int uid,int pid){
 uid_t u;gid_t g;pid_t p;socklen_t n=sizeof(p);
 return getpeereid(s,&u,&g)==0 && u==uid && (!pid || (!getsockopt(s,SOL_LOCAL,LOCAL_PEERPID,&p,&n) && p==pid));
}
int cc_tun(char *name){
 int s=socket(PF_SYSTEM,SOCK_DGRAM,SYSPROTO_CONTROL);
 struct ctl_info i={0};strcpy(i.ctl_name,UTUN_CONTROL_NAME);
 if(s<0 || ioctl(s,CTLIOCGINFO,&i))return -1;
 struct sockaddr_ctl a={sizeof(a),AF_SYSTEM,AF_SYS_CONTROL,i.ctl_id,0};
 socklen_t n=32;
 if(connect(s,(void*)&a,sizeof(a)) || getsockopt(s,SYSPROTO_CONTROL,UTUN_OPT_IFNAME,name,&n))return -1;
 fcntl(s,F_SETFD,FD_CLOEXEC);return s;
}
int cc_pass(int s,int fd){
 char b='T',c[CMSG_SPACE(sizeof(int))]={0};
 struct iovec v={&b,1};struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=c,.msg_controllen=sizeof(c)};
 struct cmsghdr *h=CMSG_FIRSTHDR(&m);
 if(fd>=0){
  h->cmsg_len=CMSG_LEN(sizeof(int));h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;
  memcpy(CMSG_DATA(h),&fd,sizeof(fd));return sendmsg(s,&m,0)==1?0:-1;
 }
 if(recvmsg(s,&m,0)!=1 || b!='T' || !(h=CMSG_FIRSTHDR(&m)) || h->cmsg_level!=SOL_SOCKET || h->cmsg_type!=SCM_RIGHTS || h->cmsg_len!=CMSG_LEN(sizeof(int)))return -1;
 memcpy(&fd,CMSG_DATA(h),sizeof(fd));fcntl(fd,F_SETFD,FD_CLOEXEC);return fd;
}
