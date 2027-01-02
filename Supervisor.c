// No network access, persistence, credentials, or config parsing here. The child
// inherits stdin directly. Wait for either endpoint of this process tree to exit.
#include <sys/event.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern char **environ;
static int watch(int q, uintptr_t id, short type, unsigned int flags) {
  struct kevent ev;
  EV_SET(&ev,id,type,EV_ADD|EV_ENABLE,flags,0,NULL);
  return kevent(q,&ev,1,NULL,0,NULL);
}
static int reap(pid_t pid, int stop) {
  int status=0;
  if (stop) {
    kill(pid,SIGTERM);
    for(int i=0;i<40;i++){
      pid_t r=waitpid(pid,&status,WNOHANG);
      if(r==pid)return 0;
      if(r<0 && errno!=EINTR)return 71;
      usleep(25000);
    }
    kill(pid,SIGKILL);
  }
  while(waitpid(pid,&status,0)<0)if(errno!=EINTR)return 71;
  return stop ? 0 : (WIFEXITED(status)?WEXITSTATUS(status):1);
}
int main(int argc,char **argv){
  pid_t owner=getppid(), child=0;
  if(argc!=4 || owner<=1 || atoi(argv[1])!=owner)return 64;
  if(getenv("CC_TUN_FD")){
    if(dup2(STDERR_FILENO,70)!=70)return 75;
    int empty=open("/dev/null",O_WRONLY);
    if(empty<0 || dup2(empty,STDERR_FILENO)<0)return 75;
    close(empty);
  }
  int q=kqueue();
  if(q<0 || fcntl(q,F_SETFD,FD_CLOEXEC)<0)return 65;
  int sigs[]={SIGTERM,SIGINT,SIGHUP};
  for(int i=0;i<3;i++){
    signal(sigs[i],SIG_IGN);
    if(watch(q,sigs[i],EVFILT_SIGNAL,0)<0)return 66;
  }
  if(watch(q,owner,EVFILT_PROC,NOTE_EXIT)<0 || getppid()!=owner)return 67;
  posix_spawnattr_t attr;
  sigset_t reset;
  sigemptyset(&reset);
  for(int i=0;i<3;i++)sigaddset(&reset,sigs[i]);
  sigaddset(&reset,SIGPIPE);
  if(posix_spawnattr_init(&attr) || posix_spawnattr_setsigdefault(&attr,&reset)
     || posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETSIGDEF))return 68;
#ifdef CC_TEST
  char *args[]={argv[2],argv[3],NULL};
#else
  // An inherited directory lock prevents a second launch after supervisor loss.
  int lease=open(argv[3],O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
  if(lease<0 || flock(lease,LOCK_EX|LOCK_NB)<0)return 72;
  char *args[]={argv[2],"-d",argv[3],"-f","/dev/stdin",NULL};
#endif
  int err=posix_spawn(&child,args[0],NULL,&attr,args,environ);
  posix_spawnattr_destroy(&attr);
  if(err)return 69;
  close(STDIN_FILENO);
  if(watch(q,child,EVFILT_PROC,NOTE_EXIT)<0 || getppid()!=owner)return reap(child,1);
  struct kevent ev;
  for(;;){
    int n=kevent(q,NULL,0,&ev,1,NULL);
    if(n<0 && errno==EINTR)continue;
    if(n!=1 || (ev.flags&EV_ERROR))return reap(child,1);
    if(ev.filter==EVFILT_PROC && ev.ident==(uintptr_t)child){
      (void)reap(child,0);
      return 74;
    }
    int result=reap(child,1);
    if(result!=0)return result;
    // Only an explicit stop with a confirmed waitpid permits a mode transition.
    if(ev.filter==EVFILT_SIGNAL && ev.ident==SIGTERM)return 73;
    return 0;
  }
}
