#include <cerrno>
#include <cfenv>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <pthread.h>
#include <stdexcept>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

void require(bool ok) {
    if (!ok) throw std::runtime_error("native precondition failed");
}

void *load(const char *path, int flags=RTLD_LOCAL) {
    void *handle=dlopen(path,RTLD_NOW|flags);
    if (!handle) throw std::runtime_error(dlerror());
    return handle;
}

void interrupt(int) {}

void unwinding(bool fix) {
    auto module=load("./boundary.so");
    auto call=reinterpret_cast<void(*)(void(*)(),int*)>(dlsym(module,"call"));
    require(call!=nullptr);
    static int shared_value=17;
    static thread_local int local_value=17;
    int cleanups=0;
    std::thread worker([&]{
        (fix?local_value:shared_value)=31;
        try {
            call([]{throw std::runtime_error("callback");},&cleanups);
        } catch(const std::runtime_error &failure) {
            require(std::strcmp(failure.what(),"callback")==0);
        }
    });
    worker.join();
    std::cout << ((fix?local_value:shared_value)==17) << cleanups;
    dlclose(module);
}

int main(int argc,char**argv) {
    require(argc==3);
    int id=std::atoi(argv[1]);
    bool fix=std::atoi(argv[2]);
    switch(id) {
        case 1: {
            struct __attribute__((packed)) Native { long value; wchar_t ch; };
            struct __attribute__((packed)) Wire { int32_t value; char16_t ch; };
            std::cout << (fix?sizeof(Wire):sizeof(Native));
            break;
        }
        case 2: {
            auto first=load("./first.so",RTLD_GLOBAL);
            auto second=load("./second.so",RTLD_GLOBAL);
            auto value=reinterpret_cast<int(*)()>(dlsym(fix?second:RTLD_DEFAULT,"value"));
            require(value!=nullptr);
            std::cout << value();
            dlclose(second);
            dlclose(first);
            break;
        }
        case 3: {
            auto handle=load("./lifecycle.so");
            auto acquire=reinterpret_cast<int(*)()>(dlsym(handle,"acquire"));
            auto release=reinterpret_cast<void(*)()>(dlsym(handle,"release"));
            require(acquire && release);
            int fd=acquire();
            require(fd>=0);
            if(fix)release();
            require(dlclose(handle)==0);
            std::cout << (fcntl(fd,F_GETFD)!=-1);
            if(!fix)close(fd);
            break;
        }
        case 4: {
            size_t size=sysconf(_SC_PAGESIZE);
            auto data=static_cast<unsigned char*>(mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_ANONYMOUS|MAP_PRIVATE,-1,0));
            require(data!=MAP_FAILED);
            data[0]=73;
            require(!mprotect(data,size,PROT_NONE));
            if(fix)require(!madvise(data,size,MADV_DONTNEED));
            require(!mprotect(data,size,PROT_READ));
            std::cout << int(data[0]);
            munmap(data,size);
            break;
        }
        case 5: {
            int stop=eventfd(0,EFD_CLOEXEC);
            int resource=open("/dev/null",O_RDONLY);
            require(stop>=0 && resource>=0);
            std::thread owner([&]{
                eventfd_t event;
                require(!eventfd_read(stop,&event));
                if(fix)require(!close(resource));
            });
            require(!eventfd_write(stop,1));
            owner.join();
            std::cout << (fcntl(resource,F_GETFD)==-1 && errno==EBADF);
            close(stop);
            if(!fix)close(resource);
            break;
        }
        case 6: {
            pollfd events[2]={{eventfd(1,0),POLLIN,0},{eventfd(0,0),POLLIN,0}};
            int pending[2];
            require(!pipe2(pending,O_NONBLOCK));
            require(poll(events,2,500)==1 && events[0].revents==POLLIN);
            eventfd_t signal;
            require(!eventfd_read(events[0].fd,&signal));
            char item;
            bool ready=read(pending[0],&item,1)==1;
            if(fix && !ready){
                require(errno==EAGAIN);
                require(!eventfd_write(events[1].fd,1));
                require(poll(events,2,500)==1);
            }
            std::cout << (events[1].revents==POLLIN?"cancelled":ready?"data":"premature");
            close(pending[0]);
            close(pending[1]);
            break;
        }
        case 9: {
            require(!fesetround(FE_DOWNWARD));
            std::thread worker([&]{
                if(fix)require(!fesetround(FE_TONEAREST));
                volatile double number=1.75;
                std::cout << std::nearbyint(number);
            });
            worker.join();
            break;
        }
        case 15: {
            struct sigaction action{};
            action.sa_handler=interrupt;
            sigemptyset(&action.sa_mask);
            require(!sigaction(SIGALRM,&action,nullptr));
            int fds[2];
            require(!pipe(fds));
            pid_t child=fork();
            require(child>=0);
            if(!child){
                usleep(180000);
                _exit(write(fds[1],"x",1)==1?0:1);
            }
            char ch=0;
            ualarm(30000,0);
            ssize_t n=read(fds[0],&ch,1);
            require(n<0 && errno==EINTR);
            if(fix)n=read(fds[0],&ch,1);
            int status;
            require(waitpid(child,&status,0)==child && !status);
            std::cout << (n==1 && ch=='x'?"data":"EINTR");
            break;
        }
        case 18: {
            int missing=open("absent",O_RDONLY);
            int saved=errno;
            require(missing==-1 && saved==ENOENT);
            close(-1);
            int code=fix?saved:errno;
            std::cout << (code==ENOENT?"ENOENT":code==EBADF?"EBADF":"unexpected");
            break;
        }
        case 29: unwinding(fix);break;
        default:return 2;
    }
}
