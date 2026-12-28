#include <fcntl.h>
#include <unistd.h>
static int resource=-1;
extern "C" int acquire(){return resource=open("/dev/null",O_RDONLY);}
extern "C" void release(){close(resource);resource=-1;}
extern "C" void call(void (*callback)(),int *count){
    struct Guard{
        int *counter;
        ~Guard(){++*counter;}
    } guard{count};
    callback();
}
