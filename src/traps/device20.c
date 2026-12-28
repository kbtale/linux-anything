#include <wayland-client.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct wl_compositor *compositor;
static int global_capture;
static void announced(void *ctx,struct wl_registry *registry,uint32_t id,const char *name,uint32_t version){
    if(!strcmp(name,"wl_compositor"))compositor=wl_registry_bind(registry,id,&wl_compositor_interface,1);
    if(!strcmp(name,"zwlr_screencopy_manager_v1"))global_capture=1;
}
static void removed(void *ctx,struct wl_registry *registry,uint32_t name){}
int main(int argc,char **argv){
    struct wl_display *display=wl_display_connect(NULL);
    if(!display)return 2;
    struct wl_registry *registry=wl_display_get_registry(display);
    struct wl_registry_listener events={announced,removed};
    wl_registry_add_listener(registry,&events,NULL);
    if(wl_display_roundtrip(display)<0 || !compositor)return 3;
    if(atoi(argv[2])){
        struct wl_surface *surface=wl_compositor_create_surface(compositor);
        if(!surface)return 4;
        wl_surface_commit(surface);
        if(wl_display_roundtrip(display)<0 || wl_display_get_error(display))return 5;
        puts("surface");
        wl_surface_destroy(surface);
    }else puts(global_capture?"capture-advertised":"unavailable");
    wl_compositor_destroy(compositor);
    wl_registry_destroy(registry);
    wl_display_disconnect(display);
}
