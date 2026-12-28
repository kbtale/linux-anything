#include <pipewire/pipewire.h>
#include <spa/param/audio/format-utils.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct pw_main_loop *loop;
static struct pw_stream *stream;
static unsigned int requested,frames,cycles;
static int dynamic;
static struct spa_io_position *position;
static void io(void *user,uint32_t id,void *area,uint32_t size){
    if(id==SPA_IO_Position)position=area;
}
static void process(void *user){
    struct pw_buffer *buffer=pw_stream_dequeue_buffer(stream);
    if(!buffer)return;
    struct spa_data *data=&buffer->buffer->datas[0];
    requested=position?position->clock.duration:buffer->requested;
    frames=dynamic?requested:64;
    if(!data->data||!requested||frames>data->maxsize/sizeof(float))exit(3);
    memset(data->data,0,frames*sizeof(float));
    data->chunk->offset=0;
    data->chunk->stride=sizeof(float);
    data->chunk->size=frames*sizeof(float);
    pw_stream_queue_buffer(stream,buffer);
    if(++cycles>=64)pw_main_loop_quit(loop);
}
int main(int argc,char **argv){
    dynamic=atoi(argv[2]);
    pw_init(NULL,NULL);
    loop=pw_main_loop_new(NULL);
    const struct pw_stream_events events={.version=PW_VERSION_STREAM_EVENTS,.process=process,.io_changed=io};
    stream=pw_stream_new_simple(pw_main_loop_get_loop(loop),"trap-audio",
        pw_properties_new(PW_KEY_MEDIA_TYPE,"Audio",PW_KEY_MEDIA_CATEGORY,"Playback",PW_KEY_TARGET_OBJECT,"trap_sink",NULL),&events,NULL);
    unsigned char buffer[1024];
    struct spa_pod_builder b=SPA_POD_BUILDER_INIT(buffer,sizeof(buffer));
    const struct spa_pod *params[]={spa_format_audio_raw_build(&b,SPA_PARAM_EnumFormat,&(struct spa_audio_info_raw){
        .format=SPA_AUDIO_FORMAT_F32,.rate=48000,.channels=1,.position={SPA_AUDIO_CHANNEL_MONO}})};
    if(pw_stream_connect(stream,PW_DIRECTION_OUTPUT,PW_ID_ANY,PW_STREAM_FLAG_AUTOCONNECT|PW_STREAM_FLAG_MAP_BUFFERS,params,1)<0)return 2;
    pw_main_loop_run(loop);
    pw_stream_destroy(stream);
    pw_main_loop_destroy(loop);
    pw_deinit();
    printf("%u %u\n",requested,frames);
}
