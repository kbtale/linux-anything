static int save_wave(const char *path,const int16_t *pcm,uint32_t frames) {
    FILE *f=fopen(path,"wb");
    if (!f) return 0;
    uint32_t bytes=frames*2, total=bytes+36;
    fwrite("RIFF",1,4,f);
    fwrite(&total,4,1,f);
    fwrite("WAVEfmt \x10\0\0\0\1\0\1\0\x80\xbb\0\0\0\x77\1\0\2\0\x10\0data",1,32,f);
    fwrite(&bytes,4,1,f);
    int ok=fwrite(pcm,2,frames,f)==frames;
    return fclose(f)==0 && ok;
}

static int save_plugin(const char *path) {
    FILE *f=fopen("plugin.path","wb");
    if (!f) return 0;
    fputs(path,f);
    return fclose(f)==0;
}

static int save_bitmap(const unsigned char *raw) {
    FILE *f=fopen("text.gray","wb");
    if (!f) return 0;
    for (int y=0;y<20;y++) for (int x=0;x<128;x++) {
        unsigned sum=0;
        for (int j=0;j<16;j++) for (int i=0;i<16;i++) sum+=raw[(16*y+j)*2048+16*x+i];
        fputc((sum+128)/256,f);
    }
    return fclose(f)==0;
}
