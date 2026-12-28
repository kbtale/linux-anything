#include <ft2build.h>
#include FT_FREETYPE_H
#include <stdio.h>
#include <stdlib.h>
int main(int argc,char **argv){
    FT_Library lib;
    FT_Face face;
    if(FT_Init_FreeType(&lib))return 2;
    if(FT_New_Face(lib,"/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",0,&face))return 3;
    FT_UInt glyph=FT_Get_Char_Index(face,0x1f600);
    if(!glyph && atoi(argv[2])){
        FT_Done_Face(face);
        if(FT_New_Face(lib,"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",0,&face))return 4;
        glyph=FT_Get_Char_Index(face,0x1f600);
    }
    if(FT_Set_Pixel_Sizes(face,0,18))return 5;
    if(FT_Load_Glyph(face,glyph,FT_LOAD_RENDER))return 6;
    printf("%d\n",glyph!=0 && face->glyph->advance.x>0 && face->glyph->bitmap.rows>0);
    FT_Done_Face(face);
    FT_Done_FreeType(lib);
}
