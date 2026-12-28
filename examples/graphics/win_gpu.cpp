#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#undef GetGlyphIndices
#include <dwrite.h>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "artifacts.h"

static HRESULT create_device(ID3D11Device **dev, ID3D11DeviceContext **ctx) {
    D3D_FEATURE_LEVEL level;
    HRESULT hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, dev, &level, ctx);
    if (FAILED(hr)) {
        hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, dev, &level, ctx);
    }
    return hr;
}

static int cmd_render(const char *out_path) {
    ID3D11Device *dev = nullptr;
    ID3D11DeviceContext *ctx = nullptr;
    if (FAILED(create_device(&dev, &ctx))) return 2;

    const char *vs_src =
        "float4 main(uint vid : SV_VertexID) : SV_Position {\n"
        "  float2 p = float2((vid == 1) ? 3.0 : -1.0, (vid == 2) ? 3.0 : -1.0);\n"
        "  return float4(p, 0.0, 1.0);\n"
        "}\n";
    const char *ps_src =
        "float4 main(float4 pos : SV_Position) : SV_Target {\n"
        "  float u = clamp(pos.x / 64.0, 0.0, 1.0);\n"
        "  float v = clamp(pos.y / 64.0, 0.0, 1.0);\n"
        "  if (v < 0.5) return float4((32.0 + u * 96.0) / 255.0, 128.0 / 255.0, 224.0 / 255.0, 1.0);\n"
        "  return float4(224.0 / 255.0, (96.0 + u * 64.0) / 255.0, 48.0 / 255.0, 1.0);\n"
        "}\n";

    ID3DBlob *vsb = nullptr, *psb = nullptr, *err = nullptr;
    if (FAILED(D3DCompile(vs_src, std::strlen(vs_src), "vs", nullptr, nullptr, "main", "vs_5_0", 0, 0, &vsb, &err))) return 3;
    if (FAILED(D3DCompile(ps_src, std::strlen(ps_src), "ps", nullptr, nullptr, "main", "ps_5_0", 0, 0, &psb, &err))) return 4;

    ID3D11VertexShader *vs = nullptr;
    ID3D11PixelShader *ps = nullptr;
    if (FAILED(dev->CreateVertexShader(vsb->GetBufferPointer(), vsb->GetBufferSize(), nullptr, &vs))) return 5;
    if (FAILED(dev->CreatePixelShader(psb->GetBufferPointer(), psb->GetBufferSize(), nullptr, &ps))) return 6;

    D3D11_TEXTURE2D_DESC td = {};
    td.Width = 64;
    td.Height = 64;
    td.MipLevels = 1;
    td.ArraySize = 1;
    td.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage = D3D11_USAGE_DEFAULT;
    td.BindFlags = D3D11_BIND_RENDER_TARGET;

    ID3D11Texture2D *rt = nullptr;
    ID3D11RenderTargetView *rtv = nullptr;
    if (FAILED(dev->CreateTexture2D(&td, nullptr, &rt))) return 7;
    if (FAILED(dev->CreateRenderTargetView(rt, nullptr, &rtv))) return 8;

    td.Usage = D3D11_USAGE_STAGING;
    td.BindFlags = 0;
    td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Texture2D *staging = nullptr;
    if (FAILED(dev->CreateTexture2D(&td, nullptr, &staging))) return 9;

    D3D11_RASTERIZER_DESC rsd = {};
    rsd.FillMode = D3D11_FILL_SOLID;
    rsd.CullMode = D3D11_CULL_NONE;
    ID3D11RasterizerState *rs = nullptr;
    if (FAILED(dev->CreateRasterizerState(&rsd, &rs))) return 12;
    ctx->RSSetState(rs);

    D3D11_VIEWPORT vp = {0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f};
    ctx->RSSetViewports(1, &vp);
    ctx->OMSetRenderTargets(1, &rtv, nullptr);
    ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
    ctx->VSSetShader(vs, nullptr, 0);
    ctx->PSSetShader(ps, nullptr, 0);
    ctx->Draw(3, 0);
    ctx->CopyResource(staging, rt);
    rs->Release();

    D3D11_MAPPED_SUBRESOURCE mapped = {};
    if (FAILED(ctx->Map(staging, 0, D3D11_MAP_READ, 0, &mapped))) return 10;
    std::vector<uint8_t> rgba(64 * 64 * 4);
    for (int y = 0; y < 64; y++) {
        std::memcpy(rgba.data() + y * 64 * 4, static_cast<const uint8_t *>(mapped.pData) + y * mapped.RowPitch, 64 * 4);
    }
    ctx->Unmap(staging, 0);

    FILE *fp = std::fopen(out_path, "wb");
    if (!fp) return 11;
    std::fwrite(rgba.data(), 1, rgba.size(), fp);
    std::fclose(fp);

    staging->Release();
    rtv->Release();
    rt->Release();
    ps->Release();
    vs->Release();
    psb->Release();
    vsb->Release();
    ctx->Release();
    dev->Release();
    return 0;
}

static int cmd_compute(const char *out_path) {
    ID3D11Device *dev = nullptr;
    ID3D11DeviceContext *ctx = nullptr;
    if (FAILED(create_device(&dev, &ctx))) return 2;

    const char *cs_src =
        "StructuredBuffer<float> inp : register(t0);\n"
        "RWStructuredBuffer<float> outp : register(u0);\n"
        "[numthreads(16,1,1)]\n"
        "void main(uint3 id : SV_DispatchThreadID) {\n"
        "  outp[id.x] = inp[id.x] * 2.5f + 1.0f;\n"
        "}\n";

    ID3DBlob *csb = nullptr, *err = nullptr;
    if (FAILED(D3DCompile(cs_src, std::strlen(cs_src), "cs", nullptr, nullptr, "main", "cs_5_0", 0, 0, &csb, &err))) return 3;
    ID3D11ComputeShader *cs = nullptr;
    if (FAILED(dev->CreateComputeShader(csb->GetBufferPointer(), csb->GetBufferSize(), nullptr, &cs))) return 4;

    float init[64];
    for (int i = 0; i < 64; i++) init[i] = static_cast<float>(i) * 0.25f;

    D3D11_BUFFER_DESC bd = {};
    bd.ByteWidth = sizeof(init);
    bd.Usage = D3D11_USAGE_DEFAULT;
    bd.BindFlags = D3D11_BIND_SHADER_RESOURCE;
    bd.MiscFlags = D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
    bd.StructureByteStride = sizeof(float);
    D3D11_SUBRESOURCE_DATA sd = {init, 0, 0};
    ID3D11Buffer *inbuf = nullptr;
    if (FAILED(dev->CreateBuffer(&bd, &sd, &inbuf))) return 5;

    bd.BindFlags = D3D11_BIND_UNORDERED_ACCESS;
    ID3D11Buffer *outbuf = nullptr;
    if (FAILED(dev->CreateBuffer(&bd, nullptr, &outbuf))) return 6;

    bd.Usage = D3D11_USAGE_STAGING;
    bd.BindFlags = 0;
    bd.MiscFlags = 0;
    bd.StructureByteStride = 0;
    bd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Buffer *staging = nullptr;
    if (FAILED(dev->CreateBuffer(&bd, nullptr, &staging))) return 7;

    ID3D11ShaderResourceView *srv = nullptr;
    ID3D11UnorderedAccessView *uav = nullptr;
    if (FAILED(dev->CreateShaderResourceView(inbuf, nullptr, &srv))) return 8;
    if (FAILED(dev->CreateUnorderedAccessView(outbuf, nullptr, &uav))) return 9;

    ctx->CSSetShader(cs, nullptr, 0);
    ctx->CSSetShaderResources(0, 1, &srv);
    ctx->CSSetUnorderedAccessViews(0, 1, &uav, nullptr);
    ctx->Dispatch(4, 1, 1);
    ctx->CopyResource(staging, outbuf);

    D3D11_MAPPED_SUBRESOURCE mapped = {};
    if (FAILED(ctx->Map(staging, 0, D3D11_MAP_READ, 0, &mapped))) return 10;
    FILE *fp = std::fopen(out_path, "wb");
    if (!fp) return 11;
    std::fwrite(mapped.pData, sizeof(float), 64, fp);
    std::fclose(fp);
    ctx->Unmap(staging, 0);

    uav->Release();
    srv->Release();
    staging->Release();
    outbuf->Release();
    inbuf->Release();
    cs->Release();
    csb->Release();
    ctx->Release();
    dev->Release();
    return 0;
}

static int cmd_typography(const char *out_path) {
    IDWriteFactory *factory = nullptr;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory), reinterpret_cast<IUnknown **>(&factory)))) return 2;
    wchar_t path[MAX_PATH];
    if (!GetModuleFileNameW(nullptr,path,MAX_PATH)) return 3;
    wchar_t *tail=wcsrchr(path,L'\\');
    if (!tail || wcscpy_s(tail+1,MAX_PATH-(tail-path)-1,L"DejaVuSans.ttf")) return 4;
    IDWriteFontFile *file=nullptr;
    if (FAILED(factory->CreateFontFileReference(path,nullptr,&file))) return 5;
    IDWriteFontFace *face=nullptr;
    if (FAILED(factory->CreateFontFace(DWRITE_FONT_FACE_TYPE_TRUETYPE,1,&file,0,DWRITE_FONT_SIMULATIONS_NONE,&face))) return 6;
    DWRITE_FONT_METRICS fm = {};
    face->GetMetrics(&fm);

    const char *sample = "Linux-0.15";
    UINT32 len = static_cast<UINT32>(std::strlen(sample));
    std::vector<UINT32> cps(len);
    std::vector<UINT16> gids(len);
    for (UINT32 i = 0; i < len; i++) cps[i] = static_cast<UINT32>(static_cast<unsigned char>(sample[i]));
    if (FAILED(face->GetGlyphIndices(cps.data(), len, gids.data()))) return 7;
    std::vector<DWRITE_GLYPH_METRICS> gm(len);
    if (FAILED(face->GetDesignGlyphMetrics(gids.data(), len, gm.data(), FALSE))) return 8;

    UINT32 missing = 0;
    std::vector<int> adv(len);
    for (UINT32 i = 0; i < len; i++) {
        if (gids[i] == 0) missing++;
        double norm = static_cast<double>(gm[i].advanceWidth) * 1000.0 / static_cast<double>(fm.designUnitsPerEm ? fm.designUnitsPerEm : 1000);
        adv[i] = static_cast<int>(std::lround(norm));
    }
    DWRITE_GLYPH_RUN run={};
    run.fontFace=face;
    run.fontEmSize=192.0f;
    run.glyphCount=len;
    run.glyphIndices=gids.data();
    std::vector<float> widths(len);
    for (UINT32 i=0;i<len;i++) widths[i]=192.0f*gm[i].advanceWidth/fm.designUnitsPerEm;
    run.glyphAdvances=widths.data();
    IDWriteGlyphRunAnalysis *analysis=nullptr;
    if (FAILED(factory->CreateGlyphRunAnalysis(&run,1,nullptr,DWRITE_RENDERING_MODE_ALIASED,DWRITE_MEASURING_MODE_NATURAL,32,224,&analysis))) return 10;
    RECT rect={0,0,2048,320};
    std::vector<unsigned char> bitmap(2048*320);
    if (FAILED(analysis->CreateAlphaTexture(DWRITE_TEXTURE_ALIASED_1x1,&rect,bitmap.data(),(UINT32)bitmap.size())) || !save_bitmap(bitmap.data())) return 11;
    analysis->Release();
    FILE *fp=std::fopen(out_path,"wb");
    if (!fp) return 9;
    std::fprintf(fp,"{\"requested_font\":\"DejaVu Sans\",\"font_file\":\"dist/DejaVuSans.ttf\",\"missing_glyphs\":%u,\"advances\":[",missing);
    for (UINT32 i = 0; i < len; i++) {
        if (i) std::fputc(',', fp);
        std::fprintf(fp, "%d", adv[i]);
    }
    std::fprintf(fp, "]}\n");
    std::fclose(fp);

    face->Release();
    file->Release();
    factory->Release();
    return 0;
}

typedef int (*plugin_fn)(int16_t *, uint32_t);

static int cmd_plugin(const char *dll_path, const char *out_path) {
    HMODULE mod = LoadLibraryA(dll_path);
    if (!mod) return 2;
    auto proc = reinterpret_cast<plugin_fn>(GetProcAddress(mod, "la_plugin_process"));
    if (!proc) { FreeLibrary(mod); return 3; }

    constexpr uint32_t FRAMES = 4800;
    std::vector<int16_t> pcm(FRAMES);
    constexpr double PI = 3.14159265358979323846;
    for (uint32_t i = 0; i < FRAMES; i++) {
        pcm[i] = static_cast<int16_t>(std::lround(std::sin(2.0 * PI * 440.0 * i / 48000.0) * 16000.0));
    }
    if (!save_wave("dry.wav",pcm.data(),FRAMES)) return 4;
    if (proc(pcm.data(),FRAMES)<0 || !save_wave(out_path,pcm.data(),FRAMES) || !save_plugin(dll_path)) return 5;
    FreeLibrary(mod);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && std::strcmp(argv[1], "render") == 0) return cmd_render(argv[2]);
    if (argc == 3 && std::strcmp(argv[1], "compute") == 0) return cmd_compute(argv[2]);
    if (argc == 3 && std::strcmp(argv[1], "typography") == 0) return cmd_typography(argv[2]);
    if (argc == 4 && std::strcmp(argv[1], "plugin") == 0) return cmd_plugin(argv[2], argv[3]);
    std::fprintf(stderr, "usage: win_gpu render|compute|typography <out> | plugin <dll> <out>\n");
    return 1;
}
