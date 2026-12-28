#include <napi.h>
#include "../../native/location.h"

Napi::Value ReadDirectory(const Napi::CallbackInfo& info) {
    return Napi::String::New(info.Env(), CurrentLocation());
}

Napi::Object Initialize(Napi::Env env, Napi::Object exports) {
    exports.Set("currentDirectory", Napi::Function::New(env, ReadDirectory));
    return exports;
}

NODE_API_MODULE(desktop, Initialize);
