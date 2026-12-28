#include <stdint.h>

#ifdef _WIN32
#define LA_EXPORT __declspec(dllexport)
#else
#define LA_EXPORT __attribute__((visibility("default")))
#endif

typedef struct ClapEntry {
    uint32_t major;
    uint32_t minor;
    uint32_t revision;
    const char *id;
} ClapEntry;

LA_EXPORT const ClapEntry clap_entry = {1, 2, 0, "local.linux-anything.gain"};

LA_EXPORT int la_plugin_process(int16_t *samples, uint32_t frames) {
    if (!samples || frames == 0) {
        return -1;
    }
#ifdef BYPASS_PLUGIN
    return 1;
#else
    for (uint32_t i = 0; i < frames; i++) {
        samples[i] = (int16_t)(samples[i] / 2);
    }
    return 0;
#endif
}
