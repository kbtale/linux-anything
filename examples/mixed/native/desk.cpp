#include "location.h"

extern "C" int read_location() {
    return CurrentLocation().empty() ? 0 : 1;
}
