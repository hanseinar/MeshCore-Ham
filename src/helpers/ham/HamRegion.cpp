#include "HamRegion.h"
#include "HamCallsign.h"

// Only the NO profile exists so far. Other countries add a profile here,
// selected with -D HAM_REGION=<code>.

namespace mesh {
namespace ham {

static const HamRegion REGION_NO = {
  "NO",
  isValidNorwegian,
  0,                // periodic station ID off (spec 3.6)
};

const HamRegion& region() {
  return REGION_NO;
}

}
}
