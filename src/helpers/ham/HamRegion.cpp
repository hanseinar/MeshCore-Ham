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
  433600000,        // segment 433.600-434.000 MHz, max 200 kHz (forskrift § 5 and § 5a)
  434000000,
  200000,
  5000,             // TCXO +-10 ppm at 433 MHz = +-4.3 kHz (spec 6.1)
};

const HamRegion& region() {
  return REGION_NO;
}

}
}
