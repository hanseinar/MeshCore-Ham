#pragma once

/*
 * Region profile for MeshCore amateur radio mode (spec chapter 0).
 * The protocol (VER_4) is the same in every country. Everything that differs
 * between countries lives in one profile, selected at build time with
 * -D HAM_REGION=<code>. Power fields are added in a later step.
 */

#include <stdint.h>

namespace mesh {
namespace ham {

struct HamRegion {
  const char* code;              // e.g. "NO"
  /** syntax check of the node's OWN callsign (base callsign, no SSID) */
  bool (*isValidOwnCallsign)(const char* call);
  uint16_t id_interval_mins;     // periodic station ID, 0 = off

  // frequency lock (spec 6.1): the WHOLE signal, f +- BW/2 +- margin, must be inside the segment
  uint32_t seg_low_hz;           // NO: 433 600 000
  uint32_t seg_high_hz;          // NO: 434 000 000
  uint32_t max_bw_hz;            // NO: 200 000
  uint32_t margin_hz;            // frequency error margin, NO: 5 000
};

/** the profile selected by HAM_REGION */
const HamRegion& region();

}
}
