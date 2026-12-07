#pragma once

/*
 * Region profile for MeshCore amateur radio mode (spec chapter 0).
 * The protocol (VER_4) is the same in every country. Everything that differs
 * between countries lives in one profile, selected at build time with
 * -D HAM_REGION=<code>. Frequency and power fields are added in later steps.
 */

#include <stdint.h>

namespace mesh {
namespace ham {

struct HamRegion {
  const char* code;              // e.g. "NO"
  /** syntax check of the node's OWN callsign (base callsign, no SSID) */
  bool (*isValidOwnCallsign)(const char* call);
  uint16_t id_interval_mins;     // periodic station ID, 0 = off
};

/** the profile selected by HAM_REGION */
const HamRegion& region();

}
}
