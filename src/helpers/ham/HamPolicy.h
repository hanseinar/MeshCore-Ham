#pragma once

/*
 * Local rules for MeshCore amateur radio mode (spec chapter 5 and 6).
 * This step (M3): frequency and bandwidth lock (spec 6.1). TX lock, airtime
 * cap and event log follow in M8.
 */

#include <stdint.h>
#include <stddef.h>
#include "HamRegion.h"

namespace mesh {
namespace ham {

enum RadioCheck : uint8_t {
  RADIO_OK = 0,
  RADIO_BAD_FREQ,        // not a number, or the signal is not inside the segment
  RADIO_BAD_BW,          // not an SX126x LoRa bandwidth, or wider than the profile allows
};

/**
 * \brief  Half of the occupied LoRa bandwidth in Hz, rounded UP, for a bandwidth given
 *         in kHz as RadioLib takes it (7.8, 10.4, 15.6, 20.8, 31.25, 41.7, 62.5, 125,
 *         250, 500; matched within 0.001 kHz like RadioLib SX126x::setBandwidth).
 *         The real SX126x bandwidths are 500/64 kHz ... 500 kHz, so e.g. "7.8" is
 *         7812.5 Hz wide and gives 3907.
 * \returns 0 for any other value, NaN or infinity.
 */
uint32_t loraHalfBwHz(float bw_khz);

/**
 * \brief  Spec 6.1 check in whole Hz:
 *         f - BW/2 - margin >= seg_low  and  f + BW/2 + margin <= seg_high,
 *         and BW <= max_bw.
 */
RadioCheck checkRadioHz(const HamRegion& reg, uint64_t freq_hz, float bw_khz);

/**
 * \brief  Same check for a frequency in MHz as stored in prefs and given to RadioLib.
 *         The float is converted to Hz exactly as it is (float resolution at 433 MHz
 *         is about 30 Hz). That is the value RadioLib gets, so the check follows the
 *         frequency the radio is actually set to, also at the edges.
 */
RadioCheck checkRadio(const HamRegion& reg, float freq_mhz, float bw_khz);

/** \brief  Short English text for CLI replies (country neutral; `ham status` shows the segment) */
const char* radioCheckText(RadioCheck r);

/**
 * \brief  Number of name bytes an advert actually sends (spec 3.2): 31, or 23 when
 *         the advert can carry a position. The node's callsign must be inside this part.
 */
inline size_t advertNameLimit(bool may_include_position) { return may_include_position ? 23 : 31; }

}
}
