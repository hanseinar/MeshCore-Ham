#include "HamPolicy.h"
#include <string.h>
#include <math.h>

namespace mesh {
namespace ham {

// nRF52 builds use -ffast-math, where the compiler may assume NaN and infinity never
// occur and fold isnan()/isfinite() away. Test the exponent bits instead.
static bool isFiniteBits(float f) {
  uint32_t u;
  memcpy(&u, &f, sizeof(u));
  return (u & 0x7F800000u) != 0x7F800000u;
}

struct LoraBw { float khz; uint32_t half_hz; };

// RadioLib names -> real SX126x bandwidth (500 kHz / 2^n and 500 kHz * 2/3 / 2^n), half, rounded up
static const LoraBw LORA_BWS[] = {
  {   7.8f,   3907 },   //   7 812.5 Hz
  {  10.4f,   5209 },   //  10 416.7 Hz
  {  15.6f,   7813 },   //  15 625   Hz
  {  20.8f,  10417 },   //  20 833.3 Hz
  {  31.25f, 15625 },   //  31 250   Hz
  {  41.7f,  20834 },   //  41 666.7 Hz
  {  62.5f,  31250 },
  { 125.0f,  62500 },
  { 250.0f, 125000 },
  { 500.0f, 250000 },
};

uint32_t loraHalfBwHz(float bw_khz) {
  if (!isFiniteBits(bw_khz)) return 0;
  for (size_t i = 0; i < sizeof(LORA_BWS) / sizeof(LORA_BWS[0]); i++) {
    float d = bw_khz - LORA_BWS[i].khz;
    if (d <= 0.001f && d >= -0.001f) return LORA_BWS[i].half_hz;
  }
  return 0;
}

RadioCheck checkRadioHz(const HamRegion& reg, uint64_t freq_hz, float bw_khz) {
  uint32_t half = loraHalfBwHz(bw_khz);
  if (half == 0 || 2ull * half > reg.max_bw_hz) return RADIO_BAD_BW;
  uint64_t edge = (uint64_t)half + reg.margin_hz;
  if (freq_hz < (uint64_t)reg.seg_low_hz + edge) return RADIO_BAD_FREQ;
  if (freq_hz + edge > (uint64_t)reg.seg_high_hz) return RADIO_BAD_FREQ;
  return RADIO_OK;
}

RadioCheck checkRadio(const HamRegion& reg, float freq_mhz, float bw_khz) {
  if (!isFiniteBits(freq_mhz) || !(freq_mhz > 1.0f) || !(freq_mhz < 10000.0f)) return RADIO_BAD_FREQ;
  uint64_t hz = (uint64_t) llround((double)freq_mhz * 1000000.0);
  return checkRadioHz(reg, hz, bw_khz);
}

const char* radioCheckText(RadioCheck r) {
  switch (r) {
    case RADIO_OK:       return "OK";
    case RADIO_BAD_BW:   return "bandwidth not allowed in ham segment";
    case RADIO_BAD_FREQ: return "signal outside ham segment (incl. margin)";
  }
  return "invalid";
}

}
}
