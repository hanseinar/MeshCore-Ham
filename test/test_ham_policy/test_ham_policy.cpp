// U15: frequency and bandwidth lock (spec 6.1), NO profile.
// Whole signal inside 433.600-434.000 MHz: f - BW/2 - 5 kHz >= 433.600 and f + BW/2 + 5 kHz <= 434.000.
#include <gtest/gtest.h>
#include <math.h>
#include <limits>
#include "helpers/ham/HamPolicy.h"
#include "helpers/ham/HamCallsign.h"

using namespace mesh::ham;

static const HamRegion& NO() { return region(); }

TEST(HamPolicy, ProfileValuesNO) {
  EXPECT_STREQ(NO().code, "NO");
  EXPECT_EQ(NO().seg_low_hz, 433600000u);
  EXPECT_EQ(NO().seg_high_hz, 434000000u);
  EXPECT_EQ(NO().max_bw_hz, 200000u);
  EXPECT_EQ(NO().margin_hz, 5000u);
}

TEST(HamPolicy, BandwidthTable) {
  // RadioLib names -> half of the real SX126x bandwidth, rounded up
  EXPECT_EQ(loraHalfBwHz(7.8f), 3907u);
  EXPECT_EQ(loraHalfBwHz(10.4f), 5209u);
  EXPECT_EQ(loraHalfBwHz(15.6f), 7813u);
  EXPECT_EQ(loraHalfBwHz(20.8f), 10417u);
  EXPECT_EQ(loraHalfBwHz(31.25f), 15625u);
  EXPECT_EQ(loraHalfBwHz(41.7f), 20834u);
  EXPECT_EQ(loraHalfBwHz(62.5f), 31250u);
  EXPECT_EQ(loraHalfBwHz(125.0f), 62500u);
  EXPECT_EQ(loraHalfBwHz(250.0f), 125000u);
  EXPECT_EQ(loraHalfBwHz(500.0f), 250000u);
  for (float bad : {0.0f, 7.0f, 7.81f, 62.0f, 100.0f, 200.0f, -62.5f, 1000.0f}) {
    EXPECT_EQ(loraHalfBwHz(bad), 0u) << bad;
  }
  EXPECT_EQ(loraHalfBwHz(std::numeric_limits<float>::quiet_NaN()), 0u);
  EXPECT_EQ(loraHalfBwHz(std::numeric_limits<float>::infinity()), 0u);
}

TEST(HamPolicy, U15_EdgesPlusMinusOneHzAllBandwidths) {
  struct C { float bw; uint32_t half; };
  const C cases[] = { {7.8f, 3907}, {10.4f, 5209}, {15.6f, 7813}, {20.8f, 10417},
                      {31.25f, 15625}, {41.7f, 20834}, {62.5f, 31250}, {125.0f, 62500} };
  for (const C& c : cases) {
    uint64_t lo = 433600000ull + c.half + 5000;
    uint64_t hi = 434000000ull - c.half - 5000;
    EXPECT_EQ(checkRadioHz(NO(), lo, c.bw), RADIO_OK) << c.bw;
    EXPECT_EQ(checkRadioHz(NO(), lo - 1, c.bw), RADIO_BAD_FREQ) << c.bw;
    EXPECT_EQ(checkRadioHz(NO(), hi, c.bw), RADIO_OK) << c.bw;
    EXPECT_EQ(checkRadioHz(NO(), hi + 1, c.bw), RADIO_BAD_FREQ) << c.bw;
    EXPECT_EQ(checkRadioHz(NO(), 433800000ull, c.bw), RADIO_OK) << c.bw;
  }
}

TEST(HamPolicy, U15_SpecTableEdges) {
  // spec 6.1 table: lowest/highest centre frequency with margin
  EXPECT_EQ(checkRadioHz(NO(), 433620625ull, 31.25f), RADIO_OK);
  EXPECT_EQ(checkRadioHz(NO(), 433979375ull, 31.25f), RADIO_OK);
  EXPECT_EQ(checkRadioHz(NO(), 433636250ull, 62.5f), RADIO_OK);
  EXPECT_EQ(checkRadioHz(NO(), 433963750ull, 62.5f), RADIO_OK);
  EXPECT_EQ(checkRadioHz(NO(), 433667500ull, 125.0f), RADIO_OK);
  EXPECT_EQ(checkRadioHz(NO(), 433932500ull, 125.0f), RADIO_OK);
  EXPECT_EQ(checkRadioHz(NO(), 433667499ull, 125.0f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadioHz(NO(), 433932501ull, 125.0f), RADIO_BAD_FREQ);
}

TEST(HamPolicy, U15_WideBandwidthsRefused) {
  EXPECT_EQ(checkRadioHz(NO(), 433800000ull, 250.0f), RADIO_BAD_BW);
  EXPECT_EQ(checkRadioHz(NO(), 433800000ull, 500.0f), RADIO_BAD_BW);
  EXPECT_EQ(checkRadio(NO(), 433.8f, 250.0f), RADIO_BAD_BW);
  EXPECT_EQ(checkRadio(NO(), 433.8f, 99.0f), RADIO_BAD_BW);
}

TEST(HamPolicy, U15_FloatMHzAsStoredInPrefs) {
  EXPECT_EQ(checkRadio(NO(), 433.900f, 62.5f), RADIO_OK);     // default of the _ham builds
  EXPECT_EQ(checkRadio(NO(), 433.775f, 62.5f), RADIO_OK);
  EXPECT_EQ(checkRadio(NO(), 433.800f, 125.0f), RADIO_OK);
  EXPECT_EQ(checkRadio(NO(), 433.650f, 125.0f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), 433.950f, 125.0f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), 433.500f, 62.5f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), 434.000f, 7.8f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), 433.600f, 7.8f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), 869.618f, 62.5f), RADIO_BAD_FREQ);   // upstream default
  EXPECT_EQ(checkRadio(NO(), 433.000f, 62.5f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), 0.0f, 62.5f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), -433.9f, 62.5f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), std::numeric_limits<float>::quiet_NaN(), 62.5f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), std::numeric_limits<float>::infinity(), 62.5f), RADIO_BAD_FREQ);
  EXPECT_EQ(checkRadio(NO(), 433.9f, std::numeric_limits<float>::quiet_NaN()), RADIO_BAD_BW);
}

TEST(HamPolicy, U15_FloatIsCheckedAsTheRadioGetsIt) {
  // A float has about 30 Hz resolution at 433 MHz. The check uses the float's exact value,
  // which is the frequency RadioLib is given, so the decision follows the real frequency.
  // 433.6675 is stored as 433.667511 (11 Hz above the 125 kHz edge): allowed.
  // The float just below it is 433.667480 (20 Hz under the edge): refused.
  float f = 433.6675f;
  EXPECT_GE((double)f * 1e6, 433667500.0);
  EXPECT_EQ(checkRadio(NO(), f, 125.0f), RADIO_OK);
  float below = nextafterf(f, 0.0f);
  EXPECT_LT((double)below * 1e6, 433667500.0);
  EXPECT_EQ(checkRadio(NO(), below, 125.0f), RADIO_BAD_FREQ);
  float g = 433.9325f;   // upper 125 kHz edge
  EXPECT_EQ(checkRadio(NO(), g, 125.0f), (double)g * 1e6 <= 433932500.0 ? RADIO_OK : RADIO_BAD_FREQ);
  float above = nextafterf(g, 1000.0f);
  EXPECT_EQ(checkRadio(NO(), above, 125.0f), RADIO_BAD_FREQ);
}

TEST(HamPolicy, AdvertNameLimit) {
  EXPECT_EQ(advertNameLimit(false), 31u);
  EXPECT_EQ(advertNameLimit(true), 23u);
  // callsign after 23 chars is found only when the advert carries no position
  const char* name = "Repeater Hoge Knuten XY LA8DKA-4";
  Callsign c;
  EXPECT_FALSE(fromNodeName(name, advertNameLimit(true), NO(), c));
  EXPECT_FALSE(fromNodeName(name, advertNameLimit(false), NO(), c));   // starts at 24, ends at 32: cut
  EXPECT_TRUE(fromNodeName("Hoge Knuten LA8DKA-4", advertNameLimit(true), NO(), c));
  EXPECT_STREQ(c.call, "LA8DKA");
  EXPECT_EQ(c.ssid, 4);
}

TEST(HamPolicy, TextsAreShortAndNeutral) {
  for (RadioCheck r : {RADIO_OK, RADIO_BAD_FREQ, RADIO_BAD_BW}) {
    const char* t = radioCheckText(r);
    ASSERT_NE(t, nullptr);
    EXPECT_LT(strlen(t), 60u);
  }
}
