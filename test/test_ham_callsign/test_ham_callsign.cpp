// Unit tests for src/helpers/ham/HamCallsign (spec 1.2 and 3), U6-U8.
#include <gtest/gtest.h>
#include <string.h>
#include "helpers/ham/HamCallsign.h"

using namespace mesh::ham;

static Callsign cs(const char* c, uint8_t ssid) {
  Callsign x; memset(&x, 0, sizeof(x));
  strncpy(x.call, c, sizeof(x.call) - 1); x.ssid = ssid; return x;
}

// U6: block encode/decode
TEST(HamCallsign, U6_BlockRoundTrip) {
  uint8_t buf[16];
  ASSERT_EQ(encodeBlock(cs("LA8DKA", 4), buf, sizeof(buf)), 7u);
  EXPECT_EQ(buf[0], 0x46);
  EXPECT_EQ(memcmp(&buf[1], "LA8DKA", 6), 0);
  Callsign out;
  ASSERT_EQ(decodeBlock(buf, 7, out), 7u);
  EXPECT_STREQ(out.call, "LA8DKA");
  EXPECT_EQ(out.ssid, 4);

  ASSERT_EQ(encodeBlock(cs("LB1XX", 0), buf, sizeof(buf)), 6u);
  EXPECT_EQ(buf[0], 0x05);
  ASSERT_EQ(encodeBlock(cs("JW/LB1XX", 15), buf, sizeof(buf)), 9u);
  EXPECT_EQ(buf[0], 0xF8);
  ASSERT_EQ(encodeBlock(cs("ABCDEFGHIJKL", 1), buf, sizeof(buf)), 13u);   // 12 chars, max
}

TEST(HamCallsign, U6_BlockRejects) {
  uint8_t buf[16];
  EXPECT_EQ(encodeBlock(cs("AB", 0), buf, sizeof(buf)), 0u);            // too short
  Callsign full; memcpy(full.call, "ABCDEFGHIJKLM", 13); full.ssid = 0;   // 13 chars, no terminator
  EXPECT_EQ(encodeBlock(full, buf, sizeof(buf)), 0u);
  EXPECT_EQ(encodeBlock(cs("la8dka", 0), buf, sizeof(buf)), 0u);        // lower case
  EXPECT_EQ(encodeBlock(cs("LA8DKA-4", 0), buf, sizeof(buf)), 0u);      // '-' not on air
  EXPECT_EQ(encodeBlock(cs("LA8DKA", 16), buf, sizeof(buf)), 0u);       // SSID > 15
  EXPECT_EQ(encodeBlock(cs("LA8DKA", 0), buf, 6), 0u);                  // no room

  Callsign out;
  uint8_t b1[] = {0x02, 'A', 'B'};                       // len 2
  EXPECT_EQ(decodeBlock(b1, sizeof(b1), out), 0u);
  uint8_t b2[] = {0x0D, 'A','B','C','D','E','F','G','H','I','J','K','L','M'};  // len 13
  EXPECT_EQ(decodeBlock(b2, sizeof(b2), out), 0u);
  uint8_t b3[] = {0x06, 'L', 'A', '8', 'D', 'K'};        // truncated
  EXPECT_EQ(decodeBlock(b3, sizeof(b3), out), 0u);
  uint8_t b4[] = {0x06, 'l', 'a', '8', 'd', 'k', 'a'};   // lower case on air
  EXPECT_EQ(decodeBlock(b4, sizeof(b4), out), 0u);
  EXPECT_EQ(decodeBlock(b1, 0, out), 0u);
}

// U7: syntax, ITU (received) and NO profile (own)
TEST(HamCallsign, U7_Itu) {
  const char* ok[] = {"LA8DKA", "LB1XX", "LC1ABC", "LA1A", "JW/LB1XX", "3Y0A", "W1AW", "K7SKJ", "2E0ABC", "SM0ABC", "OZ1ABC", "DL1ABCD"};
  for (auto c : ok) EXPECT_TRUE(isValidItu(c)) << c;
  const char* bad[] = {"LA8", "LADKA", "LA8DK1", "LA8DKAXYZ", "123ABC", "/LA8DKA", "JW//LB1XX", "AB/CD/LA1A", "la8dka", "LA8-DKA"};
  for (auto c : bad) EXPECT_FALSE(isValidItu(c)) << c;
}

TEST(HamCallsign, U7_Norwegian) {
  const char* ok[] = {"LA8DKA", "LB1XX", "LC1ABC", "LC1ABT", "LC1A", "LA1A", "LA1ABCD", "LM9L", "LN2AB",
                      "JW/LB1XX", "JX/LA8DKA", "3Y/LB1XX", "JW0A", "JX0Z", "3Y0B"};
  for (auto c : ok) EXPECT_TRUE(isValidNorwegian(c)) << c;
  const char* bad[] = {"SM0ABC", "LO1ABC", "LZ1ABC", "W1AW", "JW1A", "JW0AB", "SM/LB1XX", "JW/SM0ABC", "LA8", "LAXDKA", "LA8DK1"};
  for (auto c : bad) EXPECT_FALSE(isValidNorwegian(c)) << c;
}

// U8: callsign from node name
TEST(HamCallsign, U8_FromNodeName) {
  const HamRegion& no = region();
  Callsign out;

  ASSERT_TRUE(fromNodeName("LA8DKA-4 Hoge Knuten", 31, no, out));
  EXPECT_STREQ(out.call, "LA8DKA"); EXPECT_EQ(out.ssid, 4);

  ASSERT_TRUE(fromNodeName("la5l-15 mobil", 31, no, out));          // case ignored
  EXPECT_STREQ(out.call, "LA5L"); EXPECT_EQ(out.ssid, 15);

  ASSERT_TRUE(fromNodeName("NO-4130 LB1XX Hamrane", 31, no, out));  // not first word
  EXPECT_STREQ(out.call, "LB1XX"); EXPECT_EQ(out.ssid, 0);

  EXPECT_FALSE(fromNodeName("XLA8DKA Test", 31, no, out));          // not a whole word
  // note: "LA8DKAX" is itself a valid NO form (LA + digit + 4 letters, club series)
  EXPECT_FALSE(fromNodeName("LA8DKA-0 Test", 31, no, out));         // SSID 0 written out
  EXPECT_FALSE(fromNodeName("LA8DKA-04 Test", 31, no, out));        // leading zero
  EXPECT_FALSE(fromNodeName("LA8DKA-16 Test", 31, no, out));        // SSID > 15
  EXPECT_FALSE(fromNodeName("SM0ABC Stockholm", 31, no, out));      // not NO profile
  EXPECT_FALSE(fromNodeName("a1b2c3d4", 31, no, out));              // factory default name
  EXPECT_FALSE(fromNodeName("", 31, no, out));

  // advert limit: callsign must lie within the bytes the advert sends
  const char* longname = "Hoge Knuten repeater Ryfylke LA8DKA-4";   // callsign starts at byte 29
  EXPECT_FALSE(fromNodeName(longname, 31, no, out));                 // cut -> not a whole word
  EXPECT_TRUE(fromNodeName(longname, 40, no, out));
  EXPECT_FALSE(fromNodeName("Repeater pa fjellet LA8DKA", 23, no, out));   // 23 with location
  EXPECT_TRUE(fromNodeName("LA8DKA Repeater pa fjellet", 23, no, out));
}
