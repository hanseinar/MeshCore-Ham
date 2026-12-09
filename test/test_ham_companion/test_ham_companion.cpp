// Unit tests for the companion rules in amateur mode (spec 3.2, 3.3, 1.6, 6.4, 7.5).
// Pure functions from helpers/ham/HamCompanion. The companion firmware itself (Arduino)
// is tested on the bench (M4 app test).
#include <gtest/gtest.h>
#include <string.h>
#include <set>
#include <string>
#include <vector>
#include "MeshCore.h"
#include "helpers/ham/HamCompanion.h"
#include "helpers/ham/HamRegion.h"
#include "helpers/ham/HamPolicy.h"

using namespace mesh::ham;
typedef std::vector<uint8_t> Bytes;

// ---------- spec 7.5: every command code 0..255 ----------

TEST(HamCompanion, CmdClassMatchesSpecTable) {
  // column "Sender" = ja in spec 7.5 (39 only with a public key, i.e. len > 4)
  const std::set<int> tx = {2, 3, 7, 16, 26, 27, 36, 39, 50, 52, 55, 57, 62};
  const std::set<int> reject = {25, 65};
  for (int c = 0; c < 256; c++) {
    CmdClass k = companionCmdClass((uint8_t)c, 4 + 32);
    if (reject.count(c)) EXPECT_EQ(k, CMD_REJECT) << "cmd " << c;
    else if (tx.count(c)) EXPECT_EQ(k, CMD_TX) << "cmd " << c;
    else EXPECT_EQ(k, CMD_LOCAL) << "cmd " << c;
  }
}

TEST(HamCompanion, TelemetrySelfRequestIsLocal) {
  EXPECT_EQ(companionCmdClass(39, 4), CMD_LOCAL);      // own telemetry, nothing sent
  EXPECT_EQ(companionCmdClass(39, 4 + 32), CMD_TX);    // request to a contact
  // raw commands are refused at every length
  for (size_t len = 0; len < 260; len++) {
    EXPECT_EQ(companionCmdClass(25, len), CMD_REJECT);
    EXPECT_EQ(companionCmdClass(65, len), CMD_REJECT);
  }
}

// ---------- spec 6.4: ANON_REQ type field, never password text ----------

static Bytes tr(const Bytes& in) {
  uint8_t out[200];
  size_t n = translateAnonReq(in.data(), in.size(), out, sizeof(out));
  return Bytes(out, out + n);
}

TEST(HamCompanion, AnonReqLoginDropsPassword) {
  EXPECT_EQ(tr({0x00}), Bytes({0x00}));                               // blank password
  EXPECT_EQ(tr({'s', 'e', 'c', 'r', 'e', 't'}), Bytes({0x00}));       // password text
  EXPECT_EQ(tr({' '}), Bytes({0x00}));                                // 0x20 is text in VER_1
  EXPECT_EQ(tr({0xFF, 0x41}), Bytes({0x00}));                         // UTF-8 / high bytes are text too
  Bytes longpw(150, 'x');
  EXPECT_EQ(tr(longpw), Bytes({0x00}));
}

TEST(HamCompanion, AnonReqKnownTypesUnchanged) {
  EXPECT_EQ(tr({0x01}), Bytes({0x01}));
  EXPECT_EQ(tr({0x01, 0x02, 0x03, 0x04}), Bytes({0x01, 0x02, 0x03, 0x04}));
  EXPECT_EQ(tr({0x02, 0xAA}), Bytes({0x02, 0xAA}));
  EXPECT_EQ(tr({0x03}), Bytes({0x03}));
}

TEST(HamCompanion, AnonReqUnknownRefused) {
  for (int t = 0x04; t < 0x20; t++) EXPECT_TRUE(tr({(uint8_t)t, 1, 2}).empty()) << t;
  uint8_t out[4];
  EXPECT_EQ(translateAnonReq(NULL, 3, out, sizeof(out)), 0u);
  const uint8_t one[1] = {0x01};
  EXPECT_EQ(translateAnonReq(one, 0, out, sizeof(out)), 0u);           // empty
  EXPECT_EQ(translateAnonReq(one, 1, NULL, 4), 0u);
  const uint8_t big[5] = {0x01, 1, 2, 3, 4};
  EXPECT_EQ(translateAnonReq(big, 5, out, 4), 0u);                     // does not fit: refused, not cut
  uint8_t out5[5];
  EXPECT_EQ(translateAnonReq(big, 5, out5, sizeof(out5)), 5u);
}

TEST(HamCompanion, AnonReqIsIdempotent) {
  // BaseChatMesh translates again after the companion's check: the result must not change
  for (const Bytes& in : {Bytes{0x00}, Bytes{'p', 'w'}, Bytes{0x01, 9}, Bytes{0x02}, Bytes{0x03, 1, 2}}) {
    Bytes once = tr(in);
    EXPECT_EQ(tr(once), once);
  }
}

// ---------- spec 1.6: DM text room ----------

TEST(HamCompanion, MaxDmTextBytes) {
  // OP 7 (LA8DKA): 184 - 7 - 2 - 6 - 4 - 1 = 164
  EXPECT_EQ(maxDmTextBytes(7, false), 164u);
  EXPECT_EQ(maxDmTextBytes(7, true), 162u);
  // OP 12 (longest valid callsign, 11 chars): 159, one less than MAX_TEXT_LEN 160
  EXPECT_EQ(maxDmTextBytes(12, false), 159u);
  EXPECT_EQ(maxDmTextBytes(12, true), 157u);
  // OP 13 (format maximum, never valid, spec note): 158 as in spec 1.6
  EXPECT_EQ(maxDmTextBytes(13, false), 158u);
  EXPECT_EQ(maxDmTextBytes(4, false), 167u);
  EXPECT_EQ(maxDmTextBytes(MAX_PACKET_PAYLOAD, false), 0u);
  EXPECT_EQ(maxDmTextBytes(1000, true), 0u);
}

TEST(HamCompanion, Utf8CutNeverSplitsASequence) {
  std::string s = "ab\xC3\xA6" "c";   // "abæc", æ = 2 bytes
  EXPECT_EQ(utf8CutLen(s.data(), s.size(), 10), s.size());
  EXPECT_EQ(utf8CutLen(s.data(), s.size(), 5), 5u);
  EXPECT_EQ(utf8CutLen(s.data(), s.size(), 4), 4u);     // after æ
  EXPECT_EQ(utf8CutLen(s.data(), s.size(), 3), 2u);     // would split æ
  std::string e = "\xF0\x9F\x93\xBB";                  // 4-byte emoji
  for (size_t m = 0; m < 4; m++) EXPECT_EQ(utf8CutLen(e.data(), e.size(), m), 0u) << m;
  EXPECT_EQ(utf8CutLen(e.data(), e.size(), 4), 4u);
  std::string t = "x\xE2\x82\xAC";                     // x + €, 3 bytes
  EXPECT_EQ(utf8CutLen(t.data(), t.size(), 3), 1u);
  EXPECT_EQ(utf8CutLen(t.data(), t.size(), 2), 1u);
  EXPECT_EQ(utf8CutLen(t.data(), t.size(), 0), 0u);
}

// ---------- spec 3.2/3.3: callsign in node name ----------

TEST(HamCompanion, NameHasCallsign) {
  const HamRegion& reg = region();
  Callsign c;
  EXPECT_TRUE(nameHasCallsign("LA8DKA-7 Hans Einar", false, reg, &c));
  EXPECT_STREQ(c.call, "LA8DKA");
  EXPECT_EQ(c.ssid, 7);
  EXPECT_TRUE(nameHasCallsign("Hans LA8DKA", false, reg));
  EXPECT_FALSE(nameHasCallsign("Hans Einar", false, reg));
  EXPECT_FALSE(nameHasCallsign("LA8DKAX1", false, reg));            // not a callsign word
  EXPECT_FALSE(nameHasCallsign("", false, reg));
  EXPECT_FALSE(nameHasCallsign(NULL, false, reg));
  EXPECT_FALSE(nameHasCallsign("NONAME", false, reg));              // companion default name
  // the callsign must be inside the advert part: 31 bytes, 23 with position
  std::string name = std::string(24, 'x') + " LA8DKA";              // callsign at byte 25..30
  EXPECT_TRUE(nameHasCallsign(name.c_str(), false, reg));
  EXPECT_FALSE(nameHasCallsign(name.c_str(), true, reg));
  // same limits as the repeater uses (HamPolicy)
  EXPECT_EQ(advertNameLimit(true), 23u);
  EXPECT_EQ(advertNameLimit(false), 31u);
}

TEST(HamCompanion, FactoryNameIsNeverACallsign) {
  // the companion's factory name is the hex of the first 4 bytes of the public key (spec 3.3)
  const char* hexd = "0123456789ABCDEF";
  char name[9];
  uint32_t x = 1;
  for (int i = 0; i < 200000; i++) {
    x = x * 1664525u + 1013904223u;                  // LCG, covers all hex digits at all places
    for (int k = 0; k < 8; k++) name[k] = hexd[(x >> (k * 4)) & 0xF];
    name[8] = 0;
    ASSERT_FALSE(nameHasCallsign(name, false, region())) << name;
  }
}
