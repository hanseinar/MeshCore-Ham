// Unit tests for src/helpers/ham/HamCrypto (spec chapter 2 and 1a).
// Expected values come from tools/ham-decoder/testvectors.json, generated
// independently with Python 'cryptography' (gen_vectors.py).
#include <gtest/gtest.h>
#include <string.h>
#include <string>
#include "helpers/ham/HamCrypto.h"

using namespace mesh::ham;

static std::string hexOf(const uint8_t* b, size_t n) {
  static const char* h = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) { s += h[b[i] >> 4]; s += h[b[i] & 15]; }
  return s;
}
static size_t fromHex(const char* hex, uint8_t* out) {
  size_t n = strlen(hex) / 2;
  for (size_t i = 0; i < n; i++) {
    unsigned v; sscanf(hex + 2 * i, "%2x", &v); out[i] = (uint8_t)v;
  }
  return n;
}

static const char* PRV_A = "3894eea49c580aef816935762be049559d6d1440dede12e6a125f1841fff8e6fa9d71862a3e5746b571be3d187b0041046f52ebd850c7cbd5fde8ee38473b649";
static const char* PUB_A = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
static const char* PRV_B = "c09c1cd72097760101ae219a64a71cd7d7af5146e44e427c6692245783e5f27aa4fb01fd6ec7f860ef7a075231c4b0c69cb966e4f78bc0c8bbdbbabaf9dc3e56";
static const char* PUB_B = "cd14b37f956e953194ff7fb73b3d81dcc561d61a7538094b7c3e1a643ee5f3aa";
static const char* S_AB  = "41f2b580306790d92530e0a8e848c5ebb570aa412ad908b9713a0d11225b2758";
static const char* K_DM  = "31e5d9fd3fa34d3404f04cd1a058d64d87a71fb7ae5a8cb956b3c6640e568bfa";

// U1: ECDH and K_dm against vector, symmetric
TEST(HamCrypto, U1_EcdhAndDmKey) {
  uint8_t prvA[64], pubA[32], prvB[64], pubB[32], s1[32], s2[32], k[32];
  fromHex(PRV_A, prvA); fromHex(PUB_A, pubA); fromHex(PRV_B, prvB); fromHex(PUB_B, pubB);
  ASSERT_TRUE(sharedSecret(prvA, pubB, s1));
  ASSERT_TRUE(sharedSecret(prvB, pubA, s2));
  EXPECT_EQ(hexOf(s1, 32), S_AB);
  EXPECT_EQ(hexOf(s2, 32), S_AB);
  deriveDmKey(s1, k);
  EXPECT_EQ(hexOf(k, 32), K_DM);
}

// U2: channel keys and channel hash input
TEST(HamCrypto, U2_ChannelKeys) {
  uint8_t psk[16], k[32];
  fromHex("8b3387e9c5cdea6ac9e5edbaa115cd72", psk);   // Public
  deriveChanKey(psk, 16, k);
  EXPECT_EQ(hexOf(k, 32), "98a7f8700843deb4c5b1d2f6c4c677ae7985c65bdd73fc35b3127a60adc6a14f");
  // zero padding to 32 bytes must give the same key (HMAC definition)
  uint8_t psk32[32] = {0}; memcpy(psk32, psk, 16);
  uint8_t k2[32];
  deriveChanKey(psk32, 32, k2);
  EXPECT_TRUE(ctEqual(k, k2, 32));

  fromHex("9cd8fcf22a47333b591d96a2b848b73f", psk);   // #test
  deriveChanKey(psk, 16, k);
  EXPECT_EQ(hexOf(k, 32), "3de270a2a7c5555b1c2447322d70077c87524096d540e9b44076a2b89556bbb4");
}

// U3: tag over (hdr & 0xFC) || part1 || part2
TEST(HamCrypto, U3_HmacTag) {
  uint8_t k[32], p1[16], p2[32], tag[6], tag2[6];
  fromHex(K_DM, k);
  size_t l1 = fromHex("064c4138444b41cd03", p1);
  size_t l2 = fromHex("6542ab120048656920667261204c4138444b41", p2);
  hmacTag(k, 0xC9, p1, l1, p2, l2, tag, 6);
  EXPECT_EQ(hexOf(tag, 6), "3be2575dee79");

  // route bits are not covered: FLOOD (0xC9) and DIRECT (0xCA) give the same tag
  hmacTag(k, 0xCA, p1, l1, p2, l2, tag2, 6);
  EXPECT_TRUE(ctEqual(tag, tag2, 6));

  // one changed byte in covered data gives a different tag
  p2[l2 - 1] ^= 0x01;
  hmacTag(k, 0xC9, p1, l1, p2, l2, tag2, 6);
  EXPECT_FALSE(ctEqual(tag, tag2, 6));
  p2[l2 - 1] ^= 0x01;

  // type/version bits are covered
  hmacTag(k, 0xC9 ^ 0x04, p1, l1, p2, l2, tag2, 6);
  EXPECT_FALSE(ctEqual(tag, tag2, 6));
}

// U4: invalid and small-order public keys are rejected
TEST(HamCrypto, U4_KeyValidation) {
  uint8_t prvA[64], s[32];
  fromHex(PRV_A, prvA);

  uint8_t identity[32] = {0}; identity[0] = 0x01;     // neutral point (y = 1), small order
  EXPECT_TRUE(isValidPublicKey(identity));
  EXPECT_FALSE(sharedSecret(prvA, identity, s));
  uint8_t zero[32] = {0};
  for (int i = 0; i < 32; i++) EXPECT_EQ(s[i], 0) << i;
  (void)zero;

  uint8_t invalid[32] = {0}; invalid[0] = 0x02;       // y = 2: x^2 has no root, not on curve
  EXPECT_FALSE(isValidPublicKey(invalid));
  EXPECT_FALSE(sharedSecret(prvA, invalid, s));
}

// U5: constant-time compare behaves as equality
TEST(HamCrypto, U5_CtEqual) {
  uint8_t a[6] = {1, 2, 3, 4, 5, 6}, b[6] = {1, 2, 3, 4, 5, 6};
  EXPECT_TRUE(ctEqual(a, b, 6));
  b[5] = 7;
  EXPECT_FALSE(ctEqual(a, b, 6));
  b[5] = 6; b[0] = 0;
  EXPECT_FALSE(ctEqual(a, b, 6));
}
