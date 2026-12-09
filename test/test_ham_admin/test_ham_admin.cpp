// Unit tests for remote administration rules (spec 2.3, 2.4, 4.4).
// U13 (admin replay rules), U14 (HMAC failure lockout), plus the stored admin timestamps.
// The Mesh integration of the lockout is tested in test_ham_mesh (U14_*).
#include <gtest/gtest.h>
#include <string.h>
#include <vector>
#include <SHA256.h>
#include "helpers/ham/HamAdmin.h"

using namespace mesh::ham;
typedef std::vector<uint8_t> Bytes;

static Bytes key(uint8_t fill, uint8_t first = 0) {
  Bytes k(32, fill); k[0] = first ? first : fill; return k;
}

// ---------- U13: admin replay rules (spec 4.4) ----------

TEST(HamAdmin, U13_HigherTimestampExecutes) {
  EXPECT_EQ(adminReplayCheck(0, 0, false, 1, 0x11), ADMIN_EXECUTE);
  EXPECT_EQ(adminReplayCheck(1000, 0x11, true, 1001, 0x22), ADMIN_EXECUTE);
  EXPECT_EQ(adminReplayCheck(1000, 0x11, true, 1001, 0x11), ADMIN_EXECUTE);   // same text, later: new command
  EXPECT_EQ(adminReplayCheck(1000, 0, false, 0xFFFFFFFFu, 0), ADMIN_EXECUTE);
}

TEST(HamAdmin, U13_SameTimestampSameTextIsRetry) {
  EXPECT_EQ(adminReplayCheck(1000, 0xABCD, true, 1000, 0xABCD), ADMIN_RETRY);
}

TEST(HamAdmin, U13_SameTimestampOtherTextRejected) {
  EXPECT_EQ(adminReplayCheck(1000, 0xABCD, true, 1000, 0xABCE), ADMIN_REJECT);
}

TEST(HamAdmin, U13_SameTimestampAfterRestartRejected) {
  // the hash is RAM only: after a restart a retry of the last command cannot be recognised
  EXPECT_EQ(adminReplayCheck(1000, 0xABCD, false, 1000, 0xABCD), ADMIN_REJECT);
}

TEST(HamAdmin, U13_LowerTimestampRejected) {
  EXPECT_EQ(adminReplayCheck(1000, 0xABCD, true, 999, 0xABCD), ADMIN_REJECT);
  EXPECT_EQ(adminReplayCheck(1000, 0, false, 1, 0), ADMIN_REJECT);
}

TEST(HamAdmin, U13_TimestampZeroAlwaysRejected) {
  // 0 means 'local' in the CLI and must never come from radio
  EXPECT_EQ(adminReplayCheck(0, 0, false, 0, 0), ADMIN_REJECT);
  EXPECT_EQ(adminReplayCheck(0, 0, true, 0, 0), ADMIN_REJECT);
}

TEST(HamAdmin, U13_NearTwoTo32) {
  const uint32_t M = 0xFFFFFFFFu;
  EXPECT_EQ(adminReplayCheck(M - 1, 1, true, M, 2), ADMIN_EXECUTE);
  EXPECT_EQ(adminReplayCheck(M, 2, true, M, 2), ADMIN_RETRY);
  EXPECT_EQ(adminReplayCheck(M, 2, true, M, 3), ADMIN_REJECT);
  // no wrap-around: after the largest value nothing is newer (documented: re-add the key locally)
  EXPECT_EQ(adminReplayCheck(M, 2, true, 0, 3), ADMIN_REJECT);
  EXPECT_EQ(adminReplayCheck(M, 2, true, 1, 3), ADMIN_REJECT);
  EXPECT_EQ(adminReplayCheck(0x80000000u, 0, false, 0x7FFFFFFFu, 0), ADMIN_REJECT);
}

TEST(HamAdmin, U13_FullTableOfCases) {
  struct C { uint32_t last; uint32_t lh; bool valid; uint32_t ts; uint32_t h; AdminVerdict v; };
  const C cases[] = {
    {0, 0, false, 1, 0, ADMIN_EXECUTE},
    {5, 7, true, 6, 7, ADMIN_EXECUTE},
    {5, 7, true, 5, 7, ADMIN_RETRY},
    {5, 7, true, 5, 8, ADMIN_REJECT},
    {5, 7, false, 5, 7, ADMIN_REJECT},
    {5, 7, true, 4, 7, ADMIN_REJECT},
    {5, 7, true, 0, 7, ADMIN_REJECT},
    {0xFFFFFFFE, 1, true, 0xFFFFFFFF, 1, ADMIN_EXECUTE},
  };
  for (auto& c : cases) {
    EXPECT_EQ(adminReplayCheck(c.last, c.lh, c.valid, c.ts, c.h), c.v) << c.last << " " << c.ts;
  }
}

TEST(HamAdmin, CommandHashIsFirstFourBytesOfSha256) {
  // SHA-256("ham status") = 40526a09..., computed independently with Python hashlib
  uint32_t h = adminCommandHash("ham status", 10);
  EXPECT_EQ(h, 0x096a5240u);
  EXPECT_NE(adminCommandHash("ham statu", 9), h);
  EXPECT_NE(adminCommandHash("ham status ", 11), h);
  EXPECT_EQ(adminCommandHash("", 0), 0x42c4b0e3u);   // SHA-256("") = e3b0c442...
}

// ---------- stored admin timestamps (spec 2.4) ----------

TEST(HamAdmin, AdminTsSetGetRemove) {
  AdminTsTable t;
  Bytes a = key(0xA1), b = key(0xB2);
  EXPECT_EQ(t.get(a.data()), 0u);
  EXPECT_TRUE(t.set(a.data(), 100));
  EXPECT_TRUE(t.set(b.data(), 200));
  EXPECT_TRUE(t.set(a.data(), 150));   // update, not a new entry
  EXPECT_EQ(t.getCount(), 2);
  EXPECT_EQ(t.get(a.data()), 150u);
  EXPECT_EQ(t.get(b.data()), 200u);
  Bytes a2 = a; a2[31] ^= 1;           // full key compared, not a prefix
  EXPECT_EQ(t.get(a2.data()), 0u);
  EXPECT_TRUE(t.remove(a.data()));
  EXPECT_FALSE(t.remove(a.data()));
  EXPECT_EQ(t.getCount(), 1);
  EXPECT_EQ(t.get(b.data()), 200u);
}

TEST(HamAdmin, AdminTsFullTable) {
  AdminTsTable t;
  for (int i = 0; i < HAM_ADMIN_TS_MAX; i++) EXPECT_TRUE(t.set(key((uint8_t)i, (uint8_t)(i + 1)).data(), i + 1));
  EXPECT_FALSE(t.set(key(0xEE).data(), 5));
  EXPECT_TRUE(t.set(key(3, 4).data(), 999));   // existing key can still be updated
  EXPECT_EQ(t.get(key(3, 4).data()), 999u);
}

static bool keepEven(const uint8_t* k, void*) { return (k[0] & 1) == 0; }

TEST(HamAdmin, AdminTsRetain) {
  AdminTsTable t;
  for (int i = 0; i < 6; i++) t.set(key(0x10, (uint8_t)(0x10 + i)).data(), 10 + i);
  EXPECT_EQ(t.retain(keepEven, NULL), 3);
  EXPECT_EQ(t.getCount(), 3);
  EXPECT_EQ(t.get(key(0x10, 0x10).data()), 10u);
  EXPECT_EQ(t.get(key(0x10, 0x12).data()), 12u);
  EXPECT_EQ(t.get(key(0x10, 0x14).data()), 14u);
  EXPECT_EQ(t.get(key(0x10, 0x11).data()), 0u);
}

TEST(HamAdmin, AdminTsSerialiseRoundTrip) {
  AdminTsTable t, u;
  t.set(key(0xA1).data(), 0x01020304);
  t.set(key(0xB2).data(), 0xFFFFFFFF);
  uint8_t buf[HAM_ADMIN_TS_BUF_MAX];
  size_t n = t.serialise(buf, sizeof(buf));
  ASSERT_EQ(n, (size_t)(6 + 2 * 36 + 4));
  EXPECT_EQ(memcmp(buf, "HAT1", 4), 0);
  EXPECT_EQ(buf[4], 2);
  EXPECT_EQ(buf[6 + 32], 0x04);   // little-endian timestamp after the key
  EXPECT_EQ(buf[6 + 35], 0x01);
  EXPECT_EQ(u.deserialise(buf, n), ADMIN_TS_LOADED);
  EXPECT_EQ(u.getCount(), 2);
  EXPECT_EQ(u.get(key(0xA1).data()), 0x01020304u);
  EXPECT_EQ(u.get(key(0xB2).data()), 0xFFFFFFFFu);

  // full table fits the buffer
  AdminTsTable f;
  for (int i = 0; i < HAM_ADMIN_TS_MAX; i++) f.set(key((uint8_t)i, (uint8_t)(i + 1)).data(), i);
  EXPECT_EQ(f.serialise(buf, sizeof(buf)), (size_t)HAM_ADMIN_TS_BUF_MAX);
  EXPECT_EQ(u.deserialise(buf, HAM_ADMIN_TS_BUF_MAX), ADMIN_TS_LOADED);
  EXPECT_EQ(u.getCount(), HAM_ADMIN_TS_MAX);
  EXPECT_EQ(f.serialise(buf, HAM_ADMIN_TS_BUF_MAX - 1), 0u);   // too small: nothing written

  // empty table
  AdminTsTable e;
  n = e.serialise(buf, sizeof(buf));
  EXPECT_EQ(n, 10u);
  EXPECT_EQ(u.deserialise(buf, n), ADMIN_TS_LOADED);
  EXPECT_EQ(u.getCount(), 0);
}

TEST(HamAdmin, AdminTsCorruptDataRejected) {
  AdminTsTable t, u;
  t.set(key(0xA1).data(), 1234);
  t.set(key(0xB2).data(), 5678);
  uint8_t buf[HAM_ADMIN_TS_BUF_MAX];
  size_t n = t.serialise(buf, sizeof(buf));

  EXPECT_EQ(u.deserialise(buf, 0), ADMIN_TS_EMPTY);
  // every single changed byte is detected, and leaves the table empty
  for (size_t i = 0; i < n; i++) {
    uint8_t c[HAM_ADMIN_TS_BUF_MAX]; memcpy(c, buf, n);
    c[i] ^= 0x01;
    EXPECT_EQ(u.deserialise(c, n), ADMIN_TS_CORRUPT) << "byte " << i;
    EXPECT_EQ(u.getCount(), 0);
  }
  // every truncation, and one extra byte
  for (size_t len = 1; len < n; len++) EXPECT_EQ(u.deserialise(buf, len), ADMIN_TS_CORRUPT) << len;
  uint8_t longer[HAM_ADMIN_TS_BUF_MAX + 1]; memcpy(longer, buf, n); longer[n] = 0;
  EXPECT_EQ(u.deserialise(longer, n + 1), ADMIN_TS_CORRUPT);
}

TEST(HamAdmin, AdminTsDuplicateKeyRejected) {
  // a well-formed file with the same key twice (checksum valid) is treated as corrupt
  AdminTsTable t, u;
  t.set(key(0xA1).data(), 1);
  t.set(key(0xB2).data(), 2);
  uint8_t buf[HAM_ADMIN_TS_BUF_MAX];
  size_t n = t.serialise(buf, sizeof(buf));
  memcpy(&buf[6 + 36], &buf[6], 32);   // second record gets the first key
  SHA256 sha; sha.update(buf, n - 4); sha.finalize(&buf[n - 4], 4);   // valid checksum again
  EXPECT_EQ(u.deserialise(buf, n), ADMIN_TS_CORRUPT);
  EXPECT_EQ(u.getCount(), 0);
}

// ---------- U14: HMAC failure lockout (spec 2.3) ----------

static const uint32_t MIN = 60000;

TEST(HamAdmin, U14_SingleFailuresDoNotBlock) {
  AuthLimiter l;
  uint32_t t = 1000;
  for (int i = 0; i < 9; i++) EXPECT_EQ(l.recordFail(0x42, t += 1000), AUTH_EVENT_NONE);
  EXPECT_FALSE(l.prefixBlocked(0x42, t));
  EXPECT_FALSE(l.globalPaused(t));
  EXPECT_EQ(l.getNumPrefixBlocks(), 0u);
}

TEST(HamAdmin, U14_TenWithinTenMinutesBlocksTenMinutes) {
  AuthLimiter l;
  uint32_t t0 = 5000, t = t0;
  for (int i = 0; i < 9; i++) { EXPECT_EQ(l.recordFail(0x42, t), AUTH_EVENT_NONE); t += MIN; }
  // 10th at exactly 10 minutes after the 1st: still within the window
  t = t0 + 10 * MIN;
  EXPECT_EQ(l.recordFail(0x42, t), AUTH_EVENT_PREFIX_BLOCK);
  // time only moves forward, as millis() does
  EXPECT_TRUE(l.prefixBlocked(0x42, t));
  EXPECT_FALSE(l.prefixBlocked(0x43, t));          // other prefixes are not affected
  EXPECT_FALSE(l.globalPaused(t));
  EXPECT_EQ(l.numBlockedNow(t), 1);
  EXPECT_TRUE(l.prefixBlocked(0x42, t + 10 * MIN - 1));
  EXPECT_FALSE(l.prefixBlocked(0x42, t + 10 * MIN));   // block ends after 10 minutes
  EXPECT_EQ(l.numBlockedNow(t + 10 * MIN), 0);
  EXPECT_EQ(l.getNumPrefixBlocks(), 1u);
  // counting starts afresh: 9 more do not block again
  for (int i = 0; i < 9; i++) EXPECT_EQ(l.recordFail(0x42, t + 10 * MIN + i), AUTH_EVENT_NONE);
  EXPECT_EQ(l.recordFail(0x42, t + 10 * MIN + 9), AUTH_EVENT_PREFIX_BLOCK);
}

TEST(HamAdmin, U14_TenSpreadOverMoreThanTenMinutesDoNotBlock) {
  AuthLimiter l;
  uint32_t t0 = 5000;
  for (int i = 0; i < 9; i++) l.recordFail(0x42, t0 + i * MIN);
  EXPECT_EQ(l.recordFail(0x42, t0 + 10 * MIN + 1), AUTH_EVENT_NONE);   // 1st is now outside the window
  EXPECT_FALSE(l.prefixBlocked(0x42, t0 + 10 * MIN + 1));
  // many failures over a long time, one every 70 s: never 10 within 10 minutes
  AuthLimiter m;
  for (int i = 0; i < 200; i++) EXPECT_EQ(m.recordFail(0x42, 1000 + i * 70000), AUTH_EVENT_NONE);
  EXPECT_EQ(m.getNumPrefixBlocks(), 0u);
}

TEST(HamAdmin, U14_SlidingWindowNotFixedBuckets) {
  // 5 early, then 5 later, all 10 within 10 minutes counted from the first: blocks
  AuthLimiter l;
  for (int i = 0; i < 5; i++) l.recordFail(0x01, 1000 + i);
  for (int i = 0; i < 4; i++) l.recordFail(0x01, 1000 + 9 * MIN + i);
  EXPECT_EQ(l.recordFail(0x01, 1000 + 10 * MIN), AUTH_EVENT_PREFIX_BLOCK);
}

TEST(HamAdmin, U14_GlobalLimitOverThirty) {
  AuthLimiter l;
  uint32_t t = 1000;
  // 30 failures over 8 prefixes (no prefix reaches 10): no pause
  for (int i = 0; i < 30; i++) EXPECT_EQ(l.recordFail((uint8_t)(i % 8), t += 100), AUTH_EVENT_NONE);
  EXPECT_FALSE(l.globalPaused(t));
  // the 31st within 10 minutes starts the pause
  EXPECT_EQ(l.recordFail(0x99, t += 100), AUTH_EVENT_GLOBAL_PAUSE);
  EXPECT_TRUE(l.globalPaused(t));
  EXPECT_TRUE(l.globalPaused(t + 10 * MIN - 1));
  EXPECT_FALSE(l.globalPaused(t + 10 * MIN));
  EXPECT_EQ(l.getNumGlobalPauses(), 1u);
  EXPECT_EQ(l.getNumPrefixBlocks(), 0u);
}

TEST(HamAdmin, U14_GlobalNeedsThirtyOneWithinWindow) {
  AuthLimiter l;
  // 31 failures, one every 20 s: the window holds 31 only if span <= 10 min (600 s) -> 30*20 = 600 s
  for (int i = 0; i < 30; i++) l.recordFail((uint8_t)i, 1000 + i * 20000);
  EXPECT_EQ(l.recordFail(0xEE, 1000 + 30 * 20000), AUTH_EVENT_GLOBAL_PAUSE);
  AuthLimiter m;
  for (int i = 0; i < 30; i++) m.recordFail((uint8_t)i, 1000 + i * 20001);
  EXPECT_EQ(m.recordFail(0xEE, 1000 + 30 * 20001), AUTH_EVENT_NONE);
}

TEST(HamAdmin, U14_ChangingPrefixTriggersGlobalLimit) {
  // an attacker that changes sender prefix for every packet never trips a prefix block,
  // but the total limit catches it
  AuthLimiter l;
  uint8_t ev = 0;
  for (int i = 0; i < 31; i++) ev |= l.recordFail((uint8_t)i, 1000 + i);
  EXPECT_EQ(ev, AUTH_EVENT_GLOBAL_PAUSE);
  EXPECT_EQ(l.getNumPrefixBlocks(), 0u);
  EXPECT_TRUE(l.globalPaused(2000));
}

TEST(HamAdmin, U14_BothEventsAtOnce) {
  AuthLimiter l;
  for (int i = 0; i < 21; i++) l.recordFail((uint8_t)(0x10 + (i % 3)), 1000 + i);   // 7 each
  for (int i = 0; i < 9; i++) l.recordFail(0x42, 2000 + i);                             // 30 total
  EXPECT_EQ(l.recordFail(0x42, 3000), AUTH_EVENT_PREFIX_BLOCK | AUTH_EVENT_GLOBAL_PAUSE);
}

TEST(HamAdmin, U14_BlockedSlotsAreNeverEvicted) {
  AuthLimiter l;
  uint32_t t = 1000;
  for (int i = 0; i < 10; i++) l.recordFail(0x42, t++);
  ASSERT_TRUE(l.prefixBlocked(0x42, t));
  // failures from many other prefixes (more than the slots) do not lift the block
  for (int p = 0; p < 40; p++) l.recordFail((uint8_t)(0x80 + p), t++);
  EXPECT_TRUE(l.prefixBlocked(0x42, t));
}

TEST(HamAdmin, U14_AllSlotsBlockedFailuresStillCountGlobally) {
  AuthLimiter l;
  uint32_t t = 1000;
  for (int p = 0; p < HAM_AUTH_PREFIX_SLOTS; p++)
    for (int i = 0; i < 10; i++) l.recordFail((uint8_t)p, t++);
  EXPECT_EQ(l.numBlockedNow(t), HAM_AUTH_PREFIX_SLOTS);
  EXPECT_EQ(l.getNumUntracked(), 0u);
  l.recordFail(0x77, t++);
  EXPECT_EQ(l.getNumUntracked(), 1u);
  EXPECT_FALSE(l.prefixBlocked(0x77, t));
  EXPECT_TRUE(l.globalPaused(t));   // 81 failures: the total limit was passed long ago
}

TEST(HamAdmin, U14_UnblockedSlotEvictedOldestFirst) {
  AuthLimiter l;
  // fill all slots with 9 failures each (not blocked); slot 0 is the oldest
  uint32_t t = 1000;
  for (int p = 0; p < HAM_AUTH_PREFIX_SLOTS; p++)
    for (int i = 0; i < 9; i++) l.recordFail((uint8_t)p, t++);
  l.recordFail(0x55, t++);           // evicts prefix 0
  // prefix 1 kept its 9 failures: the 10th blocks it
  EXPECT_TRUE(l.recordFail(0x01, t++) & AUTH_EVENT_PREFIX_BLOCK);
  EXPECT_TRUE(l.prefixBlocked(0x01, t));
  // prefix 0 lost its history: one more failure does not block
  l.recordFail(0x00, t++);
  EXPECT_FALSE(l.prefixBlocked(0x00, t));
}

TEST(HamAdmin, U14_MillisWrapAround) {
  AuthLimiter l;
  uint32_t t = 0xFFFFFFFFu - 3 * MIN;   // 3 minutes before the 32-bit counter wraps
  for (int i = 0; i < 9; i++) l.recordFail(0x42, t + i * 30000);
  uint32_t t10 = t + 9 * 30000;          // past the wrap
  ASSERT_LT(t10, t);
  EXPECT_EQ(l.recordFail(0x42, t10), AUTH_EVENT_PREFIX_BLOCK);
  EXPECT_TRUE(l.prefixBlocked(0x42, t10 + 10 * MIN - 1));
  EXPECT_FALSE(l.prefixBlocked(0x42, t10 + 10 * MIN));

  // a pause running across the wrap
  AuthLimiter g;
  uint32_t s = 0xFFFFFFFFu - 1000;
  for (int i = 0; i < 31; i++) g.recordFail((uint8_t)i, s + i * 10);
  EXPECT_TRUE(g.globalPaused(s + 300 + 5 * MIN));    // wrapped
  EXPECT_FALSE(g.globalPaused(s + 300 + 10 * MIN));
}

TEST(HamAdmin, U14_StateNotKeptOverRestart) {
  // documented choice: RAM only, a restart starts with an empty state
  AuthLimiter l;
  for (int i = 0; i < 10; i++) l.recordFail(0x42, 1000 + i);
  ASSERT_TRUE(l.prefixBlocked(0x42, 2000));
  l.reset();
  EXPECT_FALSE(l.prefixBlocked(0x42, 2000));
  EXPECT_EQ(l.getNumPrefixBlocks(), 0u);
}

TEST(HamAdmin, U14_FailuresDuringPauseStayInWindow) {
  AuthLimiter l;
  uint32_t t = 1000;
  for (int i = 0; i < 31; i++) l.recordFail((uint8_t)i, t++);
  ASSERT_TRUE(l.globalPaused(t));
  // other failures during the pause (e.g. RESPONSE with bad tag) are recorded
  for (int i = 0; i < 31; i++) l.recordFail((uint8_t)(0x40 + i), t + 9 * MIN + i);
  uint32_t end = 1000 + 30 + 10 * MIN;
  EXPECT_FALSE(l.globalPaused(end + 31));
  // ongoing attack: the next failure right after the pause starts a new pause
  EXPECT_EQ(l.recordFail(0x99, end + 40), AUTH_EVENT_GLOBAL_PAUSE);
  EXPECT_EQ(l.getNumGlobalPauses(), 2u);
}
