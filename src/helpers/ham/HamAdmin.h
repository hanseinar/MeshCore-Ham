#pragma once

/*
 * Remote administration rules for MeshCore amateur radio mode (spec 2.3, 2.4, 4.4).
 * Pure code, no Arduino and no file system, so it is unit tested on the host
 * (test_ham_admin). The repeater (examples/simple_repeater) and Mesh (MeshHam.cpp) call it.
 *
 *  - adminReplayCheck(): replay protection per admin key (spec 4.4)
 *  - AdminTsTable:       last accepted admin timestamp per key, serialised for flash (spec 2.4)
 *  - AuthLimiter:        HMAC failure lockout per sender prefix and in total (spec 2.3)
 */

#include <stdint.h>
#include <stddef.h>

namespace mesh {
namespace ham {

// ---------------------------------------------------------------------------------------------
// Replay protection for admin CLI commands (spec 4.4)
// ---------------------------------------------------------------------------------------------

enum AdminVerdict : uint8_t {
  ADMIN_EXECUTE = 0,   // higher timestamp: new command, execute it
  ADMIN_RETRY,         // same timestamp and same text: a retry, send ACK only (no execute, no reply)
  ADMIN_REJECT,        // lower timestamp, same timestamp with other text, or timestamp 0
};

/**
 * \brief  Spec 4.4. 'last_ts' is the last accepted timestamp from this admin key (kept in flash),
 *         'last_hash' the command hash of that command (RAM only, so 'hash_valid' is false after
 *         a restart). Timestamp 0 is always rejected: 0 means 'local' in the CLI.
 */
AdminVerdict adminReplayCheck(uint32_t last_ts, uint32_t last_hash, bool hash_valid,
                              uint32_t ts, uint32_t hash);

/** \brief  First 4 bytes of SHA-256 over the command text, little-endian (spec 4.4). */
uint32_t adminCommandHash(const char* text, size_t len);

// ---------------------------------------------------------------------------------------------
// Stored admin timestamps (spec 2.4). One entry per full public key.
// ---------------------------------------------------------------------------------------------

#define HAM_ADMIN_TS_MAX       32                    // same as MAX_CLIENTS in ClientACL
#define HAM_ADMIN_TS_KEY_SIZE  32
#define HAM_ADMIN_TS_REC_SIZE  (HAM_ADMIN_TS_KEY_SIZE + 4)
#define HAM_ADMIN_TS_HDR_SIZE  6                     // magic "HAT1"(4) + count(1) + reserved(1)
#define HAM_ADMIN_TS_SUM_SIZE  4                     // SHA-256 of header and records, first 4 bytes
#define HAM_ADMIN_TS_BUF_MAX   (HAM_ADMIN_TS_HDR_SIZE + HAM_ADMIN_TS_MAX * HAM_ADMIN_TS_REC_SIZE + HAM_ADMIN_TS_SUM_SIZE)

enum AdminTsLoad : uint8_t {
  ADMIN_TS_LOADED = 0,   // valid data
  ADMIN_TS_EMPTY,        // no data (no file yet)
  ADMIN_TS_CORRUPT,      // bad magic, length or checksum: nothing loaded
};

class AdminTsTable {
  struct Entry { uint8_t key[HAM_ADMIN_TS_KEY_SIZE]; uint32_t ts; };
  Entry entries[HAM_ADMIN_TS_MAX];
  int count;

public:
  AdminTsTable() { clear(); }
  void clear();
  int getCount() const { return count; }

  /** \brief  Stored timestamp for 'key' (32 bytes), 0 if none. */
  uint32_t get(const uint8_t* key) const;

  /**
   * \brief  Store 'ts' for 'key'. Returns false if the table is full (32 entries, which cannot
   *         happen while only keys in the ACL are stored: the ACL has 32 places).
   */
  bool set(const uint8_t* key, uint32_t ts);

  /** \brief  Remove 'key'. Returns true if it was there. */
  bool remove(const uint8_t* key);

  /**
   * \brief  Keep only entries for which keep(key, ctx) is true (keys no longer admin in the ACL).
   *         Returns the number removed.
   */
  int retain(bool (*keep)(const uint8_t* key, void* ctx), void* ctx);

  /** \brief  Serialise: header, records, checksum. Returns the length written (<= buf_size), 0 if buf too small. */
  size_t serialise(uint8_t* buf, size_t buf_size) const;

  /** \brief  Load from 'buf'. Anything but ADMIN_TS_LOADED leaves the table empty. */
  AdminTsLoad deserialise(const uint8_t* buf, size_t len);
};

// ---------------------------------------------------------------------------------------------
// HMAC failure lockout (spec 2.3)
// ---------------------------------------------------------------------------------------------
//   - 10 packets with a wrong HMAC from the same sender prefix within 10 minutes: HMAC packets
//     from that prefix are ignored (not checked, not processed, forwarded as usual) for 10 minutes.
//   - more than 30 wrong HMACs from all senders together within 10 minutes: admin and request
//     packets are not checked for 10 minutes.
// State is RAM only and starts empty after a restart (spec 8.1 U14, documented choice).
// Time is the node's millisecond counter; wrap-around of the 32-bit value is handled.

#define HAM_AUTH_PREFIX_LIMIT   10
#define HAM_AUTH_GLOBAL_LIMIT   30          // more than this many triggers the pause
#define HAM_AUTH_WINDOW_MS      600000UL    // 10 minutes
#define HAM_AUTH_BLOCK_MS       600000UL    // 10 minutes
#define HAM_AUTH_PREFIX_SLOTS   8

enum AuthEvent : uint8_t {
  AUTH_EVENT_NONE         = 0,
  AUTH_EVENT_PREFIX_BLOCK = 1,   // a sender prefix was blocked by this failure
  AUTH_EVENT_GLOBAL_PAUSE = 2,   // the total limit was passed by this failure
};

class AuthLimiter {
  struct Slot {
    bool used;
    uint8_t prefix;
    uint8_t n;                                  // failures in 'times' (ring)
    uint8_t head;
    uint64_t times[HAM_AUTH_PREFIX_LIMIT];
    uint64_t blocked_until;                     // 0 = not blocked
    uint64_t last_fail;
  };
  Slot slots[HAM_AUTH_PREFIX_SLOTS];
  uint64_t g_times[HAM_AUTH_GLOBAL_LIMIT + 1];
  uint8_t g_n, g_head;
  uint64_t g_paused_until;

  uint64_t now64;        // extended clock
  uint32_t last_ms;
  bool clock_started;

  uint32_t n_prefix_blocks, n_global_pauses, n_ignored, n_untracked;

  uint64_t extend(uint32_t now_ms);
  Slot* find(uint8_t prefix);

public:
  AuthLimiter() { reset(); }
  void reset();

  /** \brief  True while HMAC packets from this sender prefix are to be ignored. */
  bool prefixBlocked(uint8_t prefix, uint32_t now_ms);

  /** \brief  True while admin and request packets are not checked (total limit). */
  bool globalPaused(uint32_t now_ms);

  /**
   * \brief  Record one wrong HMAC from 'prefix'. Returns AuthEvent bits for what this
   *         failure triggered, so the caller can log it.
   */
  uint8_t recordFail(uint8_t prefix, uint32_t now_ms);

  /** \brief  Count a packet that was ignored because of a block or pause. */
  void noteIgnored() { n_ignored++; }

  /** \brief  Number of prefixes blocked right now. */
  int numBlockedNow(uint32_t now_ms);

  uint32_t getNumPrefixBlocks() const { return n_prefix_blocks; }
  uint32_t getNumGlobalPauses() const { return n_global_pauses; }
  uint32_t getNumIgnored() const { return n_ignored; }
  uint32_t getNumUntracked() const { return n_untracked; }   // failures not tracked per prefix: all slots blocked
};

}  // namespace ham
}  // namespace mesh
