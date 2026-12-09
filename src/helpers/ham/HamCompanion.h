#pragma once

/*
 * Companion rules for MeshCore amateur radio mode (spec 3.3, 4.2, 6.4, 7.5).
 * Pure functions, no Arduino, so they are unit tested on the host (test_ham_companion).
 * The companion (examples/companion_radio) and BaseChatMesh call these.
 */

#include <stdint.h>
#include <stddef.h>
#include "HamRegion.h"
#include "HamCallsign.h"

namespace mesh {
namespace ham {

/** ANON_REQ type field after the timestamp (spec 1.4, 6.4) */
#define HAM_ANON_LOGIN    0x00   // login without password
#define HAM_ANON_REGIONS  0x01
#define HAM_ANON_OWNER    0x02
#define HAM_ANON_CLOCK    0x03

/** How the companion treats a command frame code from the app (spec 7.5) */
enum CmdClass : uint8_t {
  CMD_LOCAL = 0,   // nothing is transmitted on air: handled as today
  CMD_TX,          // can lead to a transmission: needs a callsign and radio settings inside the segment
  CMD_REJECT,      // never allowed in ham mode (raw data, raw packet)
};

/**
 * \brief  Class of a companion command (spec 7.5, column "Sender").
 * \param  cmd  first byte of the command frame
 * \param  len  frame length (CMD_SEND_TELEMETRY_REQ with len 4 is the local 'self' request)
 */
CmdClass companionCmdClass(uint8_t cmd, size_t len);

/**
 * \brief  Translate the data of CMD_SEND_ANON_REQ / a login from the app's VER_1 format to the
 *         explicit VER_4 type field (spec 6.4). Password text is never passed on.
 *           in[0] == 0 or >= 0x20 (blank or password text, i.e. a login) -> { 0x00 }
 *           in[0] == 0x01, 0x02, 0x03 (regions, owner, clock)            -> unchanged
 *           anything else, or in_len == 0                                -> refused
 * \returns number of bytes written to 'out', 0 = refused (or out too small)
 */
size_t translateAnonReq(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_size);

/**
 * \brief  Largest DM text (TXT_MSG) in bytes that fits the payload limit (spec 1.6):
 *         MAX_PACKET_PAYLOAD - OP - dest/src(2) - HMAC(6) - timestamp(4) - flags(1)
 *         - 2 more when the attempt number is put after the text (attempt > 3).
 */
size_t maxDmTextBytes(size_t op_block_len, bool attempt_tail);

/**
 * \brief  Cut 'len' bytes of UTF-8 text down to at most 'max' bytes without splitting a
 *         multi-byte sequence.
 * \returns the new length (<= max, <= len)
 */
size_t utf8CutLen(const char* text, size_t len, size_t max);

/**
 * \brief  Spec 3.2/3.3: true if 'name' has a valid own callsign inside the part an advert
 *         sends (31 bytes, 23 when the advert can carry a position).
 */
bool nameHasCallsign(const char* name, bool may_include_position, const HamRegion& reg, Callsign* out = NULL);

}
}
