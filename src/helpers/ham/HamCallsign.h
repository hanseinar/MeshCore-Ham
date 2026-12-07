#pragma once

/*
 * Callsigns in MeshCore amateur radio mode (spec chapter 1.2 and 3).
 *
 * On-air callsign block:
 *   lenssid  1 byte   bits 0-3: number of characters (3..12)
 *                     bits 4-7: SSID / node id (0..15, 0 = none)
 *   call     len      ASCII A-Z, 0-9 and '/', no terminator
 *
 * "Valid" always means syntactically valid. Firmware cannot know whether a
 * callsign is actually assigned; that is the operator's responsibility.
 */

#include <stdint.h>
#include <stddef.h>
#include "HamRegion.h"

#define HAM_CALL_MIN_LEN      3
#define HAM_CALL_MAX_LEN     12
#define HAM_CALL_BLOCK_MAX   (1 + HAM_CALL_MAX_LEN)
#define HAM_SSID_MAX         15

namespace mesh {
namespace ham {

struct Callsign {
  char call[HAM_CALL_MAX_LEN + 1];   // NUL-terminated, upper case
  uint8_t ssid;                       // 0..15
};

/**
 * \brief  Write a callsign block.
 * \returns number of bytes written (1 + len), or 0 if 'cs' is not encodable
 *          (length, characters or SSID out of range).
 */
size_t encodeBlock(const Callsign& cs, uint8_t* out, size_t out_size);

/**
 * \brief  Read a callsign block from received data.
 * \returns number of bytes consumed, or 0 if the block is invalid or truncated.
 *          Only upper case A-Z, 0-9 and '/' are accepted on air.
 */
size_t decodeBlock(const uint8_t* in, size_t avail, Callsign& cs);

/**
 * \brief  General ITU RR 19.68 structure, used for RECEIVED callsigns
 *         (foreign guests and border stations must be accepted):
 *         [LOC/] PREFIX DIGIT SUFFIX
 *         LOC    1-3 chars A-Z/0-9, at least one letter (optional)
 *         PREFIX 1-2 chars A-Z/0-9, at least one letter
 *         DIGIT  0-9
 *         SUFFIX 1-4 chars A-Z/0-9, last char a letter
 *         Upper case only. No SSID in 'call'.
 */
bool isValidItu(const char* call);

/** \brief  Norwegian profile check of the node's own callsign (spec 3.4) */
bool isValidNorwegian(const char* call);

/**
 * \brief  Find the node's callsign in its node name (spec 3.2).
 *         The callsign is the first whole word (space separated) within the
 *         first 'max_name_bytes' bytes of 'name' (the part an advert actually
 *         sends) that is a valid callsign for 'reg', optionally followed by
 *         "-N" (SSID 1..15, no leading zero). Case is ignored in the name;
 *         the result is upper case.
 * \returns true if found.
 */
bool fromNodeName(const char* name, size_t max_name_bytes, const HamRegion& reg, Callsign& out);

}
}
