#include "HamCompanion.h"
#include "HamCrypto.h"
#include <MeshCore.h>
#include <string.h>

namespace mesh {
namespace ham {

CmdClass companionCmdClass(uint8_t cmd, size_t len) {
  switch (cmd) {
    // spec 7.5: never in ham mode (arbitrary packets, RAW_CUSTOM)
    case 25:   // CMD_SEND_RAW_DATA
    case 65:   // CMD_SEND_RAW_PACKET
      return CMD_REJECT;

    // spec 7.5 column "Sender" = ja
    case 2:    // CMD_SEND_TXT_MSG
    case 3:    // CMD_SEND_CHANNEL_TXT_MSG
    case 7:    // CMD_SEND_SELF_ADVERT
    case 16:   // CMD_SHARE_CONTACT
    case 26:   // CMD_SEND_LOGIN
    case 27:   // CMD_SEND_STATUS_REQ
    case 36:   // CMD_SEND_TRACE_PATH
    case 50:   // CMD_SEND_BINARY_REQ
    case 52:   // CMD_SEND_PATH_DISCOVERY_REQ
    case 55:   // CMD_SEND_CONTROL_DATA
    case 57:   // CMD_SEND_ANON_REQ
    case 62:   // CMD_SEND_CHANNEL_DATA
      return CMD_TX;
    case 39:   // CMD_SEND_TELEMETRY_REQ: 4 bytes = own (local) telemetry, longer = request over radio
      return len == 4 ? CMD_LOCAL : CMD_TX;

    default:   // everything else is local (BLE/USB) or unknown (refused as today)
      return CMD_LOCAL;
  }
}

size_t translateAnonReq(const uint8_t* in, size_t in_len, uint8_t* out, size_t out_size) {
  if (in == NULL || in_len == 0 || out == NULL || out_size == 0) return 0;
  uint8_t t = in[0];
  if (t == 0 || t >= 0x20) {          // VER_1 login: blank or password text
    out[0] = HAM_ANON_LOGIN;          // the password is dropped, never sent on air (spec 4.2)
    return 1;
  }
  if (t == HAM_ANON_REGIONS || t == HAM_ANON_OWNER || t == HAM_ANON_CLOCK) {
    if (in_len > out_size) return 0;
    memcpy(out, in, in_len);
    return in_len;
  }
  return 0;                           // unknown type
}

size_t maxDmTextBytes(size_t op_block_len, bool attempt_tail) {
  size_t overhead = op_block_len + 2 + HAM_HMAC_SIZE + 4 + 1 + (attempt_tail ? 2 : 0);
  return overhead >= MAX_PACKET_PAYLOAD ? 0 : MAX_PACKET_PAYLOAD - overhead;
}

size_t utf8CutLen(const char* text, size_t len, size_t max) {
  if (len <= max) return len;
  size_t n = max;
  // step back over continuation bytes (10xxxxxx) so a sequence is not split
  while (n > 0 && (((uint8_t)text[n]) & 0xC0) == 0x80) n--;
  return n;
}

bool nameHasCallsign(const char* name, bool may_include_position, const HamRegion& reg, Callsign* out) {
  Callsign cs;
  size_t limit = may_include_position ? 23 : 31;   // same as advertNameLimit() in HamPolicy.h
  bool ok = name != NULL && fromNodeName(name, limit, reg, cs);
  if (ok && out) *out = cs;
  return ok;
}

}
}
