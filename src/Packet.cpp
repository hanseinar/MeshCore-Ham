#include "Packet.h"
#include <string.h>
#include <SHA256.h>

namespace mesh {

Packet::Packet() {
  header = 0;
  path_len = 0;
  payload_len = 0;
#ifdef HAM_MODE
  stn_len = 0;
#endif
}

bool Packet::isValidPathLen(uint8_t path_len) {
  uint8_t hash_count = path_len & 63;
  uint8_t hash_size = (path_len >> 6) + 1;
  if (hash_size == 4) return false;  // Reserved for future
  return hash_count*hash_size <= MAX_PATH_SIZE;
}

size_t Packet::writePath(uint8_t* dest, const uint8_t* src, uint8_t path_len) {
  uint8_t hash_count = path_len & 63;
  uint8_t hash_size = (path_len >> 6) + 1;
  size_t len = hash_count*hash_size;
  if (len > MAX_PATH_SIZE) {
    MESH_DEBUG_PRINTLN("Packet::copyPath, invalid path_len=%d", (uint32_t)path_len);
    return 0;   // Error
  }
  memcpy(dest, src, len);
  return len;
}

uint8_t Packet::copyPath(uint8_t* dest, const uint8_t* src, uint8_t path_len) {
  writePath(dest, src, path_len);
  return path_len;
}

#ifdef HAM_MODE
bool Packet::isHamPayloadType(uint8_t type) {
  return type <= PAYLOAD_TYPE_CONTROL;   // 0x00..0x0B; 0x0C-0x0E unknown, 0x0F RAW_CUSTOM
}

int Packet::getFrameLengthWith(int stn_block_len) const {
  return 2 + (hasTransportCodes() ? 4 : 0) + getPathByteLen() + stn_block_len + payload_len;
}

int Packet::getRawLength() const {
  return getFrameLengthWith(stn_len > 0 ? stn_len : 1);
}
#else
int Packet::getRawLength() const {
  return 2 + getPathByteLen() + payload_len + (hasTransportCodes() ? 4 : 0);
}
#endif

void Packet::calculatePacketHash(uint8_t* hash) const {
  SHA256 sha;
  uint8_t t = getPayloadType();
  sha.update(&t, 1);
  if (t == PAYLOAD_TYPE_TRACE) {
    sha.update(&path_len, sizeof(path_len));   // CAVEAT: TRACE packets can revisit same node on return path
  }
  sha.update(payload, payload_len);
  sha.finalize(hash, MAX_HASH_SIZE);
}

#ifdef HAM_MODE
uint8_t Packet::writeTo(uint8_t dest[]) const {
  if (getRawLength() > MAX_TRANS_UNIT || payload_len > MAX_PACKET_PAYLOAD || !isValidPathLen(path_len)) return 0;
  int i = 0;
  dest[i++] = header;
  if (hasTransportCodes()) {
    memcpy(&dest[i], &transport_codes[0], 2); i += 2;
    memcpy(&dest[i], &transport_codes[1], 2); i += 2;
  }
  dest[i++] = path_len;
  i += writePath(&dest[i], path, path_len);
  if (stn_len > 0) {
    memcpy(&dest[i], stn, stn_len); i += stn_len;
  } else {
    dest[i++] = 0;   // empty STN block: rejected by every receiver
  }
  memcpy(&dest[i], payload, payload_len); i += payload_len;
  return (uint8_t) i;
}

// reads and checks one callsign block (STN or OP): length 3..12, A-Z 0-9 '/', ITU structure (spec 1.2, 3.4)
static size_t readHamCallBlock(const uint8_t* src, size_t avail) {
  ham::Callsign cs;
  size_t n = ham::decodeBlock(src, avail, cs);
  if (n == 0 || !ham::isValidItu(cs.call)) return 0;
  return n;
}

bool Packet::readFrom(const uint8_t src[], uint8_t len) {
  int i = 0;
  if (len < 1) return false;
  header = src[i++];
  if (getPayloadVer() != HAM_PAYLOAD_VER) return false;
  if (!isHamPayloadType(getPayloadType())) return false;

  if (hasTransportCodes()) {
    if (i + 4 > len) return false;
    memcpy(&transport_codes[0], &src[i], 2); i += 2;
    memcpy(&transport_codes[1], &src[i], 2); i += 2;
  } else {
    transport_codes[0] = transport_codes[1] = 0;
  }

  if (i + 1 > len) return false;
  path_len = src[i++];
  if (!isValidPathLen(path_len)) return false;
  uint8_t bl = getPathByteLen();
  if (i + bl > len) return false;
  memcpy(path, &src[i], bl); i += bl;

  size_t n = readHamCallBlock(&src[i], len - i);
  if (n == 0) return false;   // STN missing, invalid or truncated
  memcpy(stn, &src[i], n); stn_len = (uint8_t) n; i += n;

  if (i >= len) return false;   // no payload
  payload_len = len - i;
  if (payload_len > MAX_PACKET_PAYLOAD) return false;
  if (readHamCallBlock(&src[i], payload_len) == 0) return false;   // OP missing, invalid or truncated
  memcpy(payload, &src[i], payload_len);
  return true;
}
#else
uint8_t Packet::writeTo(uint8_t dest[]) const {
  uint8_t i = 0;
  dest[i++] = header;
  if (hasTransportCodes()) {
    memcpy(&dest[i], &transport_codes[0], 2); i += 2;
    memcpy(&dest[i], &transport_codes[1], 2); i += 2;
  }
  dest[i++] = path_len;
  i += writePath(&dest[i], path, path_len);
  memcpy(&dest[i], payload, payload_len); i += payload_len;
  return i;
}

bool Packet::readFrom(const uint8_t src[], uint8_t len) {
  uint8_t i = 0;
  header = src[i++];
  if (hasTransportCodes()) {
    memcpy(&transport_codes[0], &src[i], 2); i += 2;
    memcpy(&transport_codes[1], &src[i], 2); i += 2;
  } else {
    transport_codes[0] = transport_codes[1] = 0;
  }
  path_len = src[i++];
  if (!isValidPathLen(path_len)) return false;   // bad encoding

  uint8_t bl = getPathByteLen();
  memcpy(path, &src[i], bl); i += bl;

  if (i >= len) return false;   // bad encoding
  payload_len = len - i;
  if (payload_len > sizeof(payload)) return false;  // bad encoding
  memcpy(payload, &src[i], payload_len); //i += payload_len;
  return true;   // success
}

#endif

}
