// Amateur radio mode (HAM_MODE) payload handling for Mesh: spec chapter 1.4, 2.3 and 2.4.
//
// Every payload starts with the OP block (callsign of the node that made the packet).
// Nothing is encrypted. Packets to a peer carry a 6-byte HMAC tag, channel packets a 2-byte
// channel MAC, adverts an Ed25519 signature that also covers OP.
//
//   tag = HMAC-SHA256(K, (header & 0xFC) || payload without the tag field)[0..N-1]
//   K_dm   = HMAC-SHA256(S,   "MC-HAM-1 dm")     REQ, RESPONSE, TXT_MSG, PATH, ANON_REQ   N = 6
//   K_chan = HMAC-SHA256(PSK, "MC-HAM-1 chan")   GRP_TXT, GRP_DATA                        N = 2
//
// Payload after OP (spec 1.4):
//   REQ/RESPONSE/TXT_MSG  dest(1) src(1) HMAC(6) data            (data = timestamp(4) ... from caller)
//   PATH                  dest(1) src(1) HMAC(6) path_len(1) path extra_type(1) extra
//   ANON_REQ              dest(1) pubkey(32) HMAC(6) data
//   GRP_TXT/GRP_DATA      chan_hash(1) chan_MAC(2) sender(2) data
//   ADVERT                pubkey(32) timestamp(4) signature(64) app_data
//                         signed message = OP || pubkey || timestamp || app_data
//   ACK                   ack(4 or 6)
//   TRACE                 tag(4) auth(4) flags(1) path hashes
//   MULTIPART             (remaining<<4 | type)(1) data
//   CONTROL               data
//
// Replay protection (spec 2.4) is unchanged from VER_1: timestamps are part of 'data' and
// handled by the layers above; PATH without extra carries 4 random bytes; every packet is
// processed at most once through the duplicate table (wasSeen/markSeen).

#ifdef HAM_MODE

#include "Mesh.h"
#include "helpers/ham/HamCrypto.h"

namespace mesh {

#define HAM_DM_HDR     (2 + HAM_HMAC_SIZE)          // dest, src, tag
#define HAM_ANON_HDR   (1 + PUB_KEY_SIZE + HAM_HMAC_SIZE)
#define HAM_GRP_HDR    (1 + HAM_CHAN_MAC_SIZE + 2)  // chan hash, chan MAC, sender prefix
#define HAM_ADV_HDR    (PUB_KEY_SIZE + 4 + SIGNATURE_SIZE)
#define HAM_TRACE_HDR  9

// tag over (header & 0xFC) || payload, leaving out payload[tag_ofs .. tag_ofs+n)
static void packetTag(const uint8_t* key, const Packet* p, int tag_ofs, int n, uint8_t* out) {
  ham::hmacTag(key, p->header & 0xFC,
               p->payload, tag_ofs,
               &p->payload[tag_ofs + n], p->payload_len - tag_ofs - n,
               out, n);
}

static bool checkTag(const uint8_t* key, const Packet* p, int tag_ofs, int n) {
  uint8_t t[HAM_HMAC_SIZE];
  packetTag(key, p, tag_ofs, n, t);
  return ham::ctEqual(t, &p->payload[tag_ofs], n);
}

static void chanKey(const GroupChannel& ch, uint8_t* k) {
  // GroupChannel::secret is the PSK zero-padded to 32 bytes. As an HMAC key that is identical
  // to the 16-byte PSK (spec 1a.2), so the full buffer is used for both key sizes.
  ham::deriveChanKey(ch.secret, sizeof(ch.secret), k);
}

// copies 'len' bytes into a zero-filled buffer of MAX_PACKET_PAYLOAD + 1, so callers can
// terminate text with data[len] = 0 and read a little past the end as before (VER_1 data
// was zero-padded to the AES block size).
static void copyBody(uint8_t* dest, const uint8_t* src, size_t len) {
  memset(dest, 0, MAX_PACKET_PAYLOAD + 1);
  memcpy(dest, src, len);
}

// ---------------------------------------------------------------- create

Packet* Mesh::hamNewPacket(uint8_t type, const uint8_t* op, uint8_t op_len, size_t body_len) {
  if (op_len == 0) {
    MESH_DEBUG_PRINTLN("%s Mesh: no callsign, packet not created", getLogDateTime());
    return NULL;   // spec 3.3: without a callsign the node sends nothing
  }
  if (op_len + body_len > MAX_PACKET_PAYLOAD) return NULL;

  Packet* packet = obtainNewPacket();
  if (packet == NULL) {
    MESH_DEBUG_PRINTLN("%s Mesh: error, packet pool empty", getLogDateTime());
    return NULL;
  }
  packet->header = (HAM_PAYLOAD_VER << PH_VER_SHIFT) | (type << PH_TYPE_SHIFT);  // ROUTE_TYPE_* set later
  memcpy(packet->payload, op, op_len);
  packet->payload_len = op_len;
  return packet;
}

Packet* Mesh::createAdvert(const LocalIdentity& id, const uint8_t* app_data, size_t app_data_len) {
  if (app_data_len > MAX_ADVERT_DATA_SIZE) return NULL;

  Packet* packet = hamNewPacket(PAYLOAD_TYPE_ADVERT, ham_stn, ham_stn_len, HAM_ADV_HDR + app_data_len);
  if (packet == NULL) return NULL;

  int len = packet->payload_len;
  memcpy(&packet->payload[len], id.pub_key, PUB_KEY_SIZE); len += PUB_KEY_SIZE;
  uint32_t emitted_timestamp = _rtc->getCurrentTime();
  memcpy(&packet->payload[len], &emitted_timestamp, 4); len += 4;
  int sig_ofs = len; len += SIGNATURE_SIZE;
  if (app_data_len > 0) memcpy(&packet->payload[len], app_data, app_data_len);
  len += app_data_len;
  packet->payload_len = len;

  // signed message: payload without the signature field = OP || pubkey || timestamp || app_data
  uint8_t message[HAM_CALL_BLOCK_MAX + PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE];
  int msg_len = 0;
  memcpy(message, packet->payload, sig_ofs); msg_len += sig_ofs;
  memcpy(&message[msg_len], &packet->payload[sig_ofs + SIGNATURE_SIZE], app_data_len); msg_len += app_data_len;
  id.sign(&packet->payload[sig_ofs], message, msg_len);

  return packet;
}

Packet* Mesh::createPathReturn(const uint8_t* dest_hash, const uint8_t* secret, const uint8_t* path, uint8_t path_len, uint8_t extra_type, const uint8_t*extra, size_t extra_len) {
  if (!Packet::isValidPathLen(path_len)) return NULL;
  uint8_t path_hash_size = (path_len >> 6) + 1;
  uint8_t path_hash_count = path_len & 63;
  size_t path_bytes = path_hash_count * path_hash_size;
  size_t body = HAM_DM_HDR + 1 + path_bytes + 1 + (extra_len > 0 ? extra_len : 4);

  Packet* packet = hamNewPacket(PAYLOAD_TYPE_PATH, ham_stn, ham_stn_len, body);
  if (packet == NULL) return NULL;

  int len = packet->payload_len;
  memcpy(&packet->payload[len], dest_hash, PATH_HASH_SIZE); len += PATH_HASH_SIZE;  // dest hash
  len += self_id.copyHashTo(&packet->payload[len]);  // src hash
  int tag_ofs = len; len += HAM_HMAC_SIZE;

  packet->payload[len++] = path_len;
  if (path_bytes > 0) memcpy(&packet->payload[len], path, path_bytes);
  len += path_bytes;
  if (extra_len > 0) {
    packet->payload[len++] = extra_type;
    memcpy(&packet->payload[len], extra, extra_len); len += extra_len;
  } else {
    packet->payload[len++] = 0xFF;  // no extra: 4 random bytes make the packet hash unique (spec 1.4, 2.4)
    getRNG()->random(&packet->payload[len], 4); len += 4;
  }
  packet->payload_len = len;

  uint8_t k[HAM_KEY_SIZE];
  ham::deriveDmKey(secret, k);
  packetTag(k, packet, tag_ofs, HAM_HMAC_SIZE, &packet->payload[tag_ofs]);
  memset(k, 0, sizeof(k));
  return packet;
}

Packet* Mesh::createDatagram(uint8_t type, const Identity& dest, const uint8_t* secret, const uint8_t* data, size_t data_len) {
  if (!(type == PAYLOAD_TYPE_TXT_MSG || type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_RESPONSE)) return NULL;
  if (data_len == 0) return NULL;

  Packet* packet = hamNewPacket(type, ham_stn, ham_stn_len, HAM_DM_HDR + data_len);
  if (packet == NULL) return NULL;

  int len = packet->payload_len;
  len += dest.copyHashTo(&packet->payload[len]);     // dest hash
  len += self_id.copyHashTo(&packet->payload[len]);  // src hash
  int tag_ofs = len; len += HAM_HMAC_SIZE;
  memcpy(&packet->payload[len], data, data_len); len += data_len;
  packet->payload_len = len;

  uint8_t k[HAM_KEY_SIZE];
  ham::deriveDmKey(secret, k);
  packetTag(k, packet, tag_ofs, HAM_HMAC_SIZE, &packet->payload[tag_ofs]);
  memset(k, 0, sizeof(k));
  return packet;
}

Packet* Mesh::createAnonDatagram(uint8_t type, const LocalIdentity& sender, const Identity& dest, const uint8_t* secret, const uint8_t* data, size_t data_len) {
  if (type != PAYLOAD_TYPE_ANON_REQ || data_len == 0) return NULL;

  Packet* packet = hamNewPacket(type, ham_stn, ham_stn_len, HAM_ANON_HDR + data_len);
  if (packet == NULL) return NULL;

  int len = packet->payload_len;
  len += dest.copyHashTo(&packet->payload[len]);  // dest hash
  memcpy(&packet->payload[len], sender.pub_key, PUB_KEY_SIZE); len += PUB_KEY_SIZE;
  int tag_ofs = len; len += HAM_HMAC_SIZE;
  memcpy(&packet->payload[len], data, data_len); len += data_len;
  packet->payload_len = len;

  uint8_t k[HAM_KEY_SIZE];
  ham::deriveDmKey(secret, k);
  packetTag(k, packet, tag_ofs, HAM_HMAC_SIZE, &packet->payload[tag_ofs]);
  memset(k, 0, sizeof(k));
  return packet;
}

Packet* Mesh::createGroupDatagram(uint8_t type, const GroupChannel& channel, const uint8_t* data, size_t data_len) {
  if (!(type == PAYLOAD_TYPE_GRP_TXT || type == PAYLOAD_TYPE_GRP_DATA) || data_len == 0) return NULL;

  Packet* packet = hamNewPacket(type, ham_stn, ham_stn_len, HAM_GRP_HDR + data_len);
  if (packet == NULL) return NULL;

  int len = packet->payload_len;
  memcpy(&packet->payload[len], channel.hash, PATH_HASH_SIZE); len += PATH_HASH_SIZE;
  int tag_ofs = len; len += HAM_CHAN_MAC_SIZE;
  memcpy(&packet->payload[len], self_id.pub_key, 2); len += 2;   // sender prefix, for traceability
  memcpy(&packet->payload[len], data, data_len); len += data_len;
  packet->payload_len = len;

  uint8_t k[HAM_KEY_SIZE];
  chanKey(channel, k);
  packetTag(k, packet, tag_ofs, HAM_CHAN_MAC_SIZE, &packet->payload[tag_ofs]);
  memset(k, 0, sizeof(k));
  return packet;
}

Packet* Mesh::hamCreateAck(const uint8_t* op, uint8_t op_len, const uint8_t* ack, uint8_t len) {
  Packet* packet = hamNewPacket(PAYLOAD_TYPE_ACK, op, op_len, len);
  if (packet == NULL) return NULL;
  memcpy(&packet->payload[op_len], ack, len);
  packet->payload_len = op_len + len;
  return packet;
}

Packet* Mesh::hamCreateMultiAck(const uint8_t* op, uint8_t op_len, const uint8_t* ack, uint8_t len, uint8_t remaining) {
  Packet* packet = hamNewPacket(PAYLOAD_TYPE_MULTIPART, op, op_len, 1 + len);
  if (packet == NULL) return NULL;
  packet->payload[op_len] = (remaining << 4) | PAYLOAD_TYPE_ACK;
  memcpy(&packet->payload[op_len + 1], ack, len);
  packet->payload_len = op_len + 1 + len;
  return packet;
}

Packet* Mesh::createAck(const uint8_t* ack, uint8_t len) {
  return hamCreateAck(ham_stn, ham_stn_len, ack, len);
}

Packet* Mesh::createMultiAck(const uint8_t* ack, uint8_t len, uint8_t remaining) {
  return hamCreateMultiAck(ham_stn, ham_stn_len, ack, len, remaining);
}

Packet* Mesh::createRawData(const uint8_t* data, size_t len) {
  MESH_DEBUG_PRINTLN("%s Mesh::createRawData(): RAW_CUSTOM not allowed in amateur mode", getLogDateTime());
  return NULL;   // spec 1.4
}

Packet* Mesh::createTrace(uint32_t tag, uint32_t auth_code, uint8_t flags) {
  Packet* packet = hamNewPacket(PAYLOAD_TYPE_TRACE, ham_stn, ham_stn_len, HAM_TRACE_HDR);
  if (packet == NULL) return NULL;
  int i = packet->payload_len;
  memcpy(&packet->payload[i], &tag, 4); i += 4;
  memcpy(&packet->payload[i], &auth_code, 4); i += 4;
  packet->payload[i++] = flags;
  packet->payload_len = i;  // NOTE: path will be appended to payload[] later
  return packet;
}

Packet* Mesh::createControlData(const uint8_t* data, size_t len) {
  if (len == 0) return NULL;
  Packet* packet = hamNewPacket(PAYLOAD_TYPE_CONTROL, ham_stn, ham_stn_len, len);
  if (packet == NULL) return NULL;
  memcpy(&packet->payload[packet->payload_len], data, len);
  packet->payload_len += len;
  return packet;
}

// ---------------------------------------------------------------- receive

// CONTROL handlers (repeater, companion UI) read pkt->payload[0..]. They get a copy with the
// OP block removed, so they see the same layout as in VER_1.
void Mesh::hamControlRecv(const Packet* pkt) {
  uint8_t op = pkt->getHamOpLen();
  Packet tmp = *pkt;
  tmp.payload_len = pkt->payload_len - op;
  memcpy(tmp.payload, &pkt->payload[op], tmp.payload_len);
  onControlDataRecv(&tmp);
}

// Spec 2.3, HMAC failure lockout. 'prefix' is the 1-byte sender address (src, or the first byte
// of the public key in ANON_REQ). Called before any HMAC or ECDH work.
bool Mesh::hamAuthIgnored(uint8_t type, uint8_t prefix) {
  uint32_t now = _ms->getMillis();
  bool covered = type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_ANON_REQ
              || (type == PAYLOAD_TYPE_TXT_MSG && hamAuthPauseCoversText());
  if (ham_auth.prefixBlocked(prefix, now) || (covered && ham_auth.globalPaused(now))) {
    ham_auth.noteIgnored();
    return true;
  }
  return false;
}

void Mesh::hamAuthFailed(uint8_t prefix, bool count_auth_fail) {
  if (count_auth_fail) n_ham_auth_fail++;
  uint8_t ev = ham_auth.recordFail(prefix, _ms->getMillis());
  if (ev != ham::AUTH_EVENT_NONE) {
    MESH_DEBUG_PRINTLN("%s HMAC lockout: events=%u prefix=%02X", getLogDateTime(), (uint32_t)ev, (uint32_t)prefix);
    onHamAuthEvent(ev, prefix);
  }
}

DispatcherAction Mesh::onRecvPacket(Packet* pkt) {
  const uint8_t op = pkt->getHamOpLen();
  if (op == 0) return ACTION_RELEASE;   // cannot happen after Packet::readFrom(), but never trust it

  if (pkt->isRouteDirect() && pkt->getPayloadType() == PAYLOAD_TYPE_TRACE) {
    if (pkt->path_len < MAX_PATH_SIZE && op + HAM_TRACE_HDR <= pkt->payload_len) {
      uint8_t i = op;
      uint32_t trace_tag;
      memcpy(&trace_tag, &pkt->payload[i], 4); i += 4;
      uint32_t auth_code;
      memcpy(&auth_code, &pkt->payload[i], 4); i += 4;
      uint8_t flags = pkt->payload[i++];
      uint8_t path_sz = flags & 0x03;  // lower 2 bits is path hash size

      uint8_t len = pkt->payload_len - i;
      uint16_t offset = (uint16_t)pkt->path_len << path_sz;
      if (offset >= len) {   // TRACE has reached end of given path
        onTraceRecv(pkt, trace_tag, auth_code, flags, pkt->path, &pkt->payload[i], len);
      } else if (self_id.isHashMatch(&pkt->payload[i + offset], 1 << path_sz) && allowPacketForward(pkt) && !_tables->wasSeen(pkt)) {
        _tables->markSeen(pkt);
        if (hasHamStation() && !hamFitsFrame(pkt, 1)) {   // one more SNR byte + own STN > 255 (spec 1.3)
          n_ham_fwd_too_long++;
          return ACTION_RELEASE;
        }
        pkt->path[pkt->path_len++] = (int8_t) (pkt->getSNR()*4);   // append SNR (not hash!)

        uint32_t d = getDirectRetransmitDelay(pkt);
        return ACTION_RETRANSMIT_DELAYED(5, d);
      }
    }
    return ACTION_RELEASE;
  }

  if (pkt->isRouteDirect() && pkt->getPayloadType() == PAYLOAD_TYPE_CONTROL
      && pkt->payload_len > op && (pkt->payload[op] & 0x80) != 0) {
    if (pkt->getPathHashCount() == 0) {
      hamControlRecv(pkt);
    }
    return ACTION_RELEASE;   // just zero-hop control packets allowed (for this subset of payloads)
  }

  if (pkt->isRouteDirect() && pkt->getPathHashCount() > 0) {
    // check for 'early received' ACK
    if (pkt->getPayloadType() == PAYLOAD_TYPE_ACK && op + 4 <= pkt->payload_len) {
      uint32_t ack_crc;
      memcpy(&ack_crc, &pkt->payload[op], 4);
      onAckRecv(pkt, ack_crc);
    }

    if (self_id.isHashMatch(pkt->path, pkt->getPathHashSize()) && allowPacketForward(pkt)) {
      uint32_t d = getDirectRetransmitDelay(pkt);
      if (pkt->getPayloadType() == PAYLOAD_TYPE_MULTIPART) {
        return forwardMultipartDirect(pkt, d);
      } else if (pkt->getPayloadType() == PAYLOAD_TYPE_ACK) {
        if (!_tables->wasSeen(pkt)) {  // don't retransmit!
          _tables->markSeen(pkt);
          removeSelfFromPath(pkt);
          routeDirectRecvAcks(pkt, d);
        }
        return ACTION_RELEASE;
      }

      if (!_tables->wasSeen(pkt)) {
        _tables->markSeen(pkt);
        removeSelfFromPath(pkt);
        if (hasHamStation() && !hamFitsFrame(pkt)) {   // own STN longer than the one received (spec 1.3)
          n_ham_fwd_too_long++;
          return ACTION_RELEASE;
        }
        return ACTION_RETRANSMIT_DELAYED(0, d);  // Routed traffic is HIGHEST priority
      }
    }
    return ACTION_RELEASE;   // this node is NOT the next hop (OR this packet has already been forwarded), so discard.
  }

  if (pkt->isRouteFlood() && filterRecvFloodPacket(pkt)) return ACTION_RELEASE;

  DispatcherAction action = ACTION_RELEASE;

  switch (pkt->getPayloadType()) {
    case PAYLOAD_TYPE_ACK: {
      if (op + 4 > pkt->payload_len) {
        MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): incomplete ACK packet", getLogDateTime());
      } else if (!_tables->wasSeen(pkt)) {
        _tables->markSeen(pkt);
        uint32_t ack_crc;
        memcpy(&ack_crc, &pkt->payload[op], 4);
        onAckRecv(pkt, ack_crc);
        action = routeRecvPacket(pkt);
      }
      break;
    }
    case PAYLOAD_TYPE_PATH:
    case PAYLOAD_TYPE_REQ:
    case PAYLOAD_TYPE_RESPONSE:
    case PAYLOAD_TYPE_TXT_MSG: {
      const int tag_ofs = op + 2;
      const int data_ofs = op + HAM_DM_HDR;
      if (data_ofs >= pkt->payload_len) {   // at least one byte of data
        MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): incomplete data packet", getLogDateTime());
      } else if (!_tables->wasSeen(pkt)) {
        _tables->markSeen(pkt);
        uint8_t dest_hash = pkt->payload[op];
        uint8_t src_hash = pkt->payload[op + 1];

        if (self_id.isHashMatch(&dest_hash) && hamAuthIgnored(pkt->getPayloadType(), src_hash)) {
          // spec 2.3 lockout: not checked, not processed, forwarded as usual
        } else if (self_id.isHashMatch(&dest_hash)) {
          // scan contacts DB, for all matching hashes of 'src_hash' (max 4 matches supported ATM)
          int num = searchPeersByHash(&src_hash);
          bool found = false;
          for (int j = 0; j < num; j++) {
            uint8_t secret[PUB_KEY_SIZE];
            getPeerSharedSecret(secret, j);
            uint8_t k[HAM_KEY_SIZE];
            ham::deriveDmKey(secret, k);
            bool ok = checkTag(k, pkt, tag_ofs, HAM_HMAC_SIZE);
            memset(k, 0, sizeof(k));
            if (!ok) continue;

            int len = pkt->payload_len - data_ofs;
            uint8_t data[MAX_PACKET_PAYLOAD + 1];
            copyBody(data, &pkt->payload[data_ofs], len);

            if (pkt->getPayloadType() == PAYLOAD_TYPE_PATH) {
              int k2 = 0;
              uint8_t path_len = data[k2++];
              if (!Packet::isValidPathLen(path_len)) {
                MESH_DEBUG_PRINTLN("%s PAYLOAD_TYPE_PATH, bad path_len: %u", getLogDateTime(), (uint32_t)path_len);
                break;   // reject bad encoding
              }
              uint8_t hash_size = (path_len >> 6) + 1;
              uint8_t hash_count = path_len & 63;
              if (k2 + hash_size*hash_count + 1 > len) {   // path and extra_type must be present
                MESH_DEBUG_PRINTLN("%s PAYLOAD_TYPE_PATH, truncated", getLogDateTime());
                break;
              }
              uint8_t* path = &data[k2]; k2 += hash_size*hash_count;
              uint8_t extra_type = data[k2++] & 0x0F;   // upper 4 bits reserved for future use
              uint8_t* extra = &data[k2];
              uint8_t extra_len = len - k2;
              if (onPeerPathRecv(pkt, j, secret, path, path_len, extra_type, extra, extra_len)) {
                if (pkt->isRouteFlood()) {
                  // send a reciprocal return path to sender, but send DIRECTLY!
                  mesh::Packet* rpath = createPathReturn(&src_hash, secret, pkt->path, pkt->path_len, 0, NULL, 0);
                  if (rpath) sendDirect(rpath, path, path_len, 500);
                }
              }
            } else {
              onPeerDataRecv(pkt, pkt->getPayloadType(), j, secret, data, len);
            }
            found = true;
            break;
          }
          if (found) {
            pkt->markDoNotRetransmit();  // packet was for this node, so don't retransmit
          } else {
            if (num > 0) hamAuthFailed(src_hash);   // spec 2.3: not processed, forwarded as usual
            MESH_DEBUG_PRINTLN("%s recv matches no peers, src_hash=%02X", getLogDateTime(), (uint32_t)src_hash);
          }
        }
        action = routeRecvPacket(pkt);
      }
      break;
    }
    case PAYLOAD_TYPE_ANON_REQ: {
      const int key_ofs = op + 1;
      const int tag_ofs = key_ofs + PUB_KEY_SIZE;
      const int data_ofs = op + HAM_ANON_HDR;
      if (data_ofs >= pkt->payload_len) {
        MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): incomplete data packet", getLogDateTime());
      } else if (!_tables->wasSeen(pkt)) {
        _tables->markSeen(pkt);
        uint8_t dest_hash = pkt->payload[op];
        if (self_id.isHashMatch(&dest_hash) && hamAuthIgnored(PAYLOAD_TYPE_ANON_REQ, pkt->payload[key_ofs])) {
          // spec 2.3 lockout: checked before the ECDH, so a flood of requests costs little
        } else if (self_id.isHashMatch(&dest_hash)) {
          Identity sender(&pkt->payload[key_ofs]);

          uint8_t secret[PUB_KEY_SIZE];
          if (!self_id.calcHamSharedSecret(secret, sender.pub_key)) {   // spec 1a.2 validation
            n_ham_bad_key++;
            hamAuthFailed(sender.pub_key[0], false);   // counts towards the lockout (spec 2.3), not as auth fail
            MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): ANON_REQ with invalid public key", getLogDateTime());
          } else {
            uint8_t k[HAM_KEY_SIZE];
            ham::deriveDmKey(secret, k);
            bool ok = checkTag(k, pkt, tag_ofs, HAM_HMAC_SIZE);
            memset(k, 0, sizeof(k));
            if (ok) {
              int len = pkt->payload_len - data_ofs;
              uint8_t data[MAX_PACKET_PAYLOAD + 1];
              copyBody(data, &pkt->payload[data_ofs], len);
              onAnonDataRecv(pkt, secret, sender, data, len);
              pkt->markDoNotRetransmit();
            } else {
              hamAuthFailed(sender.pub_key[0]);
            }
          }
        }
        action = routeRecvPacket(pkt);
      }
      break;
    }
    case PAYLOAD_TYPE_GRP_DATA:
    case PAYLOAD_TYPE_GRP_TXT: {
      const int tag_ofs = op + 1;
      const int data_ofs = op + HAM_GRP_HDR;
      if (data_ofs >= pkt->payload_len) {
        MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): incomplete data packet", getLogDateTime());
      } else if (!_tables->wasSeen(pkt)) {
        _tables->markSeen(pkt);
        uint8_t channel_hash = pkt->payload[op];
        // scan channels DB, for all matching hashes of 'channel_hash' (max 4 matches supported ATM)
        GroupChannel channels[4];
        int num = searchChannelsByHash(&channel_hash, channels, 4);
        for (int j = 0; j < num; j++) {
          uint8_t k[HAM_KEY_SIZE];
          chanKey(channels[j], k);
          bool ok = checkTag(k, pkt, tag_ofs, HAM_CHAN_MAC_SIZE);   // channel separation, not authentication
          memset(k, 0, sizeof(k));
          if (ok) {
            int len = pkt->payload_len - data_ofs;
            uint8_t data[MAX_PACKET_PAYLOAD + 1];
            copyBody(data, &pkt->payload[data_ofs], len);
            onGroupDataRecv(pkt, pkt->getPayloadType(), channels[j], data, len);
            break;
          }
        }
        action = routeRecvPacket(pkt);
      }
      break;
    }
    case PAYLOAD_TYPE_ADVERT: {
      int i = op;
      if (i + HAM_ADV_HDR > pkt->payload_len) {
        MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): incomplete advertisement packet", getLogDateTime());
        break;
      }
      Identity id;
      memcpy(id.pub_key, &pkt->payload[i], PUB_KEY_SIZE); i += PUB_KEY_SIZE;
      uint32_t timestamp;
      memcpy(&timestamp, &pkt->payload[i], 4); i += 4;
      const int sig_ofs = i; i += SIGNATURE_SIZE;
      int app_data_len = pkt->payload_len - i;

      if (app_data_len > MAX_ADVERT_DATA_SIZE) {
        MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): advertisement app_data too long", getLogDateTime());
      } else if (self_id.matches(id.pub_key)) {
        MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): receiving SELF advert packet", getLogDateTime());
      } else if (!_tables->wasSeen(pkt)) {
        _tables->markSeen(pkt);
        uint8_t* app_data = &pkt->payload[i];

        // signed message = OP || pubkey || timestamp || app_data (payload without signature)
        uint8_t message[HAM_CALL_BLOCK_MAX + PUB_KEY_SIZE + 4 + MAX_ADVERT_DATA_SIZE];
        int msg_len = 0;
        memcpy(message, pkt->payload, sig_ofs); msg_len += sig_ofs;
        memcpy(&message[msg_len], app_data, app_data_len); msg_len += app_data_len;

        if (id.verify(&pkt->payload[sig_ofs], message, msg_len)) {
          MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): valid advertisement received!", getLogDateTime());
          onAdvertRecv(pkt, id, timestamp, app_data, app_data_len);
          action = routeRecvPacket(pkt);
        } else {
          MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): received advertisement with forged signature! (app_data_len=%d)", getLogDateTime(), app_data_len);
        }
      }
      break;
    }
    case PAYLOAD_TYPE_MULTIPART:
      if (pkt->payload_len > op + 2) {
        uint8_t type = pkt->payload[op] & 0x0F;

        if (type == PAYLOAD_TYPE_ACK && pkt->payload_len >= op + 5) {    // a multipart ACK
          Packet tmp;   // the ACK inside, with the original OP: OP || ack
          tmp.header = pkt->header;
          tmp.path_len = Packet::copyPath(tmp.path, pkt->path, pkt->path_len);
          memcpy(tmp.payload, pkt->payload, op);
          memcpy(&tmp.payload[op], &pkt->payload[op + 1], pkt->payload_len - op - 1);
          tmp.payload_len = pkt->payload_len - 1;

          if (!_tables->wasSeen(&tmp)) {
            _tables->markSeen(&tmp);
            uint32_t ack_crc;
            memcpy(&ack_crc, &tmp.payload[op], 4);
            onAckRecv(&tmp, ack_crc);
          }
        }
      }
      break;

    default:   // RAW_CUSTOM and unknown types never get here (Packet::readFrom), and are never forwarded
      MESH_DEBUG_PRINTLN("%s Mesh::onRecvPacket(): unhandled payload type, header: %d", getLogDateTime(), (int) pkt->header);
      break;
  }
  return action;
}

DispatcherAction Mesh::forwardMultipartDirect(Packet* pkt, uint32_t delay_millis) {
  uint8_t op = pkt->getHamOpLen();
  if (op == 0 || pkt->payload_len < op + 5) return ACTION_RELEASE;
  uint8_t remaining = pkt->payload[op] >> 4;
  uint8_t type = pkt->payload[op] & 0x0F;

  if (type == PAYLOAD_TYPE_ACK) {    // a multipart ACK
    Packet tmp;
    tmp.header = pkt->header;
    tmp.path_len = Packet::copyPath(tmp.path, pkt->path, pkt->path_len);
    memcpy(tmp.payload, pkt->payload, op);
    memcpy(&tmp.payload[op], &pkt->payload[op + 1], pkt->payload_len - op - 1);
    tmp.payload_len = pkt->payload_len - 1;

    if (!_tables->wasSeen(&tmp)) {   // don't retransmit!
      _tables->markSeen(&tmp);
      removeSelfFromPath(&tmp);
      routeDirectRecvAcks(&tmp, delay_millis + ((uint32_t)remaining + 1) * 300);  // expect multipart ACKs 300ms apart (x2)
    }
  }
  return ACTION_RELEASE;
}

// 'packet' payload is OP || ack. The ACKs sent on keep that OP: OP is never changed on the
// way (spec 1.1), only STN is ours.
void Mesh::routeDirectRecvAcks(Packet* packet, uint32_t delay_millis) {
  if (!packet->isMarkedDoNotRetransmit()) {
    uint8_t op = packet->getHamOpLen();
    if (op == 0) return;
    const uint8_t* ack = &packet->payload[op];
    uint8_t ack_len = packet->payload_len - op;

    uint8_t extra = getExtraAckTransmitCount();
    while (extra > 0) {
      auto a1 = hamCreateMultiAck(packet->payload, op, ack, ack_len, extra);
      if (a1) {
        a1->path_len = Packet::copyPath(a1->path, packet->path, packet->path_len);
        a1->header &= ~PH_ROUTE_MASK;
        a1->header |= ROUTE_TYPE_DIRECT;
        sendPacket(a1, 0, delay_millis);
        delay_millis += 300;
      }
      extra--;
    }

    auto a2 = hamCreateAck(packet->payload, op, ack, ack_len);
    if (a2) {
      a2->path_len = Packet::copyPath(a2->path, packet->path, packet->path_len);
      a2->header &= ~PH_ROUTE_MASK;
      a2->header |= ROUTE_TYPE_DIRECT;
      sendPacket(a2, 0, delay_millis);
    }
  }
}

}

#endif  // HAM_MODE
