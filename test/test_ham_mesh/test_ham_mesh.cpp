// Unit tests for amateur mode payloads in Mesh (spec 1.4, 2.3, 2.4).
// U3 (HMAC per packet type), U9 (payload part: field positions per type), U10/U12 (Mesh part),
// plus replay handling, forwarding limits (spec 1.3) and that no encryption API exists.
#include <gtest/gtest.h>
#include <string.h>
#include <deque>
#include <functional>
#include <string>
#include <type_traits>
#include <vector>
#include "Mesh.h"
#include "Utils.h"
#include "helpers/SimpleMeshTables.h"
#include "helpers/StaticPoolPacketManager.h"
#include "helpers/ham/HamCallsign.h"
#include "helpers/ham/HamCrypto.h"

using namespace mesh;
typedef std::vector<uint8_t> Bytes;

// ---------- helpers ----------

static Bytes hex(const char* h) {
  Bytes b;
  for (size_t i = 0; h[i] && h[i + 1]; i += 2) {
    unsigned v; sscanf(&h[i], "%2x", &v); b.push_back((uint8_t)v);
  }
  return b;
}
static std::string tohex(const uint8_t* p, size_t n) {
  std::string s; char t[3];
  for (size_t i = 0; i < n; i++) { snprintf(t, sizeof(t), "%02x", p[i]); s += t; }
  return s;
}
static std::string tohex(const Bytes& b) { return tohex(b.data(), b.size()); }
static Bytes payloadOf(const Packet* p) { return Bytes(p->payload, p->payload + p->payload_len); }

static ham::Callsign cs(const char* c, uint8_t ssid = 0) {
  ham::Callsign x; memset(&x, 0, sizeof(x));
  strncpy(x.call, c, sizeof(x.call) - 1); x.ssid = ssid; return x;
}
static Bytes block(const char* c, uint8_t ssid = 0) {
  uint8_t b[HAM_CALL_BLOCK_MAX];
  size_t n = ham::encodeBlock(cs(c, ssid), b, sizeof(b));
  return Bytes(b, b + n);
}

// test vector 1 (spec 1a.3)
static const char* SEED_A = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
static const char* SEED_B = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
static const char* SEED_C = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
static const char* PUB_A  = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
static const char* PUB_B  = "cd14b37f956e953194ff7fb73b3d81dcc561d61a7538094b7c3e1a643ee5f3aa";
static const char* S_AB   = "41f2b580306790d92530e0a8e848c5ebb570aa412ad908b9713a0d11225b2758";
static const char* PSK_PUBLIC = "8b3387e9c5cdea6ac9e5edbaa115cd72";

// longest syntactically valid callsign (11 chars, block 12 bytes)
static const char* LONGEST_CALL = "JWX/LA1ABCD";

// ---------- harness ----------

struct FakeClock : public MillisecondClock {
  unsigned long t = 1000;
  unsigned long getMillis() override { return t; }
};

struct FixedRTC : public RTCClock {
  uint32_t now = 0x65000000;
  uint32_t getCurrentTime() override { return now; }
  void setCurrentTime(uint32_t time) override { now = time; }
};

struct SeqRNG : public RNG {
  std::deque<uint8_t> q;
  uint8_t ctr = 0x55;
  void push(const Bytes& b) { q.insert(q.end(), b.begin(), b.end()); }
  void random(uint8_t* dest, size_t sz) override {
    for (size_t i = 0; i < sz; i++) {
      if (!q.empty()) { dest[i] = q.front(); q.pop_front(); }
      else dest[i] = ctr++;
    }
  }
};

struct FakeRadio : public Radio {
  std::deque<Bytes> rx;
  std::vector<Bytes> tx;
  size_t delivered = 0;
  bool sending = false;
  int recvRaw(uint8_t* bytes, int sz) override {
    if (rx.empty()) return 0;
    Bytes f = rx.front(); rx.pop_front();
    int n = (int)f.size() < sz ? (int)f.size() : sz;
    memcpy(bytes, f.data(), n);
    return n;
  }
  uint32_t getEstAirtimeFor(int len_bytes) override { return 10; }
  float packetScore(float snr, int packet_len) override { return 1.0f; }
  bool startSendRaw(const uint8_t* bytes, int len) override { tx.emplace_back(bytes, bytes + len); sending = true; return true; }
  bool isSendComplete() override { return sending; }
  void onSendFinished() override { sending = false; }
  bool isInRecvMode() const override { return !sending; }
};

struct Contact { Identity id; uint8_t secret[PUB_KEY_SIZE]; };

struct PeerRx { uint8_t type; int idx; Bytes data; Bytes secret; };
struct PathRx { int idx; Bytes path; uint8_t path_len; uint8_t extra_type; Bytes extra; };
struct AnonRx { Bytes secret; Bytes sender; Bytes data; };
struct GroupRx { uint8_t type; Bytes data; };
struct AdvertRx { Bytes pub; uint32_t ts; Bytes app; };
struct TraceRx { uint32_t tag, auth; uint8_t flags; Bytes hashes; };

class TestMesh : public Mesh {
public:
  std::vector<Contact> contacts;
  std::vector<int> matches;
  std::vector<GroupChannel> channels;
  bool forward = false;
  bool accept_path = false;

  std::vector<PeerRx> peer_rx;
  std::vector<PathRx> path_rx;
  std::vector<AnonRx> anon_rx;
  std::vector<GroupRx> group_rx;
  std::vector<AdvertRx> advert_rx;
  std::vector<uint32_t> ack_rx;
  std::vector<TraceRx> trace_rx;
  std::vector<Bytes> control_rx;

  TestMesh(Radio& r, MillisecondClock& ms, RNG& rng, RTCClock& rtc, PacketManager& m, MeshTables& t)
    : Mesh(r, ms, rng, rtc, m, t) { }

  void addContact(const Identity& id) {
    Contact c; c.id = id;
    self_id.calcSharedSecret(c.secret, id);
    contacts.push_back(c);
  }
  void addChannel(const Bytes& psk) {
    GroupChannel ch; memset(&ch, 0, sizeof(ch));
    memcpy(ch.secret, psk.data(), psk.size());
    Utils::sha256(ch.hash, PATH_HASH_SIZE, psk.data(), (int)psk.size());
    channels.push_back(ch);
  }
  const uint8_t* secretFor(const Identity& id) {
    for (auto& c : contacts) if (memcmp(c.id.pub_key, id.pub_key, PUB_KEY_SIZE) == 0) return c.secret;
    return NULL;
  }

protected:
  bool allowPacketForward(const Packet*) override { return forward; }
  uint32_t getRetransmitDelay(const Packet*) override { return 0; }
  int searchPeersByHash(const uint8_t* hash) override {
    matches.clear();
    for (size_t i = 0; i < contacts.size(); i++)
      if (contacts[i].id.isHashMatch(hash)) matches.push_back((int)i);
    return (int)matches.size();
  }
  void getPeerSharedSecret(uint8_t* dest, int idx) override {
    memcpy(dest, contacts[matches[idx]].secret, PUB_KEY_SIZE);
  }
  void onPeerDataRecv(Packet*, uint8_t type, int idx, const uint8_t* secret, uint8_t* data, size_t len) override {
    peer_rx.push_back({type, matches[idx], Bytes(data, data + len), Bytes(secret, secret + PUB_KEY_SIZE)});
  }
  bool onPeerPathRecv(Packet*, int idx, const uint8_t*, uint8_t* path, uint8_t path_len, uint8_t extra_type, uint8_t* extra, uint8_t extra_len) override {
    size_t pb = (path_len & 63) * ((path_len >> 6) + 1);
    path_rx.push_back({matches[idx], Bytes(path, path + pb), path_len, extra_type, Bytes(extra, extra + extra_len)});
    return accept_path;
  }
  void onAnonDataRecv(Packet*, const uint8_t* secret, const Identity& sender, uint8_t* data, size_t len) override {
    anon_rx.push_back({Bytes(secret, secret + PUB_KEY_SIZE), Bytes(sender.pub_key, sender.pub_key + PUB_KEY_SIZE), Bytes(data, data + len)});
  }
  int searchChannelsByHash(const uint8_t* hash, GroupChannel out[], int max) override {
    int n = 0;
    for (auto& c : channels) if (c.hash[0] == hash[0] && n < max) out[n++] = c;
    return n;
  }
  void onGroupDataRecv(Packet*, uint8_t type, const GroupChannel&, uint8_t* data, size_t len) override {
    group_rx.push_back({type, Bytes(data, data + len)});
  }
  void onAdvertRecv(Packet*, const Identity& id, uint32_t ts, const uint8_t* app, size_t app_len) override {
    advert_rx.push_back({Bytes(id.pub_key, id.pub_key + PUB_KEY_SIZE), ts, Bytes(app, app + app_len)});
  }
  void onAckRecv(Packet*, uint32_t ack_crc) override { ack_rx.push_back(ack_crc); }
  void onTraceRecv(Packet*, uint32_t tag, uint32_t auth, uint8_t flags, const uint8_t*, const uint8_t* hashes, uint8_t len) override {
    trace_rx.push_back({tag, auth, flags, Bytes(hashes, hashes + len)});
  }
  void onControlDataRecv(Packet* pkt) override { control_rx.push_back(payloadOf(pkt)); }
};

struct Node {
  FakeClock clock;
  FakeRadio radio;
  FixedRTC rtc;
  SeqRNG rng;
  StaticPoolPacketManager mgr{16};
  SimpleMeshTables tables;
  TestMesh mesh{radio, clock, rng, rtc, mgr, tables};

  Node(const char* seed_hex, const char* call, uint8_t ssid = 0) {
    rng.push(hex(seed_hex));
    mesh.self_id = LocalIdentity(&rng);
    mesh.begin();
    if (call) EXPECT_TRUE(mesh.setHamStation(cs(call, ssid)));
  }
  Identity id() const { return Identity(mesh.self_id.pub_key); }
  void step() { clock.t += 5; mesh.loop(); }
};

// All nodes hear each other unless 'links' restricts it.
struct Net {
  std::vector<Node*> nodes;
  std::vector<std::pair<Node*, Node*>> links;   // empty = everyone hears everyone
  bool hears(Node* from, Node* to) {
    if (from == to) return false;
    if (links.empty()) return true;
    for (auto& l : links) if ((l.first == from && l.second == to) || (l.first == to && l.second == from)) return true;
    return false;
  }
  void run(int steps = 400) {
    for (int s = 0; s < steps; s++) {
      for (auto n : nodes) n->step();
      for (auto n : nodes) {
        while (n->radio.delivered < n->radio.tx.size()) {
          const Bytes& f = n->radio.tx[n->radio.delivered++];
          for (auto m : nodes) if (hears(n, m)) m->radio.rx.push_back(f);
        }
      }
    }
  }
};

// splits a sent frame: returns payload bytes, and STN block
static void splitFrame(const Bytes& f, Bytes& stn, Bytes& payload, uint8_t* header = NULL, Bytes* path = NULL) {
  Packet p;
  ASSERT_TRUE(p.readFrom(f.data(), (uint8_t)f.size()));
  stn.assign(p.stn, p.stn + p.stn_len);
  payload = payloadOf(&p);
  if (header) *header = p.header;
  if (path) path->assign(p.path, p.path + p.getPathByteLen());
}

// Independent HMAC: tag over (header & 0xFC) || payload without [tag_ofs, tag_ofs+n)
static Bytes refTag(const uint8_t* key32, uint8_t header, const Bytes& payload, size_t tag_ofs, size_t n) {
  Bytes m; m.push_back(header & 0xFC);
  m.insert(m.end(), payload.begin(), payload.begin() + tag_ofs);
  m.insert(m.end(), payload.begin() + tag_ofs + n, payload.end());
  uint8_t out[32];
  ham::hmacSha256(key32, 32, m.data(), m.size(), out);
  return Bytes(out, out + n);
}

static Bytes dmKey(const uint8_t* S) { uint8_t k[32]; ham::deriveDmKey(S, k); return Bytes(k, k + 32); }

// ---------- no encryption API in amateur mode (spec 2.5) ----------

template<typename T, typename = void> struct HasEncryptThenMAC : std::false_type { };
template<typename T> struct HasEncryptThenMAC<T, decltype((void)&T::encryptThenMAC)> : std::true_type { };
template<typename T, typename = void> struct HasMACThenDecrypt : std::false_type { };
template<typename T> struct HasMACThenDecrypt<T, decltype((void)&T::MACThenDecrypt)> : std::true_type { };
template<typename T, typename = void> struct HasEncrypt : std::false_type { };
template<typename T> struct HasEncrypt<T, decltype((void)&T::encrypt)> : std::true_type { };
template<typename T, typename = void> struct HasDecrypt : std::false_type { };
template<typename T> struct HasDecrypt<T, decltype((void)&T::decrypt)> : std::true_type { };

TEST(HamMesh, NoEncryptionFunctionsInAmateurBuild) {
  static_assert(!HasEncryptThenMAC<Utils>::value, "encryptThenMAC must not exist with HAM_MODE");
  static_assert(!HasMACThenDecrypt<Utils>::value, "MACThenDecrypt must not exist with HAM_MODE");
  static_assert(!HasEncrypt<Utils>::value, "encrypt must not exist with HAM_MODE");
  static_assert(!HasDecrypt<Utils>::value, "decrypt must not exist with HAM_MODE");
  SUCCEED();
}

// ---------- fixed vectors, computed independently in Python (stdlib hmac, cryptography 50.0.1) ----------

TEST(HamMesh, U3_U9_TxtMsgFixedVector) {
  Node a(SEED_A, "LA8DKA", 4), b(SEED_B, "LB1XX");
  ASSERT_EQ(tohex(a.mesh.self_id.pub_key, 32), PUB_A);
  ASSERT_EQ(tohex(b.mesh.self_id.pub_key, 32), PUB_B);
  a.mesh.addContact(b.id());
  ASSERT_EQ(tohex(a.mesh.secretFor(b.id()), 32), S_AB);

  Bytes data = hex("0000006500486569");   // timestamp 0x65000000 (LE), flags 0, "Hei"
  Packet* p = a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), a.mesh.secretFor(b.id()), data.data(), data.size());
  ASSERT_NE(p, nullptr);
  p->header |= ROUTE_TYPE_FLOOD;   // 0xC9, tag covers 0xC8
  EXPECT_EQ(p->header, 0xC9);
  // OP(46 'LA8DKA') dest(cd) src(03) HMAC(6) data
  EXPECT_EQ(tohex(payloadOf(p)), "464c4138444b41cd0388201408a6bc0000006500486569");
  a.mesh.releasePacket(p);
}

TEST(HamMesh, U3_U9_GrpTxtFixedVector) {
  Node a(SEED_A, "LA8DKA", 4);
  a.mesh.addChannel(hex(PSK_PUBLIC));
  Bytes data = hex("0000006500");
  const char* txt = "LA8DKA: Hei";
  data.insert(data.end(), txt, txt + strlen(txt));
  Packet* p = a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], data.data(), data.size());
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(p->header & 0xFC, 0xD4);
  // OP chan_hash(11) chan_MAC(2550) sender(03a1) timestamp flags "LA8DKA: Hei"
  EXPECT_EQ(tohex(payloadOf(p)), "464c4138444b4111255003a100000065004c4138444b413a20486569");
  a.mesh.releasePacket(p);
}

TEST(HamMesh, U9_AdvertFixedVectorSignatureCoversOp) {
  Node a(SEED_A, "LA8DKA", 4);
  Bytes app = hex("814c4138444b412d342054657374");   // type 0x81, "LA8DKA-4 Test"
  Packet* p = a.mesh.createAdvert(a.mesh.self_id, app.data(), app.size());
  ASSERT_NE(p, nullptr);
  EXPECT_EQ(p->getPayloadVer(), PAYLOAD_VER_4);
  // OP pubkey timestamp signature(Ed25519 over OP||pubkey||timestamp||app_data) app_data
  EXPECT_EQ(tohex(payloadOf(p)),
    "464c4138444b41"
    "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
    "00000065"
    "f0a361f5be1aeb0e839914071db5b62ede7d27b6b458e1995b0a524839052667"
    "e2cdd381df3514680175866102f6c3f68e9b954935c4043eddf73db5b58deb0e"
    "814c4138444b412d342054657374");
  a.mesh.releasePacket(p);
}

// ---------- U9: layout for every type created by Mesh ----------

TEST(HamMesh, U9_EveryCreatedPacketIsVer4WithOpFirst) {
  Node a(SEED_A, "LA8DKA", 4), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  a.mesh.addChannel(hex(PSK_PUBLIC));
  const uint8_t* S = a.mesh.secretFor(b.id());
  Bytes op = block("LA8DKA", 4);
  Bytes d = hex("01020304AABB");
  uint8_t ack[4] = {1, 2, 3, 4};
  uint8_t path[2] = {0x11, 0x22};

  std::vector<std::pair<uint8_t, Packet*>> made = {
    {PAYLOAD_TYPE_REQ,      a.mesh.createDatagram(PAYLOAD_TYPE_REQ, b.id(), S, d.data(), d.size())},
    {PAYLOAD_TYPE_RESPONSE, a.mesh.createDatagram(PAYLOAD_TYPE_RESPONSE, b.id(), S, d.data(), d.size())},
    {PAYLOAD_TYPE_TXT_MSG,  a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), S, d.data(), d.size())},
    {PAYLOAD_TYPE_ACK,      a.mesh.createAck(ack, 4)},
    {PAYLOAD_TYPE_ADVERT,   a.mesh.createAdvert(a.mesh.self_id)},
    {PAYLOAD_TYPE_GRP_TXT,  a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], d.data(), d.size())},
    {PAYLOAD_TYPE_GRP_DATA, a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_DATA, a.mesh.channels[0], d.data(), d.size())},
    {PAYLOAD_TYPE_ANON_REQ, a.mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, a.mesh.self_id, b.id(), S, d.data(), d.size())},
    {PAYLOAD_TYPE_PATH,     a.mesh.createPathReturn(b.id(), S, path, 2, PAYLOAD_TYPE_ACK, ack, 4)},
    {PAYLOAD_TYPE_TRACE,    a.mesh.createTrace(0x11223344, 0x55667788, 1)},
    {PAYLOAD_TYPE_MULTIPART, a.mesh.createMultiAck(ack, 4, 2)},
    {PAYLOAD_TYPE_CONTROL,  a.mesh.createControlData(d.data(), d.size())},
  };
  for (auto& m : made) {
    SCOPED_TRACE(m.first);
    ASSERT_NE(m.second, nullptr);
    EXPECT_EQ(m.second->getPayloadVer(), PAYLOAD_VER_4);
    EXPECT_EQ(m.second->getPayloadType(), m.first);
    ASSERT_GE(m.second->payload_len, op.size());
    EXPECT_EQ(Bytes(m.second->payload, m.second->payload + op.size()), op);
    EXPECT_EQ(m.second->getHamOpLen(), op.size());
  }

  auto P = [&](uint8_t t) { for (auto& m : made) if (m.first == t) return payloadOf(m.second); return Bytes(); };
  const size_t o = op.size();
  Bytes kdm = dmKey(S);

  // REQ / RESPONSE / TXT_MSG: OP dest src HMAC(6) data, data in clear (no AES, no padding)
  for (uint8_t t : {PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_TXT_MSG}) {
    SCOPED_TRACE(t);
    Bytes p = P(t);
    ASSERT_EQ(p.size(), o + 2 + 6 + d.size());
    EXPECT_EQ(p[o], b.mesh.self_id.pub_key[0]);
    EXPECT_EQ(p[o + 1], a.mesh.self_id.pub_key[0]);
    EXPECT_EQ(Bytes(p.begin() + o + 8, p.end()), d);
    uint8_t h = (HAM_PAYLOAD_VER << PH_VER_SHIFT) | (t << PH_TYPE_SHIFT);
    EXPECT_EQ(Bytes(p.begin() + o + 2, p.begin() + o + 8), refTag(kdm.data(), h, p, o + 2, 6));
  }
  // ACK: OP ack
  EXPECT_EQ(P(PAYLOAD_TYPE_ACK), [&]{ Bytes x = op; x.insert(x.end(), ack, ack + 4); return x; }());
  // GRP_TXT / GRP_DATA: OP hash MAC(2) sender(2) data
  for (uint8_t t : {PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA}) {
    SCOPED_TRACE(t);
    Bytes p = P(t);
    ASSERT_EQ(p.size(), o + 1 + 2 + 2 + d.size());
    EXPECT_EQ(p[o], a.mesh.channels[0].hash[0]);
    EXPECT_EQ(p[o + 3], a.mesh.self_id.pub_key[0]);
    EXPECT_EQ(p[o + 4], a.mesh.self_id.pub_key[1]);
    EXPECT_EQ(Bytes(p.begin() + o + 5, p.end()), d);
    uint8_t kch[32]; ham::deriveChanKey(hex(PSK_PUBLIC).data(), 16, kch);
    uint8_t h = (HAM_PAYLOAD_VER << PH_VER_SHIFT) | (t << PH_TYPE_SHIFT);
    EXPECT_EQ(Bytes(p.begin() + o + 1, p.begin() + o + 3), refTag(kch, h, p, o + 1, 2));
  }
  // ANON_REQ: OP dest pubkey(32) HMAC(6) data
  {
    Bytes p = P(PAYLOAD_TYPE_ANON_REQ);
    ASSERT_EQ(p.size(), o + 1 + 32 + 6 + d.size());
    EXPECT_EQ(p[o], b.mesh.self_id.pub_key[0]);
    EXPECT_EQ(Bytes(p.begin() + o + 1, p.begin() + o + 33), Bytes(a.mesh.self_id.pub_key, a.mesh.self_id.pub_key + 32));
    EXPECT_EQ(Bytes(p.begin() + o + 39, p.end()), d);
    uint8_t h = (HAM_PAYLOAD_VER << PH_VER_SHIFT) | (PAYLOAD_TYPE_ANON_REQ << PH_TYPE_SHIFT);
    EXPECT_EQ(Bytes(p.begin() + o + 33, p.begin() + o + 39), refTag(kdm.data(), h, p, o + 33, 6));
  }
  // PATH: OP dest src HMAC path_len path extra_type extra
  {
    Bytes p = P(PAYLOAD_TYPE_PATH);
    ASSERT_EQ(p.size(), o + 8 + 1 + 2 + 1 + 4);
    EXPECT_EQ(Bytes(p.begin() + o + 8, p.end()), hex("02112203" "01020304"));
    uint8_t h = (HAM_PAYLOAD_VER << PH_VER_SHIFT) | (PAYLOAD_TYPE_PATH << PH_TYPE_SHIFT);
    EXPECT_EQ(Bytes(p.begin() + o + 2, p.begin() + o + 8), refTag(kdm.data(), h, p, o + 2, 6));
  }
  auto afterOp = [&](uint8_t t) { Bytes p = P(t); return Bytes(p.begin() + o, p.end()); };
  // TRACE: OP tag auth flags
  EXPECT_EQ(afterOp(PAYLOAD_TYPE_TRACE), hex("44332211" "88776655" "01"));
  // MULTIPART: OP (remaining<<4 | ACK) ack
  EXPECT_EQ(afterOp(PAYLOAD_TYPE_MULTIPART), hex("2301020304"));
  // CONTROL: OP data
  EXPECT_EQ(afterOp(PAYLOAD_TYPE_CONTROL), d);
  // ADVERT: OP pubkey timestamp signature, signature verifies over OP||pubkey||ts||app_data
  {
    Bytes p = P(PAYLOAD_TYPE_ADVERT);
    ASSERT_EQ(p.size(), o + 32 + 4 + 64);
    Bytes msg(p.begin(), p.begin() + o + 36);
    Identity id(a.mesh.self_id.pub_key);
    EXPECT_TRUE(id.verify(&p[o + 36], msg.data(), (int)msg.size()));
    Bytes no_op(p.begin() + o, p.begin() + o + 36);   // VER_1 style message must NOT verify
    EXPECT_FALSE(id.verify(&p[o + 36], no_op.data(), (int)no_op.size()));
  }

  for (auto& m : made) a.mesh.releasePacket(m.second);
}

TEST(HamMesh, NoCallsignCreatesNothing) {
  Node a(SEED_A, nullptr), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  a.mesh.addChannel(hex(PSK_PUBLIC));
  const uint8_t* S = a.mesh.secretFor(b.id());
  uint8_t d[4] = {1, 2, 3, 4};
  EXPECT_EQ(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), S, d, 4), nullptr);
  EXPECT_EQ(a.mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, a.mesh.self_id, b.id(), S, d, 4), nullptr);
  EXPECT_EQ(a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], d, 4), nullptr);
  EXPECT_EQ(a.mesh.createAdvert(a.mesh.self_id), nullptr);
  EXPECT_EQ(a.mesh.createAck(d, 4), nullptr);
  EXPECT_EQ(a.mesh.createMultiAck(d, 4, 1), nullptr);
  EXPECT_EQ(a.mesh.createPathReturn(b.id(), S, d, 1, 0, NULL, 0), nullptr);
  EXPECT_EQ(a.mesh.createTrace(1, 2, 0), nullptr);
  EXPECT_EQ(a.mesh.createControlData(d, 4), nullptr);
}

TEST(HamMesh, RawCustomIsNeverCreated) {
  Node a(SEED_A, "LA8DKA");
  uint8_t d[4] = {1, 2, 3, 4};
  EXPECT_EQ(a.mesh.createRawData(d, 4), nullptr);
}

TEST(HamMesh, InvalidTypesAndEmptyDataRejected) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  a.mesh.addChannel(hex(PSK_PUBLIC));
  const uint8_t* S = a.mesh.secretFor(b.id());
  uint8_t d[4] = {1, 2, 3, 4};
  EXPECT_EQ(a.mesh.createDatagram(PAYLOAD_TYPE_ACK, b.id(), S, d, 4), nullptr);
  EXPECT_EQ(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), S, d, 0), nullptr);
  EXPECT_EQ(a.mesh.createAnonDatagram(PAYLOAD_TYPE_REQ, a.mesh.self_id, b.id(), S, d, 4), nullptr);
  EXPECT_EQ(a.mesh.createGroupDatagram(PAYLOAD_TYPE_TXT_MSG, a.mesh.channels[0], d, 4), nullptr);
  EXPECT_EQ(a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], d, 0), nullptr);
  EXPECT_EQ(a.mesh.createPathReturn(b.id(), S, d, 0xC1, 0, NULL, 0), nullptr);   // hash size 4: reserved
}

// payload limit 184 (spec 1.3/1.6), with the longest valid callsign
TEST(HamMesh, PayloadLimitWithLongestCallsign) {
  Node a(SEED_A, LONGEST_CALL), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  a.mesh.addChannel(hex(PSK_PUBLIC));
  const uint8_t* S = a.mesh.secretFor(b.id());
  const size_t o = block(LONGEST_CALL).size();
  ASSERT_EQ(o, 12u);
  Bytes d(MAX_PACKET_PAYLOAD, 0x41);

  size_t dm_max = MAX_PACKET_PAYLOAD - o - 8;
  Packet* p = a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), S, d.data(), dm_max);
  ASSERT_NE(p, nullptr); EXPECT_EQ(p->payload_len, MAX_PACKET_PAYLOAD); a.mesh.releasePacket(p);
  EXPECT_EQ(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), S, d.data(), dm_max + 1), nullptr);

  size_t grp_max = MAX_PACKET_PAYLOAD - o - 5;
  p = a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], d.data(), grp_max);
  ASSERT_NE(p, nullptr); EXPECT_EQ(p->payload_len, MAX_PACKET_PAYLOAD); a.mesh.releasePacket(p);
  EXPECT_EQ(a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], d.data(), grp_max + 1), nullptr);

  size_t anon_max = MAX_PACKET_PAYLOAD - o - 39;
  p = a.mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, a.mesh.self_id, b.id(), S, d.data(), anon_max);
  ASSERT_NE(p, nullptr); EXPECT_EQ(p->payload_len, MAX_PACKET_PAYLOAD); a.mesh.releasePacket(p);
  EXPECT_EQ(a.mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, a.mesh.self_id, b.id(), S, d.data(), anon_max + 1), nullptr);

  size_t ctl_max = MAX_PACKET_PAYLOAD - o;
  p = a.mesh.createControlData(d.data(), ctl_max);
  ASSERT_NE(p, nullptr); a.mesh.releasePacket(p);
  EXPECT_EQ(a.mesh.createControlData(d.data(), ctl_max + 1), nullptr);

  // PATH: OP + 8 + path_len(1) + path + extra_type(1) + extra
  size_t extra_max = MAX_PACKET_PAYLOAD - o - 8 - 1 - 1;
  p = a.mesh.createPathReturn(b.id(), S, d.data(), 0, PAYLOAD_TYPE_RESPONSE, d.data(), extra_max);
  ASSERT_NE(p, nullptr); EXPECT_EQ(p->payload_len, MAX_PACKET_PAYLOAD); a.mesh.releasePacket(p);
  EXPECT_EQ(a.mesh.createPathReturn(b.id(), S, d.data(), 0, PAYLOAD_TYPE_RESPONSE, d.data(), extra_max + 1), nullptr);

  // DM text (spec 1.6): 160 chars + timestamp/flags fits for callsigns up to 10 chars (block 11)
  Node c(SEED_C, "JW/LA1ABCD");   // 10 chars
  c.mesh.addContact(b.id());
  ASSERT_EQ(block("JW/LA1ABCD").size(), 11u);
  p = c.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), c.mesh.secretFor(b.id()), d.data(), 5 + 160);
  ASSERT_NE(p, nullptr); c.mesh.releasePacket(p);
}

// ---------- end to end: every type delivered, contents exact ----------

struct Pair {
  Node a{SEED_A, "LA8DKA", 4};
  Node b{SEED_B, "LB1XX", 7};
  Net net;
  Pair() {
    a.mesh.addContact(b.id());
    b.mesh.addContact(a.id());
    a.mesh.addChannel(hex(PSK_PUBLIC));
    b.mesh.addChannel(hex(PSK_PUBLIC));
    net.nodes = {&a, &b};
  }
};

TEST(HamMesh, DatagramsDeliveredWithExactData) {
  Pair t;
  const uint8_t* S = t.a.mesh.secretFor(t.b.id());
  Bytes txt = hex("00000065"); txt.push_back(0); const char* s = "Hei fra LA8DKA"; txt.insert(txt.end(), s, s + strlen(s));
  for (uint8_t type : {PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE}) {
    Packet* p = t.a.mesh.createDatagram(type, t.b.id(), S, txt.data(), txt.size());
    ASSERT_NE(p, nullptr);
    t.a.mesh.sendFlood(p);
  }
  t.net.run();
  ASSERT_EQ(t.b.mesh.peer_rx.size(), 3u);
  for (auto& r : t.b.mesh.peer_rx) {
    EXPECT_EQ(r.data, txt);
    EXPECT_EQ(r.idx, 0);
    EXPECT_EQ(tohex(r.secret), S_AB);
  }
  EXPECT_EQ(t.b.mesh.peer_rx[0].type, PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(t.b.mesh.peer_rx[1].type, PAYLOAD_TYPE_REQ);
  EXPECT_EQ(t.b.mesh.peer_rx[2].type, PAYLOAD_TYPE_RESPONSE);
  EXPECT_EQ(t.b.mesh.getNumHamAuthFail(), 0u);

  // on air: STN and OP are both A's callsign for A's own packet, text readable in clear
  Bytes stn, pl;
  splitFrame(t.a.radio.tx[0], stn, pl);
  EXPECT_EQ(stn, block("LA8DKA", 4));
  EXPECT_EQ(Bytes(pl.begin(), pl.begin() + 7), block("LA8DKA", 4));
  std::string air(pl.begin(), pl.end());
  EXPECT_NE(air.find("Hei fra LA8DKA"), std::string::npos);
}

// data buffer passed up is zero-filled after 'len', so text can be terminated like before (no AES padding now)
TEST(HamMesh, ReceivedDataBufferIsZeroTerminatedAndPadded) {
  struct Probe : public TestMesh {
    using TestMesh::TestMesh;
    Bytes after;
    void onPeerDataRecv(Packet* pkt, uint8_t type, int idx, const uint8_t* secret, uint8_t* data, size_t len) override {
      after.assign(data + len, data + len + 1 + (MAX_PACKET_PAYLOAD - len));
      TestMesh::onPeerDataRecv(pkt, type, idx, secret, data, len);
    }
  };
  FakeClock ck; FakeRadio rr; FixedRTC rtc; SeqRNG rng; StaticPoolPacketManager mgr{16}; SimpleMeshTables tab;
  Probe pb(rr, ck, rng, rtc, mgr, tab);
  rng.push(hex(SEED_B)); pb.self_id = LocalIdentity(&rng); pb.begin();
  ASSERT_TRUE(pb.setHamStation(cs("LB1XX")));
  Node a(SEED_A, "LA8DKA");
  a.mesh.addContact(Identity(pb.self_id.pub_key));
  pb.addContact(a.id());
  Bytes txt = hex("0000006500414243");
  Packet* p = a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, Identity(pb.self_id.pub_key), a.mesh.contacts[0].secret, txt.data(), txt.size());
  a.mesh.sendFlood(p);
  for (int i = 0; i < 50; i++) { a.step(); }
  ASSERT_EQ(a.radio.tx.size(), 1u);
  rr.rx.push_back(a.radio.tx[0]);
  for (int i = 0; i < 50; i++) { ck.t += 5; pb.loop(); }
  ASSERT_EQ(pb.peer_rx.size(), 1u);
  EXPECT_EQ(pb.after, Bytes(pb.after.size(), 0));
}

TEST(HamMesh, PathReturnDeliveredWithAndWithoutExtra) {
  Pair t;
  const uint8_t* S = t.a.mesh.secretFor(t.b.id());
  uint8_t path[3] = {0x31, 0x32, 0x33};
  uint8_t ack[6] = {9, 8, 7, 6, 5, 4};
  Packet* p1 = t.a.mesh.createPathReturn(t.b.id(), S, path, 3, PAYLOAD_TYPE_ACK, ack, 6);
  Packet* p2 = t.a.mesh.createPathReturn(t.b.id(), S, path, (1 << 6) | 1, 0, NULL, 0);   // one 2-byte hash
  ASSERT_NE(p1, nullptr); ASSERT_NE(p2, nullptr);
  t.a.mesh.sendFlood(p1);
  t.a.mesh.sendFlood(p2);
  t.net.run();
  ASSERT_EQ(t.b.mesh.path_rx.size(), 2u);
  EXPECT_EQ(t.b.mesh.path_rx[0].path, Bytes(path, path + 3));
  EXPECT_EQ(t.b.mesh.path_rx[0].path_len, 3);
  EXPECT_EQ(t.b.mesh.path_rx[0].extra_type, PAYLOAD_TYPE_ACK);
  EXPECT_EQ(t.b.mesh.path_rx[0].extra, Bytes(ack, ack + 6));
  EXPECT_EQ(t.b.mesh.path_rx[1].path, Bytes(path, path + 2));
  EXPECT_EQ(t.b.mesh.path_rx[1].extra_type, 0x0F);   // 0xFF, upper 4 bits reserved
  EXPECT_EQ(t.b.mesh.path_rx[1].extra.size(), 4u);  // random bytes (spec 2.4)
}

// spec 2.4: PATH without extra has 4 random bytes, so two otherwise equal returns differ
TEST(HamMesh, PathReturnWithoutExtraHasUniqueHash) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  uint8_t path[1] = {0x31};
  Packet* p1 = a.mesh.createPathReturn(b.id(), a.mesh.secretFor(b.id()), path, 1, 0, NULL, 0);
  Packet* p2 = a.mesh.createPathReturn(b.id(), a.mesh.secretFor(b.id()), path, 1, 0, NULL, 0);
  uint8_t h1[MAX_HASH_SIZE], h2[MAX_HASH_SIZE];
  p1->calculatePacketHash(h1); p2->calculatePacketHash(h2);
  EXPECT_NE(tohex(h1, MAX_HASH_SIZE), tohex(h2, MAX_HASH_SIZE));
  a.mesh.releasePacket(p1); a.mesh.releasePacket(p2);
}

// flood PATH accepted: reciprocal return path is sent DIRECT with HMAC, and arrives
TEST(HamMesh, ReciprocalPathReturnIsAuthenticated) {
  Pair t;
  t.b.mesh.accept_path = true;
  // path back to A is empty (A is a direct neighbour), so B's reciprocal path goes zero hop
  Packet* p = t.a.mesh.createPathReturn(t.b.id(), t.a.mesh.secretFor(t.b.id()), NULL, 0, 0, NULL, 0);
  t.a.mesh.sendFlood(p);
  t.net.run(300);
  ASSERT_EQ(t.b.mesh.path_rx.size(), 1u);
  ASSERT_EQ(t.a.mesh.path_rx.size(), 1u);   // reciprocal, sent by B as DIRECT via 'path'
  EXPECT_EQ(t.a.mesh.getNumHamAuthFail(), 0u);
}

TEST(HamMesh, AnonReqDeliveredAndKeyValidated) {
  Pair t;
  const uint8_t* S = t.a.mesh.secretFor(t.b.id());
  Bytes d = hex("00000065" "00");   // timestamp, type 0x00 (login, spec 6.4; content is the caller's)
  Packet* p = t.a.mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, t.a.mesh.self_id, t.b.id(), S, d.data(), d.size());
  ASSERT_NE(p, nullptr);
  t.a.mesh.sendFlood(p);
  t.net.run();
  ASSERT_EQ(t.b.mesh.anon_rx.size(), 1u);
  EXPECT_EQ(t.b.mesh.anon_rx[0].data, d);
  EXPECT_EQ(tohex(t.b.mesh.anon_rx[0].secret), S_AB);
  EXPECT_EQ(tohex(t.b.mesh.anon_rx[0].sender), PUB_A);
  EXPECT_EQ(t.b.mesh.getNumHamBadKey(), 0u);
}

// builds an ANON_REQ frame by hand with a given sender key (keys that cannot be valid)
static Bytes anonFrame(const Bytes& op, uint8_t dest, const Bytes& pub, const Bytes& key32) {
  Bytes pl = op; pl.push_back(dest); pl.insert(pl.end(), pub.begin(), pub.end());
  size_t tag_ofs = pl.size();
  pl.insert(pl.end(), 6, 0);
  Bytes d = hex("0000006500"); pl.insert(pl.end(), d.begin(), d.end());
  uint8_t h = (PAYLOAD_VER_4 << PH_VER_SHIFT) | (PAYLOAD_TYPE_ANON_REQ << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
  Bytes tag = refTag(key32.data(), h, pl, tag_ofs, 6);
  std::copy(tag.begin(), tag.end(), pl.begin() + tag_ofs);
  Bytes f; f.push_back(h); f.push_back(0);   // path_len 0
  Bytes stn = op; f.insert(f.end(), stn.begin(), stn.end());
  f.insert(f.end(), pl.begin(), pl.end());
  return f;
}

TEST(HamMesh, AnonReqWithInvalidOrSmallOrderKeyRejected) {
  Node b(SEED_B, "LB1XX");
  Bytes op = block("LA8DKA");
  Bytes zero_key(32, 0);   // the HMAC an attacker could make if S were all zero
  // y = 2: not on the curve (no valid x)
  Bytes not_point = hex("0200000000000000000000000000000000000000000000000000000000000000");
  // identity point (y = 1): small order, S would be all zero
  Bytes identity = hex("0100000000000000000000000000000000000000000000000000000000000000");
  b.radio.rx.push_back(anonFrame(op, b.mesh.self_id.pub_key[0], not_point, zero_key));
  b.radio.rx.push_back(anonFrame(op, b.mesh.self_id.pub_key[0], identity, zero_key));
  for (int i = 0; i < 50; i++) b.step();
  EXPECT_EQ(b.mesh.anon_rx.size(), 0u);
  EXPECT_EQ(b.mesh.getNumHamBadKey(), 2u);
}

TEST(HamMesh, GroupMessagesDeliveredWithoutSenderPrefix) {
  Pair t;
  Bytes d = hex("0000006500"); const char* s = "LA8DKA: Hei"; d.insert(d.end(), s, s + strlen(s));
  Bytes g = hex("ff00" "03" "414243");   // data_type, len, data
  t.a.mesh.sendFlood(t.a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, t.a.mesh.channels[0], d.data(), d.size()));
  t.a.mesh.sendFlood(t.a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_DATA, t.a.mesh.channels[0], g.data(), g.size()));
  t.net.run();
  ASSERT_EQ(t.b.mesh.group_rx.size(), 2u);
  EXPECT_EQ(t.b.mesh.group_rx[0].type, PAYLOAD_TYPE_GRP_TXT);
  EXPECT_EQ(t.b.mesh.group_rx[0].data, d);
  EXPECT_EQ(t.b.mesh.group_rx[1].type, PAYLOAD_TYPE_GRP_DATA);
  EXPECT_EQ(t.b.mesh.group_rx[1].data, g);
}

// same 1-byte channel hash, different PSK: the channel MAC keeps them apart
TEST(HamMesh, ChannelMacSeparatesChannelsWithSameHash) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX");
  Bytes psk1 = hex(PSK_PUBLIC);
  a.mesh.addChannel(psk1);
  // find a PSK with the same first hash byte
  Bytes psk2(16, 0);
  uint8_t h1[1], h2[1];
  Utils::sha256(h1, 1, psk1.data(), 16);
  for (int i = 0; i < 100000; i++) {
    memcpy(psk2.data(), &i, sizeof(i));
    Utils::sha256(h2, 1, psk2.data(), 16);
    if (h2[0] == h1[0] && psk2 != psk1) break;
  }
  ASSERT_EQ(h1[0], h2[0]);
  b.mesh.addChannel(psk2);
  Net net; net.nodes = {&a, &b};
  Bytes d = hex("0000006500414243");
  a.mesh.sendFlood(a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], d.data(), d.size()));
  net.run();
  EXPECT_EQ(b.mesh.group_rx.size(), 0u);
  b.mesh.addChannel(psk1);   // now with the right PSK as second candidate
  a.mesh.sendFlood(a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, a.mesh.channels[0], d.data(), d.size() - 1));
  net.run();
  ASSERT_EQ(b.mesh.group_rx.size(), 1u);
}

TEST(HamMesh, AdvertDeliveredAndForgedOpRejected) {
  Pair t;
  Bytes app = hex("814c4138444b41");
  Packet* p = t.a.mesh.createAdvert(t.a.mesh.self_id, app.data(), app.size());
  t.a.mesh.sendFlood(p);
  t.net.run();
  ASSERT_EQ(t.b.mesh.advert_rx.size(), 1u);
  EXPECT_EQ(tohex(t.b.mesh.advert_rx[0].pub), PUB_A);
  EXPECT_EQ(t.b.mesh.advert_rx[0].ts, 0x65000000u);
  EXPECT_EQ(t.b.mesh.advert_rx[0].app, app);

  // same advert with another (valid) OP: signature no longer matches
  Bytes stn, pl; uint8_t hdr;
  splitFrame(t.a.radio.tx[0], stn, pl, &hdr);
  pl[2] = 'B';   // LA8DKA -> LB8DKA, still a valid callsign
  Bytes f; f.push_back(hdr); f.push_back(0); f.insert(f.end(), stn.begin(), stn.end()); f.insert(f.end(), pl.begin(), pl.end());
  Node c(SEED_C, "LA1ABC");
  c.radio.rx.push_back(f);
  for (int i = 0; i < 50; i++) c.step();
  EXPECT_EQ(c.mesh.advert_rx.size(), 0u);
  // and unchanged it is accepted by the same node
  c.radio.rx.push_back(t.a.radio.tx[0]);
  for (int i = 0; i < 50; i++) c.step();
  EXPECT_EQ(c.mesh.advert_rx.size(), 1u);
}

TEST(HamMesh, AckMultipartTraceControlDelivered) {
  Pair t;
  uint8_t ack[4] = {0x78, 0x56, 0x34, 0x12};
  t.a.mesh.sendFlood(t.a.mesh.createAck(ack, 4));
  t.net.run(100);
  ASSERT_EQ(t.b.mesh.ack_rx.size(), 1u);
  EXPECT_EQ(t.b.mesh.ack_rx[0], 0x12345678u);

  // multipart ACK, zero hop
  t.a.mesh.sendZeroHop(t.a.mesh.createMultiAck(ack, 4, 1));
  t.net.run(100);
  ASSERT_EQ(t.b.mesh.ack_rx.size(), 2u);
  EXPECT_EQ(t.b.mesh.ack_rx[1], 0x12345678u);

  // TRACE to B, path = B's hash: B is the end of the path
  uint8_t bh = t.b.mesh.self_id.pub_key[0];
  t.a.mesh.sendDirect(t.a.mesh.createTrace(0x11223344, 0x55667788, 0), &bh, 1);
  t.net.run(100);
  // B forwards (if allowed) or reports; B is not forwarding, and B's hash is next hop -> nothing yet
  EXPECT_EQ(t.b.mesh.trace_rx.size(), 0u);
  t.b.mesh.forward = true;
  t.a.mesh.sendDirect(t.a.mesh.createTrace(0x11223345, 0x55667788, 0), &bh, 1);
  t.net.run(100);
  ASSERT_GE(t.a.mesh.trace_rx.size(), 1u);   // back at A: end of path reached
  EXPECT_EQ(t.a.mesh.trace_rx[0].tag, 0x11223345u);
  EXPECT_EQ(t.a.mesh.trace_rx[0].auth, 0x55667788u);
  EXPECT_EQ(t.a.mesh.trace_rx[0].hashes, Bytes(1, bh));
  t.b.mesh.forward = false;

  // CONTROL (zero hop, bit 7 set): handler sees the data without OP, as in VER_1
  Bytes ctl = hex("81" "00" "01020304");
  t.a.mesh.sendZeroHop(t.a.mesh.createControlData(ctl.data(), ctl.size()));
  t.net.run(100);
  ASSERT_EQ(t.b.mesh.control_rx.size(), 1u);
  EXPECT_EQ(t.b.mesh.control_rx[0], ctl);
}

// ---------- U3: what the HMAC covers ----------

// re-sends a frame with one change applied, returns whether B processed it
static bool deliveredAfter(const Bytes& orig, std::function<void(Packet&)> change) {
  Node b(SEED_B, "LB1XX");
  b.mesh.addContact(Identity(hex(PUB_A).data()));
  Packet p;
  EXPECT_TRUE(p.readFrom(orig.data(), (uint8_t)orig.size()));
  change(p);
  uint8_t raw[MAX_TRANS_UNIT];
  uint8_t n = p.writeTo(raw);
  EXPECT_GT(n, 0);
  Packet chk;
  if (!chk.readFrom(raw, n)) return false;   // rejected by the frame filter already
  b.radio.rx.push_back(Bytes(raw, raw + n));
  for (int i = 0; i < 50; i++) b.step();
  return b.mesh.peer_rx.size() == 1;
}

TEST(HamMesh, U3_HmacCoversHeaderOpAddressesAndData) {
  Node a(SEED_A, "LA8DKA", 4);
  Node b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  Bytes d = hex("0000006500486569");
  a.mesh.sendFlood(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size()));
  for (int i = 0; i < 50; i++) a.step();
  ASSERT_EQ(a.radio.tx.size(), 1u);
  const Bytes f = a.radio.tx[0];

  EXPECT_TRUE(deliveredAfter(f, [](Packet&) {}));
  // covered: type, OP (callsign and SSID), src, tag, every data byte
  EXPECT_FALSE(deliveredAfter(f, [](Packet& p) { p.header = (p.header & ~(PH_TYPE_MASK << PH_TYPE_SHIFT)) | (PAYLOAD_TYPE_REQ << PH_TYPE_SHIFT); }));
  EXPECT_FALSE(deliveredAfter(f, [](Packet& p) { p.payload[3] = 'B'; }));          // LA8DKA -> LA8BKA
  EXPECT_FALSE(deliveredAfter(f, [](Packet& p) { p.payload[0] ^= 0x10; }));        // SSID 4 -> 5
  for (size_t i = 7 + 2; i < 7 + 8 + d.size(); i++) {
    SCOPED_TRACE(i);
    EXPECT_FALSE(deliveredAfter(f, [i](Packet& p) { p.payload[i] ^= 0x01; }));
  }
  // not covered: route type, transport codes, path, STN (spec 2.3)
  EXPECT_TRUE(deliveredAfter(f, [](Packet& p) { p.header = (p.header & ~PH_ROUTE_MASK) | ROUTE_TYPE_TRANSPORT_FLOOD; p.transport_codes[0] = 0x1234; p.transport_codes[1] = 0x5678; }));
  EXPECT_TRUE(deliveredAfter(f, [](Packet& p) { p.path[0] = 0x99; p.path[1] = 0x98; p.setPathHashSizeAndCount(1, 2); }));
  EXPECT_TRUE(deliveredAfter(f, [](Packet& p) { Bytes s = block("LA1ABC", 9); memcpy(p.stn, s.data(), s.size()); p.stn_len = s.size(); }));
}

TEST(HamMesh, U3_WrongTagCountedAndStillForwarded) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  b.mesh.addContact(a.id());
  b.mesh.forward = true;
  Bytes d = hex("0000006500486569");
  a.mesh.sendFlood(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size()));
  for (int i = 0; i < 50; i++) a.step();
  Packet p; ASSERT_TRUE(p.readFrom(a.radio.tx[0].data(), (uint8_t)a.radio.tx[0].size()));
  p.payload[7 + 2] ^= 0xFF;   // break the tag
  uint8_t raw[MAX_TRANS_UNIT]; uint8_t n = p.writeTo(raw);
  b.radio.rx.push_back(Bytes(raw, raw + n));
  for (int i = 0; i < 50; i++) b.step();
  EXPECT_EQ(b.mesh.peer_rx.size(), 0u);
  EXPECT_EQ(b.mesh.getNumHamAuthFail(), 1u);
  ASSERT_EQ(b.radio.tx.size(), 1u);   // spec 2.3: not processed, forwarded as usual
  Bytes stn, pl; splitFrame(b.radio.tx[0], stn, pl);
  EXPECT_EQ(stn, block("LB1XX"));
  EXPECT_EQ(pl, payloadOf(&p));        // payload untouched, OP still A
}

// two contacts share the 1-byte prefix: each is tried (spec 1.4)
TEST(HamMesh, U3_SamePrefixCandidatesTried) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  // a fake contact with A's first key byte, listed first in B's contacts
  Identity fake(hex(PUB_A).data()); fake.pub_key[5] ^= 0x01;
  Contact c; c.id = fake; memset(c.secret, 0x42, sizeof(c.secret));
  b.mesh.contacts.push_back(c);
  b.mesh.addContact(a.id());
  Net net; net.nodes = {&a, &b};
  Bytes d = hex("0000006500486569");
  a.mesh.sendFlood(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size()));
  net.run(100);
  ASSERT_EQ(b.mesh.peer_rx.size(), 1u);
  EXPECT_EQ(b.mesh.peer_rx[0].idx, 1);
  EXPECT_EQ(b.mesh.getNumHamAuthFail(), 0u);
}

TEST(HamMesh, U3_UnknownSenderIsNotAnAuthFailure) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  Net net; net.nodes = {&a, &b};
  Bytes d = hex("0000006500486569");
  a.mesh.sendFlood(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size()));
  net.run(100);
  EXPECT_EQ(b.mesh.peer_rx.size(), 0u);
  EXPECT_EQ(b.mesh.getNumHamAuthFail(), 0u);
}

// ---------- spec 2.4: replayed packet is processed once ----------

TEST(HamMesh, ReplayedFrameProcessedOnce) {
  Pair t;
  Bytes d = hex("0000006500486569");
  t.a.mesh.sendFlood(t.a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, t.b.id(), t.a.mesh.secretFor(t.b.id()), d.data(), d.size()));
  t.a.mesh.sendFlood(t.a.mesh.createGroupDatagram(PAYLOAD_TYPE_GRP_TXT, t.a.mesh.channels[0], d.data(), d.size()));
  Bytes app = hex("81");
  t.a.mesh.sendFlood(t.a.mesh.createAdvert(t.a.mesh.self_id, app.data(), app.size()));
  t.net.run(100);
  ASSERT_EQ(t.a.radio.tx.size(), 3u);
  std::vector<Bytes> sent = t.a.radio.tx;
  for (auto& f : sent) {
    t.b.radio.rx.push_back(f);   // same frame again
    Packet p; ASSERT_TRUE(p.readFrom(f.data(), (uint8_t)f.size()));
    Bytes s = block("LA1ABC", 2); memcpy(p.stn, s.data(), s.size()); p.stn_len = s.size();
    p.path[0] = 0x77; p.setPathHashSizeAndCount(1, 1);   // as if via a repeater
    uint8_t raw[MAX_TRANS_UNIT]; uint8_t n = p.writeTo(raw);
    t.b.radio.rx.push_back(Bytes(raw, raw + n));
  }
  t.net.run(100);
  EXPECT_EQ(t.b.mesh.peer_rx.size(), 1u);
  EXPECT_EQ(t.b.mesh.group_rx.size(), 1u);
  EXPECT_EQ(t.b.mesh.advert_rx.size(), 1u);
}

// ---------- forwarding (spec 1.3, 1.5) ----------

TEST(HamMesh, FloodForwardKeepsOpReplacesStn) {
  Node a(SEED_A, "LA8DKA", 4), r(SEED_C, "LA1ABC", 9), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  b.mesh.addContact(a.id());
  r.mesh.forward = true;
  Net net; net.nodes = {&a, &r, &b};
  net.links = {{&a, &r}, {&r, &b}};
  Bytes d = hex("0000006500486569");
  a.mesh.sendFlood(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size()));
  net.run(200);
  ASSERT_EQ(b.mesh.peer_rx.size(), 1u);
  EXPECT_EQ(b.mesh.peer_rx[0].data, d);
  ASSERT_GE(r.radio.tx.size(), 1u);
  Bytes stn, pl, path;
  splitFrame(r.radio.tx[0], stn, pl, NULL, &path);
  EXPECT_EQ(stn, block("LA1ABC", 9));
  EXPECT_EQ(Bytes(pl.begin(), pl.begin() + 7), block("LA8DKA", 4));
  EXPECT_EQ(path, Bytes(1, r.mesh.self_id.pub_key[0]));
}

// frame with own STN + one more path entry: 255 forwarded, 256 not forwarded and counted
TEST(HamMesh, FloodForwardStopsAt255) {
  for (int extra = 0; extra <= 1; extra++) {
    SCOPED_TRACE(extra);
    Node r(SEED_C, LONGEST_CALL);   // STN 12 bytes
    r.mesh.forward = true;
    Bytes op = block("LA8DKA");     // received OP/STN 7 bytes
    // header + path_len + path(n) + STN(12) + payload(184) + 1 new hash = 255 + extra
    int path_n = 255 + extra - (1 + 1 + 12 + MAX_PACKET_PAYLOAD + 1);
    ASSERT_GE(path_n, 0);
    Bytes pl = op; pl.push_back(0x01); pl.push_back(0x02);   // ACK-like content
    while (pl.size() < MAX_PACKET_PAYLOAD) pl.push_back((uint8_t)pl.size());
    uint8_t h = (PAYLOAD_VER_4 << PH_VER_SHIFT) | (PAYLOAD_TYPE_ACK << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
    Bytes f; f.push_back(h); f.push_back((uint8_t)path_n);
    for (int i = 0; i < path_n; i++) f.push_back((uint8_t)(0xA0 + i));
    f.insert(f.end(), op.begin(), op.end());
    f.insert(f.end(), pl.begin(), pl.end());
    ASSERT_LE(f.size(), (size_t)MAX_TRANS_UNIT);
    r.radio.rx.push_back(f);
    for (int i = 0; i < 50; i++) r.step();
    ASSERT_EQ(r.mesh.ack_rx.size(), 1u);
    if (extra == 0) {
      ASSERT_EQ(r.radio.tx.size(), 1u);
      EXPECT_EQ(r.radio.tx[0].size(), 255u);
      EXPECT_EQ(r.mesh.getNumHamFwdTooLong(), 0u);
    } else {
      EXPECT_EQ(r.radio.tx.size(), 0u);
      EXPECT_EQ(r.mesh.getNumHamFwdTooLong(), 1u);
      EXPECT_EQ(r.mesh.getNumHamTxTooLong(), 0u);   // stopped in Mesh, before the send queue
    }
  }
}

// direct ACK forwarded by a repeater is re-created: OP must stay the original sender's
TEST(HamMesh, DirectAckForwardKeepsOriginalOp) {
  Node a(SEED_A, "LA8DKA", 4), r(SEED_C, "LA1ABC", 9), b(SEED_B, "LB1XX");
  r.mesh.forward = true;
  Net net; net.nodes = {&a, &r, &b};
  net.links = {{&a, &r}, {&r, &b}};
  uint8_t ack[4] = {0x78, 0x56, 0x34, 0x12};
  uint8_t path[1] = {r.mesh.self_id.pub_key[0]};
  a.mesh.sendDirect(a.mesh.createAck(ack, 4), path, 1);
  net.run(200);
  ASSERT_GE(b.mesh.ack_rx.size(), 1u);
  EXPECT_EQ(b.mesh.ack_rx[0], 0x12345678u);
  ASSERT_GE(r.radio.tx.size(), 1u);
  Bytes stn, pl;
  splitFrame(r.radio.tx[0], stn, pl);
  EXPECT_EQ(stn, block("LA1ABC", 9));
  Bytes expect = block("LA8DKA", 4); expect.insert(expect.end(), ack, ack + 4);
  EXPECT_EQ(pl, expect);
}

// direct datagram forwarded: payload untouched, path shortened
TEST(HamMesh, DirectForwardKeepsPayload) {
  Node a(SEED_A, "LA8DKA", 4), r(SEED_C, "LA1ABC", 9), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id());
  b.mesh.addContact(a.id());
  r.mesh.forward = true;
  Net net; net.nodes = {&a, &r, &b};
  net.links = {{&a, &r}, {&r, &b}};
  Bytes d = hex("0000006500486569");
  uint8_t path[1] = {r.mesh.self_id.pub_key[0]};
  a.mesh.sendDirect(a.mesh.createDatagram(PAYLOAD_TYPE_TXT_MSG, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size()), path, 1);
  net.run(200);
  ASSERT_EQ(b.mesh.peer_rx.size(), 1u);
  Bytes stn_a, pl_a, stn_r, pl_r;
  splitFrame(a.radio.tx[0], stn_a, pl_a);
  splitFrame(r.radio.tx[0], stn_r, pl_r);
  EXPECT_EQ(pl_a, pl_r);
  EXPECT_EQ(stn_r, block("LA1ABC", 9));
}

// a node without callsign receives, but forwards nothing (counted as no-STN, not as too long)
TEST(HamMesh, NoCallsignReceivesButDoesNotForward) {
  Node a(SEED_A, "LA8DKA"), r(SEED_C, nullptr);
  r.mesh.forward = true;
  uint8_t ack[4] = {1, 2, 3, 4};
  a.mesh.sendFlood(a.mesh.createAck(ack, 4));
  for (int i = 0; i < 50; i++) a.step();
  r.radio.rx.push_back(a.radio.tx[0]);
  for (int i = 0; i < 50; i++) r.step();
  EXPECT_EQ(r.mesh.ack_rx.size(), 1u);
  EXPECT_EQ(r.radio.tx.size(), 0u);
  EXPECT_EQ(r.mesh.getNumHamFwdTooLong(), 0u);
  EXPECT_EQ(r.mesh.getNumHamTxNoStation(), 1u);
}

// PATH with valid HMAC but path_len claiming more bytes than present: rejected, no callback
TEST(HamMesh, AuthenticatedButTruncatedPathRejected) {
  Node b(SEED_B, "LB1XX");
  b.mesh.addContact(Identity(hex(PUB_A).data()));
  Bytes S = hex(S_AB);
  Bytes kdm = dmKey(S.data());
  for (uint8_t claimed : {(uint8_t)3, (uint8_t)0xC1}) {   // 3 hashes but 1 present; reserved size
    SCOPED_TRACE(claimed);
    Bytes op = block("LA8DKA");
    Bytes pl = op; pl.push_back(b.mesh.self_id.pub_key[0]); pl.push_back(hex(PUB_A)[0]);
    size_t tag_ofs = pl.size(); pl.insert(pl.end(), 6, 0);
    pl.push_back(claimed); pl.push_back(0x31);   // path_len, one path byte, no extra_type
    uint8_t h = (PAYLOAD_VER_4 << PH_VER_SHIFT) | (PAYLOAD_TYPE_PATH << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
    Bytes tag = refTag(kdm.data(), h, pl, tag_ofs, 6);
    std::copy(tag.begin(), tag.end(), pl.begin() + tag_ofs);
    Bytes f; f.push_back(h); f.push_back(0); f.insert(f.end(), op.begin(), op.end()); f.insert(f.end(), pl.begin(), pl.end());
    b.radio.rx.push_back(f);
    for (int i = 0; i < 50; i++) b.step();
    EXPECT_EQ(b.mesh.path_rx.size(), 0u);
  }
}

// direct forward: path gets shorter, but a longer own STN can still exceed 255 (spec 1.3)
TEST(HamMesh, DirectForwardTooLongWithLongerStnCounted) {
  Node r(SEED_C, LONGEST_CALL);   // STN 12 bytes, received STN 7
  r.mesh.forward = true;
  Bytes op = block("LA8DKA");
  uint8_t rh = r.mesh.self_id.pub_key[0];
  // received: 1 + 1 + path(n) + 7 + 184 = 255  ->  forwarded: 1 + 1 + (n-1) + 12 + 184 = 259
  int n = 255 - (1 + 1 + 7 + MAX_PACKET_PAYLOAD);
  Bytes pl = op; while (pl.size() < MAX_PACKET_PAYLOAD) pl.push_back(0x41);
  uint8_t h = (PAYLOAD_VER_4 << PH_VER_SHIFT) | (PAYLOAD_TYPE_TXT_MSG << PH_TYPE_SHIFT) | ROUTE_TYPE_DIRECT;
  Bytes f; f.push_back(h); f.push_back((uint8_t)n);
  f.push_back(rh); for (int i = 1; i < n; i++) f.push_back(0x10 + i);
  f.insert(f.end(), op.begin(), op.end()); f.insert(f.end(), pl.begin(), pl.end());
  ASSERT_EQ(f.size(), 255u);
  r.radio.rx.push_back(f);
  for (int i = 0; i < 50; i++) r.step();
  EXPECT_EQ(r.radio.tx.size(), 0u);
  EXPECT_EQ(r.mesh.getNumHamFwdTooLong(), 1u);
}

// ---------- U14 in Mesh: HMAC failure lockout (spec 2.3) ----------

// A TXT_MSG/REQ from A to B with a broken tag, unique per 'n' (different timestamp, so a new packet hash)
static Bytes badTagFrame(Node& a, Node& b, uint8_t type, uint32_t n) {
  Bytes d = hex("0000006500486569");
  memcpy(d.data(), &n, 4);
  Packet* p = a.mesh.createDatagram(type, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size());
  EXPECT_NE(p, nullptr);
  uint8_t op = p->getHamOpLen();
  p->payload[op + 2] ^= 0xFF;   // break the tag
  uint8_t raw[MAX_TRANS_UNIT]; int len = a.mesh.hamWriteOwnFrame(p, raw);   // with A's STN
  EXPECT_GT(len, 0);
  a.mesh.releasePacket(p);
  return Bytes(raw, raw + len);
}
static Bytes goodFrame(Node& a, Node& b, uint8_t type, uint32_t n) {
  Bytes d = hex("0000006500486569");
  memcpy(d.data(), &n, 4);
  Packet* p = a.mesh.createDatagram(type, b.id(), a.mesh.secretFor(b.id()), d.data(), d.size());
  EXPECT_NE(p, nullptr);
  uint8_t raw[MAX_TRANS_UNIT]; int len = a.mesh.hamWriteOwnFrame(p, raw);
  EXPECT_GT(len, 0);
  a.mesh.releasePacket(p);
  return Bytes(raw, raw + len);
}
static void feed(Node& n, const Bytes& f, int steps = 50) {
  n.radio.rx.push_back(f);
  for (int i = 0; i < steps; i++) n.step();
}

TEST(HamMesh, U14_PrefixBlockedAfterTenFailuresAndStillForwarded) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX"), c(SEED_C, "LC1ABC");
  a.mesh.addContact(b.id()); b.mesh.addContact(a.id());
  c.mesh.addContact(b.id()); b.mesh.addContact(c.id());
  ASSERT_NE(a.id().pub_key[0], c.id().pub_key[0]);
  b.mesh.forward = true;

  for (uint32_t i = 1; i <= 9; i++) feed(b, badTagFrame(a, b, PAYLOAD_TYPE_TXT_MSG, i));
  EXPECT_EQ(b.mesh.getNumHamAuthFail(), 9u);
  feed(b, goodFrame(a, b, PAYLOAD_TYPE_TXT_MSG, 100));
  ASSERT_EQ(b.mesh.peer_rx.size(), 1u);              // 9 failures: not blocked yet

  feed(b, badTagFrame(a, b, PAYLOAD_TYPE_TXT_MSG, 10));
  EXPECT_EQ(b.mesh.getNumHamAuthFail(), 10u);
  EXPECT_EQ(b.mesh.getHamAuthLimiter().getNumPrefixBlocks(), 1u);

  size_t tx_before = b.radio.tx.size();
  feed(b, goodFrame(a, b, PAYLOAD_TYPE_TXT_MSG, 101));   // valid, but A's prefix is blocked
  EXPECT_EQ(b.mesh.peer_rx.size(), 1u);
  EXPECT_EQ(b.mesh.getHamAuthLimiter().getNumIgnored(), 1u);
  EXPECT_EQ(b.mesh.getNumHamAuthFail(), 10u);         // not checked, so not a new failure
  EXPECT_EQ(b.radio.tx.size(), tx_before + 1);        // spec 2.3: forwarded as usual

  feed(b, goodFrame(c, b, PAYLOAD_TYPE_TXT_MSG, 102));   // other sender prefix: delivered
  EXPECT_EQ(b.mesh.peer_rx.size(), 2u);

  b.clock.t += HAM_AUTH_BLOCK_MS;                     // 10 minutes later
  feed(b, goodFrame(a, b, PAYLOAD_TYPE_TXT_MSG, 103));
  EXPECT_EQ(b.mesh.peer_rx.size(), 3u);
}

TEST(HamMesh, U14_BlockedAnonReqSkipsKeyExchange) {
  Node b(SEED_B, "LB1XX");
  Bytes op = block("LA8DKA");
  Bytes zero_key(32, 0);
  // 10 ANON_REQs with a wrong tag, all with first key byte 0x07 (valid points or not, all fail)
  for (int i = 0; i < 10; i++) {
    Bytes pub(32, (uint8_t)(0x20 + i)); pub[0] = 0x07;
    feed(b, anonFrame(op, b.mesh.self_id.pub_key[0], pub, zero_key));
  }
  EXPECT_EQ(b.mesh.getHamAuthLimiter().getNumPrefixBlocks(), 1u);
  uint32_t bad = b.mesh.getNumHamBadKey(), fail = b.mesh.getNumHamAuthFail();
  EXPECT_EQ(bad + fail, 10u);
  // an invalid key with the blocked prefix is not even checked
  Bytes pub = hex("0700000000000000000000000000000000000000000000000000000000000000");
  feed(b, anonFrame(op, b.mesh.self_id.pub_key[0], pub, zero_key));
  EXPECT_EQ(b.mesh.getNumHamBadKey(), bad);
  EXPECT_EQ(b.mesh.getHamAuthLimiter().getNumIgnored(), 1u);
}

struct PauseProbe : public TestMesh {
  using TestMesh::TestMesh;
  bool cover_text = false;
  std::vector<std::pair<uint8_t, uint8_t>> events;
  bool hamAuthPauseCoversText() const override { return cover_text; }
  void onHamAuthEvent(uint8_t ev, uint8_t prefix) override { events.push_back({ev, prefix}); }
};

TEST(HamMesh, U14_GlobalPauseCoversRequestsNotOtherTypes) {
  for (bool cover_text : {false, true}) {
    Node a(SEED_A, "LA8DKA");
    FakeClock clock; FakeRadio radio; FixedRTC rtc; SeqRNG rng;
    StaticPoolPacketManager mgr{16}; SimpleMeshTables tables;
    PauseProbe b(radio, clock, rng, rtc, mgr, tables);
    rng.push(hex(SEED_B)); b.self_id = LocalIdentity(&rng); b.begin();
    ASSERT_TRUE(b.setHamStation(cs("LB1XX")));
    b.cover_text = cover_text;
    b.addContact(a.id()); a.mesh.addContact(Identity(b.self_id.pub_key));
    Node bn_view(SEED_B, NULL);   // only used as the 'dest' identity for A's packets
    auto step = [&]() { clock.t += 5; b.loop(); };
    auto put = [&](const Bytes& f) { radio.rx.push_back(f); for (int i = 0; i < 50; i++) step(); };

    // 31 failures from 31 different prefixes (no prefix block), via ANON_REQ with a wrong tag
    Bytes op = block("LA8DKA"), zero_key(32, 0);
    for (int i = 0; i < 31; i++) {
      Bytes pub(32, 0x33); pub[0] = (uint8_t)(0x80 + i); pub[1] = (uint8_t)i;
      put(anonFrame(op, b.self_id.pub_key[0], pub, zero_key));
    }
    EXPECT_EQ(b.getHamAuthLimiter().getNumGlobalPauses(), 1u);
    EXPECT_EQ(b.getHamAuthLimiter().getNumPrefixBlocks(), 0u);
    ASSERT_EQ(b.events.size(), 1u);
    EXPECT_EQ(b.events[0].first, ham::AUTH_EVENT_GLOBAL_PAUSE);

    // during the pause: REQ and ANON_REQ ignored, TXT_MSG only when the node says so, RESPONSE checked
    put(goodFrame(a, bn_view, PAYLOAD_TYPE_REQ, 200));
    Bytes d = hex("0000006500");
    Packet* p = a.mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, a.mesh.self_id, Identity(b.self_id.pub_key),
                                          a.mesh.secretFor(Identity(b.self_id.pub_key)), d.data(), d.size());
    ASSERT_NE(p, nullptr);
    uint8_t raw[MAX_TRANS_UNIT]; int len = a.mesh.hamWriteOwnFrame(p, raw); a.mesh.releasePacket(p);
    put(Bytes(raw, raw + len));
    EXPECT_EQ(b.anon_rx.size(), 0u);
    put(goodFrame(a, bn_view, PAYLOAD_TYPE_TXT_MSG, 201));
    put(goodFrame(a, bn_view, PAYLOAD_TYPE_RESPONSE, 202));
    size_t expect = cover_text ? 1u : 2u;   // RESPONSE always, TXT_MSG unless covered
    ASSERT_EQ(b.peer_rx.size(), expect) << cover_text;
    EXPECT_EQ(b.peer_rx.back().type, PAYLOAD_TYPE_RESPONSE);
    EXPECT_EQ(b.getHamAuthLimiter().getNumIgnored(), cover_text ? 3u : 2u);

    // after 10 minutes: requests are checked again
    clock.t += HAM_AUTH_BLOCK_MS;
    put(goodFrame(a, bn_view, PAYLOAD_TYPE_REQ, 203));
    EXPECT_EQ(b.peer_rx.size(), expect + 1);
    EXPECT_EQ(b.peer_rx.back().type, PAYLOAD_TYPE_REQ);
  }
}

TEST(HamMesh, U14_ThirtyFailuresNoPause) {
  Node a(SEED_A, "LA8DKA"), b(SEED_B, "LB1XX");
  a.mesh.addContact(b.id()); b.mesh.addContact(a.id());
  Bytes op = block("LA8DKA"), zero_key(32, 0);
  for (int i = 0; i < 30; i++) {
    Bytes pub(32, 0x44); pub[0] = (uint8_t)(0x80 + i);
    feed(b, anonFrame(op, b.mesh.self_id.pub_key[0], pub, zero_key));
  }
  EXPECT_EQ(b.mesh.getHamAuthLimiter().getNumGlobalPauses(), 0u);
  feed(b, goodFrame(a, b, PAYLOAD_TYPE_REQ, 300));
  EXPECT_EQ(b.mesh.peer_rx.size(), 1u);
}
