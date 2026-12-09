// Firmware against the example packets in tools/ham-decoder/testvectors.json (spec 1a.1:
// the same vectors are used by the firmware test and the reference decoder).
// The vectors are made by gen_vectors.py from the specification, independent of this code;
// vectors.inc is generated from the same data (gen_vectors.py --check keeps it in step).
//
//   - every example frame passes the receive filter and is written back byte for byte
//   - Mesh creates the identical payload (same keys, timestamp and data)
//   - the receiving node accepts HMAC, channel MAC and signature, and delivers the content
//   - one changed byte makes the receiver drop it
//   - every rejected example is dropped and not forwarded
#include <gtest/gtest.h>
#include <string.h>
#include <deque>
#include <string>
#include <vector>
#include "Mesh.h"
#include "Utils.h"
#include "helpers/SimpleMeshTables.h"
#include "helpers/StaticPoolPacketManager.h"
#include "helpers/ham/HamCallsign.h"
#include "helpers/ham/HamCrypto.h"

using namespace mesh;
typedef std::vector<uint8_t> Bytes;

enum CreateFn { CREATE_NONE, CREATE_DATAGRAM, CREATE_ACK, CREATE_ADVERT, CREATE_GROUP, CREATE_ANON,
                CREATE_PATH, CREATE_TRACE, CREATE_MULTIACK, CREATE_CONTROL };

struct HamVector {
  const char* name;
  const uint8_t* frame; size_t frame_len;
  const uint8_t* payload; size_t payload_len;
  CreateFn fn;
  int a;          // DATAGRAM/GROUP: type, PATH: path_len, MULTIACK: remaining
  int b;          // PATH: extra_type, TRACE: flags
  uint32_t u1;    // TRACE: tag
  uint32_t u2;    // TRACE: auth code
  const uint8_t* data; size_t data_len;
  const uint8_t* aux; size_t aux_len;       // PATH: path, TRACE: path hashes
  const uint8_t* extra; size_t extra_len;   // PATH: extra
  const uint8_t* psk; size_t psk_len;       // GROUP: channel PSK
};
struct HamRejected { const char* name; const uint8_t* frame; size_t len; };

#include "vectors.inc"

static const size_t N_VECTORS = sizeof(VECTORS) / sizeof(VECTORS[0]);
static const size_t N_REJECTED = sizeof(REJECTED) / sizeof(REJECTED[0]);

// ---------- helpers ----------

static Bytes hex(const char* h) {
  Bytes b;
  for (size_t i = 0; h[i] && h[i + 1]; i += 2) { unsigned v; sscanf(&h[i], "%2x", &v); b.push_back((uint8_t)v); }
  return b;
}
static Bytes B(const uint8_t* p, size_t n) { return Bytes(p, p + n); }
static Bytes payloadOf(const Packet* p) { return B(p->payload, p->payload_len); }
static const HamVector& vec(const char* name) {
  for (size_t i = 0; i < N_VECTORS; i++) if (strcmp(VECTORS[i].name, name) == 0) return VECTORS[i];
  ADD_FAILURE() << "no vector " << name;
  return VECTORS[0];
}
static ham::Callsign cs(const char* c, uint8_t ssid) {
  ham::Callsign x; memset(&x, 0, sizeof(x)); strncpy(x.call, c, sizeof(x.call) - 1); x.ssid = ssid; return x;
}

static const char* SEED_A = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
static const char* SEED_B = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
static const char* PSK_PUBLIC = "8b3387e9c5cdea6ac9e5edbaa115cd72";
static const char* PSK_TEST   = "9cd8fcf22a47333b591d96a2b848b73f";   // SHA-256("#test")[0..15]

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
  void random(uint8_t* dest, size_t sz) override {
    for (size_t i = 0; i < sz; i++) { if (!q.empty()) { dest[i] = q.front(); q.pop_front(); } else dest[i] = ctr++; }
  }
};
struct FakeRadio : public Radio {
  std::deque<Bytes> rx;
  std::vector<Bytes> tx;
  bool sending = false;
  int recvRaw(uint8_t* bytes, int sz) override {
    if (rx.empty()) return 0;
    Bytes f = rx.front(); rx.pop_front();
    int n = (int)f.size() < sz ? (int)f.size() : sz;
    memcpy(bytes, f.data(), n);
    return n;
  }
  uint32_t getEstAirtimeFor(int) override { return 10; }
  float packetScore(float, int) override { return 1.0f; }
  bool startSendRaw(const uint8_t* bytes, int len) override { tx.emplace_back(bytes, bytes + len); sending = true; return true; }
  bool isSendComplete() override { return sending; }
  void onSendFinished() override { sending = false; }
  bool isInRecvMode() const override { return !sending; }
};

struct Contact { Identity id; uint8_t secret[PUB_KEY_SIZE]; };

class VecMesh : public Mesh {
public:
  std::vector<Contact> contacts;
  std::vector<int> matches;
  std::vector<GroupChannel> channels;
  bool forward = false;

  int n_events = 0;
  std::vector<std::pair<uint8_t, Bytes>> peer_rx;          // type, data
  std::vector<Bytes> path_extra;                           // extra_type(1) || path || extra
  std::vector<std::pair<Bytes, Bytes>> anon_rx;            // sender, data
  std::vector<std::pair<uint8_t, Bytes>> group_rx;         // type, data
  std::vector<Bytes> advert_rx;                            // app_data
  std::vector<uint32_t> ack_rx;
  std::vector<Bytes> control_rx;

  VecMesh(Radio& r, MillisecondClock& ms, RNG& rng, RTCClock& rtc, PacketManager& m, MeshTables& t)
    : Mesh(r, ms, rng, rtc, m, t) { }

  void addContact(const Identity& id) {
    Contact c; c.id = id; self_id.calcSharedSecret(c.secret, id); contacts.push_back(c);
  }
  void addChannel(const Bytes& psk) {
    GroupChannel ch; memset(&ch, 0, sizeof(ch));
    memcpy(ch.secret, psk.data(), psk.size());
    Utils::sha256(ch.hash, PATH_HASH_SIZE, psk.data(), (int)psk.size());
    channels.push_back(ch);
  }
  const GroupChannel* channelFor(const uint8_t* psk, size_t len) {
    for (auto& c : channels) if (memcmp(c.secret, psk, len) == 0) return &c;
    return NULL;
  }

protected:
  bool allowPacketForward(const Packet*) override { return forward; }
  uint32_t getRetransmitDelay(const Packet*) override { return 0; }
  int searchPeersByHash(const uint8_t* hash) override {
    matches.clear();
    for (size_t i = 0; i < contacts.size(); i++) if (contacts[i].id.isHashMatch(hash)) matches.push_back((int)i);
    return (int)matches.size();
  }
  void getPeerSharedSecret(uint8_t* dest, int idx) override { memcpy(dest, contacts[matches[idx]].secret, PUB_KEY_SIZE); }
  void onPeerDataRecv(Packet*, uint8_t type, int, const uint8_t*, uint8_t* data, size_t len) override {
    n_events++; peer_rx.push_back({type, B(data, len)});
  }
  bool onPeerPathRecv(Packet*, int, const uint8_t*, uint8_t* path, uint8_t path_len, uint8_t extra_type, uint8_t* extra, uint8_t extra_len) override {
    n_events++;
    Bytes x(1, extra_type);
    size_t pb = (path_len & 63) * ((path_len >> 6) + 1);
    x.insert(x.end(), path, path + pb);
    x.insert(x.end(), extra, extra + extra_len);
    path_extra.push_back(x);
    return false;
  }
  void onAnonDataRecv(Packet*, const uint8_t*, const Identity& sender, uint8_t* data, size_t len) override {
    n_events++; anon_rx.push_back({B(sender.pub_key, PUB_KEY_SIZE), B(data, len)});
  }
  int searchChannelsByHash(const uint8_t* hash, GroupChannel out[], int max) override {
    int n = 0;
    for (auto& c : channels) if (c.hash[0] == hash[0] && n < max) out[n++] = c;
    return n;
  }
  void onGroupDataRecv(Packet*, uint8_t type, const GroupChannel&, uint8_t* data, size_t len) override {
    n_events++; group_rx.push_back({type, B(data, len)});
  }
  void onAdvertRecv(Packet*, const Identity&, uint32_t, const uint8_t* app, size_t app_len) override {
    n_events++; advert_rx.push_back(B(app, app_len));
  }
  void onAckRecv(Packet*, uint32_t ack_crc) override { n_events++; ack_rx.push_back(ack_crc); }
  void onTraceRecv(Packet*, uint32_t, uint32_t, uint8_t, const uint8_t*, const uint8_t*, uint8_t) override { n_events++; }
  void onControlDataRecv(Packet* pkt) override { n_events++; control_rx.push_back(payloadOf(pkt)); }
};

struct Node {
  FakeClock clock;
  FakeRadio radio;
  FixedRTC rtc;
  SeqRNG rng;
  StaticPoolPacketManager mgr{16};
  SimpleMeshTables tables;
  VecMesh mesh{radio, clock, rng, rtc, mgr, tables};

  Node(const char* seed_hex, const char* call, uint8_t ssid) {
    Bytes s = hex(seed_hex);
    rng.q.insert(rng.q.end(), s.begin(), s.end());
    mesh.self_id = LocalIdentity(&rng);
    mesh.begin();
    EXPECT_TRUE(mesh.setHamStation(cs(call, ssid)));
    mesh.addChannel(hex(PSK_PUBLIC));
    mesh.addChannel(hex(PSK_TEST));
  }
  Identity id() const { return Identity(mesh.self_id.pub_key); }
  void receive(const uint8_t* f, size_t n) {
    radio.rx.push_back(B(f, n));
    for (int i = 0; i < 50; i++) { clock.t += 5; mesh.loop(); }
  }
};

// node A = LA8DKA-4, node B = LB1XX, each with the other as contact
struct World {
  Node a{SEED_A, "LA8DKA", 4};
  Node b{SEED_B, "LB1XX", 0};
  World() { a.mesh.addContact(b.id()); b.mesh.addContact(a.id()); }
  bool opIsA(const HamVector& v) { return v.payload[0] == 0x46 && memcmp(&v.payload[1], "LA8DKA", 6) == 0; }
};

// ---------- frame ----------

TEST(HamVectors, EveryExampleParsesAndRoundTrips) {
  ASSERT_GE(N_VECTORS, 12u);
  bool type_seen[16] = { false };
  for (size_t i = 0; i < N_VECTORS; i++) {
    const HamVector& v = VECTORS[i];
    SCOPED_TRACE(v.name);
    Packet p;
    ASSERT_TRUE(p.readFrom(v.frame, (uint8_t)v.frame_len));
    EXPECT_EQ(p.getPayloadVer(), PAYLOAD_VER_4);
    EXPECT_EQ(payloadOf(&p), B(v.payload, v.payload_len));
    EXPECT_EQ(p.getHamOpLen(), (v.payload[0] & 0x0F) + 1);
    uint8_t out[MAX_TRANS_UNIT];
    uint8_t n = p.writeTo(out);
    EXPECT_EQ(B(out, n), B(v.frame, v.frame_len));
    type_seen[p.getPayloadType()] = true;
  }
  for (int t = 0; t <= PAYLOAD_TYPE_CONTROL; t++) EXPECT_TRUE(type_seen[t]) << "no example for type " << t;
}

TEST(HamVectors, RejectedExamplesDroppedAndNotForwarded) {
  ASSERT_GE(N_REJECTED, 10u);
  for (size_t i = 0; i < N_REJECTED; i++) {
    const HamRejected& r = REJECTED[i];
    SCOPED_TRACE(r.name);
    if (r.len > MAX_TRANS_UNIT) continue;   // a radio never delivers more than 255 bytes (U11 in test_ham_frame)
    Packet p;
    EXPECT_FALSE(p.readFrom(r.frame, (uint8_t)r.len));
    World w;
    w.b.mesh.forward = true;
    uint32_t before = w.b.mesh.getNumHamRxRejected();
    w.b.receive(r.frame, r.len);
    EXPECT_EQ(w.b.mesh.n_events, 0);
    EXPECT_TRUE(w.b.radio.tx.empty());
    EXPECT_EQ(w.b.mesh.getNumHamRxRejected(), before + 1);
  }
}

// ---------- firmware makes the same payload ----------

TEST(HamVectors, FirmwareCreatesIdenticalPayload) {
  int made = 0;
  for (size_t i = 0; i < N_VECTORS; i++) {
    const HamVector& v = VECTORS[i];
    if (v.fn == CREATE_NONE) continue;
    SCOPED_TRACE(v.name);
    World w;
    Node& me = w.opIsA(v) ? w.a : w.b;
    Node& other = w.opIsA(v) ? w.b : w.a;
    const uint8_t* S = me.mesh.contacts[0].secret;
    Packet* p = NULL;
    switch (v.fn) {
      case CREATE_DATAGRAM: p = me.mesh.createDatagram((uint8_t)v.a, other.id(), S, v.data, v.data_len); break;
      case CREATE_ACK:      p = me.mesh.createAck(v.data, (uint8_t)v.data_len); break;
      case CREATE_ADVERT:   p = me.mesh.createAdvert(me.mesh.self_id, v.data, v.data_len); break;
      case CREATE_GROUP: {
        const GroupChannel* ch = me.mesh.channelFor(v.psk, v.psk_len);
        ASSERT_NE(ch, nullptr);
        p = me.mesh.createGroupDatagram((uint8_t)v.a, *ch, v.data, v.data_len);
        break;
      }
      case CREATE_ANON:     p = me.mesh.createAnonDatagram(PAYLOAD_TYPE_ANON_REQ, me.mesh.self_id, other.id(), S, v.data, v.data_len); break;
      case CREATE_PATH:     p = me.mesh.createPathReturn(other.id(), S, v.aux, (uint8_t)v.a, (uint8_t)v.b, v.extra, v.extra_len); break;
      case CREATE_TRACE:
        p = me.mesh.createTrace(v.u1, v.u2, (uint8_t)v.b);
        if (p) { memcpy(&p->payload[p->payload_len], v.aux, v.aux_len); p->payload_len += v.aux_len; }   // as sendDirect does
        break;
      case CREATE_MULTIACK: p = me.mesh.createMultiAck(v.data, (uint8_t)v.data_len, (uint8_t)v.a); break;
      case CREATE_CONTROL:  p = me.mesh.createControlData(v.data, v.data_len); break;
      default: break;
    }
    ASSERT_NE(p, nullptr);
    EXPECT_EQ(payloadOf(p), B(v.payload, v.payload_len));
    EXPECT_EQ(p->header & ~PH_ROUTE_MASK, v.frame[0] & ~PH_ROUTE_MASK);
    me.mesh.releasePacket(p);
    made++;
  }
  EXPECT_GE(made, 14);
}

// ---------- firmware accepts the independent tags and delivers the content ----------

struct Delivery { const char* name; char to; };
static const Delivery DELIVERED[] = {
  {"RESPONSE", 'A'}, {"TXT_MSG", 'B'}, {"ACK", 'A'}, {"ADVERT", 'B'}, {"ADVERT_LOCATION", 'A'},
  {"GRP_TXT", 'B'}, {"GRP_DATA", 'A'}, {"ANON_REQ", 'B'}, {"PATH", 'A'}, {"PATH_EMPTY", 'B'},
  {"CONTROL", 'B'}, {"GRP_TXT_REGION", 'A'}, {"MAX_FRAME", 'B'},
};

static void checkContent(const HamVector& v, VecMesh& m) {
  const uint8_t type = (v.frame[0] >> PH_TYPE_SHIFT) & PH_TYPE_MASK;
  switch (type) {
    case PAYLOAD_TYPE_RESPONSE:
    case PAYLOAD_TYPE_TXT_MSG:
      ASSERT_EQ(m.peer_rx.size(), 1u);
      EXPECT_EQ(m.peer_rx[0].first, type);
      EXPECT_EQ(m.peer_rx[0].second, B(v.data, v.data_len));
      break;
    case PAYLOAD_TYPE_ACK: {
      ASSERT_EQ(m.ack_rx.size(), 1u);
      uint32_t ack; memcpy(&ack, v.data, 4);
      EXPECT_EQ(m.ack_rx[0], ack);
      break;
    }
    case PAYLOAD_TYPE_ADVERT:
      ASSERT_EQ(m.advert_rx.size(), 1u);
      EXPECT_EQ(m.advert_rx[0], B(v.data, v.data_len));
      break;
    case PAYLOAD_TYPE_GRP_TXT:
    case PAYLOAD_TYPE_GRP_DATA: {
      ASSERT_EQ(m.group_rx.size(), 1u);
      EXPECT_EQ(m.group_rx[0].first, type);
      size_t op = (v.payload[0] & 0x0F) + 1;
      EXPECT_EQ(m.group_rx[0].second, B(&v.payload[op + 5], v.payload_len - op - 5));
      break;
    }
    case PAYLOAD_TYPE_ANON_REQ:
      ASSERT_EQ(m.anon_rx.size(), 1u);
      EXPECT_EQ(m.anon_rx[0].second, B(v.data, v.data_len));
      break;
    case PAYLOAD_TYPE_PATH: {
      ASSERT_EQ(m.path_extra.size(), 1u);
      size_t op = (v.payload[0] & 0x0F) + 1;
      const uint8_t* d = &v.payload[op + 8];          // path_len path extra_type extra
      size_t pb = (d[0] & 63) * ((d[0] >> 6) + 1);
      Bytes exp(1, d[1 + pb] & 0x0F);
      exp.insert(exp.end(), d + 1, d + 1 + pb);
      exp.insert(exp.end(), d + 2 + pb, v.payload + v.payload_len);
      EXPECT_EQ(m.path_extra[0], exp);
      break;
    }
    case PAYLOAD_TYPE_CONTROL: {
      ASSERT_EQ(m.control_rx.size(), 1u);
      size_t op = (v.payload[0] & 0x0F) + 1;
      EXPECT_EQ(m.control_rx[0], B(&v.payload[op], v.payload_len - op));
      break;
    }
    default:
      FAIL() << "no content check for type " << (int)type;
  }
}

TEST(HamVectors, ReceiverAcceptsAndDelivers) {
  for (const Delivery& d : DELIVERED) {
    const HamVector& v = vec(d.name);
    SCOPED_TRACE(v.name);
    World w;
    Node& rx = d.to == 'A' ? w.a : w.b;
    uint32_t fail_before = rx.mesh.getNumHamAuthFail();
    rx.receive(v.frame, v.frame_len);
    EXPECT_EQ(rx.mesh.n_events, 1);
    EXPECT_EQ(rx.mesh.getNumHamAuthFail(), fail_before);
    checkContent(v, rx.mesh);
  }
}

TEST(HamVectors, ChangedByteIsDropped) {
  for (const Delivery& d : DELIVERED) {
    const HamVector& v = vec(d.name);
    const uint8_t type = (v.frame[0] >> PH_TYPE_SHIFT) & PH_TYPE_MASK;
    if (type == PAYLOAD_TYPE_ACK || type == PAYLOAD_TYPE_CONTROL) continue;   // not authenticated (spec 1.1)
    SCOPED_TRACE(v.name);
    World w;
    Node& rx = d.to == 'A' ? w.a : w.b;
    Bytes f = B(v.frame, v.frame_len);
    f.back() ^= 0x01;                       // last byte of the payload: data, text or app_data
    rx.receive(f.data(), f.size());
    EXPECT_EQ(rx.mesh.n_events, 0);
  }
}

// REQ is sent direct over a path, so the receiver only forwards it here. Its tag is checked
// with the firmware's own key derivation instead.
TEST(HamVectors, DirectReqTagMatchesFirmwareKey) {
  const HamVector& v = vec("REQ");
  World w;
  uint8_t k[32];
  ham::deriveDmKey(w.a.mesh.contacts[0].secret, k);
  size_t op = (v.payload[0] & 0x0F) + 1;
  size_t tag_ofs = op + 2;
  uint8_t t[6];
  ham::hmacTag(k, v.frame[0] & 0xFC, v.payload, tag_ofs, &v.payload[tag_ofs + 6], v.payload_len - tag_ofs - 6, t, 6);
  EXPECT_EQ(B(t, 6), B(&v.payload[tag_ofs], 6));
}
