// Unit tests for the amateur mode frame (spec 1.3 and 1.5): Packet and Dispatcher.
// U9-U12, frame part. Payload contents per type (after OP) are tested in M1d.
#include <gtest/gtest.h>
#include <string.h>
#include <deque>
#include <vector>
#include "Packet.h"
#include "Dispatcher.h"
#include "helpers/StaticPoolPacketManager.h"
#include "helpers/ham/HamCallsign.h"

using namespace mesh;
typedef std::vector<uint8_t> Bytes;

// ---------- helpers ----------

static uint8_t hdr(uint8_t route, uint8_t type, uint8_t ver = PAYLOAD_VER_4) {
  return (uint8_t)((ver << PH_VER_SHIFT) | ((type & PH_TYPE_MASK) << PH_TYPE_SHIFT) | (route & PH_ROUTE_MASK));
}

static ham::Callsign cs(const char* c, uint8_t ssid = 0) {
  ham::Callsign x; memset(&x, 0, sizeof(x));
  strncpy(x.call, c, sizeof(x.call) - 1); x.ssid = ssid; return x;
}

static Bytes block(const char* c, uint8_t ssid = 0) {
  uint8_t b[HAM_CALL_BLOCK_MAX];
  size_t n = ham::encodeBlock(cs(c, ssid), b, sizeof(b));
  EXPECT_GT(n, 0u) << c;
  return Bytes(b, b + n);
}

static bool hasTransport(uint8_t route) {
  return route == ROUTE_TYPE_TRANSPORT_FLOOD || route == ROUTE_TYPE_TRANSPORT_DIRECT;
}

// header | transport | path_len | path | stn | payload
static Bytes frame(uint8_t header, uint8_t path_len, const Bytes& path, const Bytes& stn, const Bytes& payload) {
  Bytes f;
  f.push_back(header);
  if (hasTransport(header & PH_ROUTE_MASK)) { f.push_back(0x34); f.push_back(0x12); f.push_back(0x78); f.push_back(0x56); }
  f.push_back(path_len);
  f.insert(f.end(), path.begin(), path.end());
  f.insert(f.end(), stn.begin(), stn.end());
  f.insert(f.end(), payload.begin(), payload.end());
  return f;
}

static Bytes opPayload(const char* op, size_t total_len, uint8_t ssid = 0) {
  Bytes p = block(op, ssid);
  uint8_t v = 0x10;
  while (p.size() < total_len) p.push_back(v++);
  p.resize(total_len);
  return p;
}

static Bytes pathBytes(size_t n) {
  Bytes p;
  for (size_t i = 0; i < n; i++) p.push_back((uint8_t)(0xA0 + i));
  return p;
}

static bool parse(const Bytes& f, Packet& p) {
  if (f.empty() || f.size() > MAX_TRANS_UNIT) return false;
  return p.readFrom(f.data(), (uint8_t)f.size());
}

static Bytes write(const Packet& p) {
  uint8_t buf[MAX_TRANS_UNIT];
  uint8_t n = p.writeTo(buf);
  return Bytes(buf, buf + n);
}

// longest syntactically valid callsign: LOC(3) '/' PREFIX(2) DIGIT SUFFIX(4) = 11 chars, block 12 bytes
static const char* LONGEST_CALL = "JWX/LA1ABCD";

// ---------- Dispatcher harness ----------

struct FakeClock : public MillisecondClock {
  unsigned long t = 1000;
  unsigned long getMillis() override { return t; }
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
  uint32_t getEstAirtimeFor(int len_bytes) override { return 10; }
  float packetScore(float snr, int packet_len) override { return 1.0f; }  // high score: processed at once
  bool startSendRaw(const uint8_t* bytes, int len) override { tx.emplace_back(bytes, bytes + len); sending = true; return true; }
  bool isSendComplete() override { return sending; }
  void onSendFinished() override { sending = false; }
  bool isInRecvMode() const override { return !sending; }
};

class TestDispatcher : public Dispatcher {
public:
  int n_recv = 0;
  bool forward = true;     // retransmit everything received (like a repeater)
  int add_path = 0;        // path bytes added before forwarding (as Mesh does)
  bool tx_allowed = true;  // answer of the last-guard hook (spec 6.1)

  TestDispatcher(Radio& r, MillisecondClock& c, PacketManager& m) : Dispatcher(r, c, m) { }

protected:
  bool hamTransmitAllowed() const override { return tx_allowed; }

  DispatcherAction onRecvPacket(Packet* pkt) override {
    n_recv++;
    if (!forward) return ACTION_RELEASE;
    for (int i = 0; i < add_path; i++) {
      pkt->path[pkt->getPathByteLen()] = 0xEE;
      pkt->setPathHashCount(pkt->getPathHashCount() + 1);
    }
    return ACTION_RETRANSMIT(0);
  }
};

struct Harness {
  FakeClock clock;
  FakeRadio radio;
  StaticPoolPacketManager mgr{16};
  TestDispatcher d{radio, clock, mgr};
  Harness(const char* own = "LA8DKA", uint8_t ssid = 4) {
    d.begin();
    if (own) EXPECT_TRUE(d.setHamStation(cs(own, ssid)));
  }
  void run(int steps = 20) {
    for (int i = 0; i < steps; i++) { clock.t += 5; d.loop(); }
  }
  void receive(const Bytes& f) { radio.rx.push_back(f); run(); }
};

// ---------- U9: frame in/out, field positions ----------

TEST(HamFrame, U9_FieldPositionsFixedVector) {
  // TXT_MSG, flood, VER_4; path AA BB; STN LA8DKA node 4; payload OP LB1XX + 2 bytes
  const Bytes f = {
    0xC9,                                       // header: ver 3, type 2, route 1
    0x02, 0xAA, 0xBB,                           // path_len, path
    0x46, 'L', 'A', '8', 'D', 'K', 'A',         // STN block
    0x05, 'L', 'B', '1', 'X', 'X', 0x11, 0x22   // payload: OP block + data
  };
  Packet p;
  ASSERT_TRUE(parse(f, p));
  EXPECT_EQ(p.getPayloadVer(), PAYLOAD_VER_4);
  EXPECT_EQ(p.getPayloadType(), PAYLOAD_TYPE_TXT_MSG);
  EXPECT_EQ(p.getRouteType(), ROUTE_TYPE_FLOOD);
  EXPECT_EQ(p.getPathByteLen(), 2);
  EXPECT_EQ(p.path[0], 0xAA); EXPECT_EQ(p.path[1], 0xBB);
  ASSERT_EQ(p.stn_len, 7);
  EXPECT_EQ(memcmp(p.stn, &f[4], 7), 0);
  ASSERT_EQ(p.payload_len, 8);
  EXPECT_EQ(memcmp(p.payload, &f[11], 8), 0);
  EXPECT_EQ(p.getRawLength(), (int)f.size());
  EXPECT_EQ(write(p), f);
}

TEST(HamFrame, U9_FieldPositionsWithTransport) {
  const Bytes f = {
    0xC0 | (PAYLOAD_TYPE_ADVERT << 2) | ROUTE_TYPE_TRANSPORT_FLOOD,
    0x34, 0x12, 0x78, 0x56,                     // transport codes (little endian)
    0x00,                                       // path_len 0
    0x05, 'L', 'B', '1', 'X', 'X',              // STN
    0x06, 'L', 'A', '8', 'D', 'K', 'A', 0x99    // OP + 1 byte
  };
  Packet p;
  ASSERT_TRUE(parse(f, p));
  EXPECT_EQ(p.transport_codes[0], 0x1234);
  EXPECT_EQ(p.transport_codes[1], 0x5678);
  EXPECT_EQ(p.getPathByteLen(), 0);
  EXPECT_EQ(p.stn_len, 6);
  EXPECT_EQ(p.payload_len, 8);
  EXPECT_EQ(write(p), f);
}

TEST(HamFrame, U9_RoundTripAllTypesRoutesPathModes) {
  const char* calls[] = { "K1A", "LB1XX", "LA8DKA", "JW/LB1XX", LONGEST_CALL };
  int checked = 0;
  for (uint8_t type = 0; type <= PAYLOAD_TYPE_CONTROL; type++) {
    for (uint8_t route = 0; route < 4; route++) {
      for (uint8_t hs = 1; hs <= 3; hs++) {
        // count field is 6 bits: 63 x 1 byte, 32 x 2 byte (64, MAX_PATH_SIZE), 21 x 3 byte
        for (uint8_t cnt : { 0, 1, 5, (int)(hs == 1 ? 63 : MAX_PATH_SIZE / hs) }) {
          for (const char* c : calls) {
            uint8_t path_len = (uint8_t)(((hs - 1) << 6) | cnt);
            Bytes f = frame(hdr(route, type), path_len, pathBytes(cnt * hs), block(c, 15),
                            opPayload("LA8DKA", 30, 7));
            Packet p;
            ASSERT_TRUE(parse(f, p)) << "type " << (int)type << " route " << (int)route;
            EXPECT_EQ(p.getPayloadType(), type);
            EXPECT_EQ(p.getRouteType(), route);
            EXPECT_EQ(p.path_len, path_len);
            EXPECT_EQ(write(p), f);
            Packet q;
            ASSERT_TRUE(parse(write(p), q));
            EXPECT_EQ(write(q), f);
            checked++;
          }
        }
      }
    }
  }
  EXPECT_EQ(checked, 12 * 4 * 3 * 4 * 5);
}

TEST(HamFrame, U9_PacketWithoutStnIsNotReadable) {
  Packet p;
  p.header = hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK);
  Bytes op = opPayload("LA8DKA", 11);
  memcpy(p.payload, op.data(), op.size()); p.payload_len = op.size();
  p.stn_len = 0;
  Bytes f = write(p);
  ASSERT_EQ(f.size(), (size_t)p.getRawLength());
  EXPECT_EQ(f[2], 0x00);   // empty STN block after path_len 0
  Packet q;
  EXPECT_FALSE(parse(f, q));
}

// ---------- U10: duplicate hash ----------

TEST(HamFrame, U10_HashIgnoresStnAndPathButNotOp) {
  for (uint8_t type = 0; type <= PAYLOAD_TYPE_CONTROL; type++) {
    if (type == PAYLOAD_TYPE_TRACE) continue;   // TRACE also hashes path_len (upstream, unchanged)
    Packet a, b, c;
    ASSERT_TRUE(parse(frame(hdr(1, type), 0x01, pathBytes(1), block("LB1XX"), opPayload("LA8DKA", 40, 4)), a));
    ASSERT_TRUE(parse(frame(hdr(1, type), 0x03, pathBytes(3), block(LONGEST_CALL, 9), opPayload("LA8DKA", 40, 4)), b));
    ASSERT_TRUE(parse(frame(hdr(1, type), 0x01, pathBytes(1), block("LB1XX"), opPayload("LA8DKA", 40, 5)), c));
    uint8_t ha[MAX_HASH_SIZE], hb[MAX_HASH_SIZE], hc[MAX_HASH_SIZE];
    a.calculatePacketHash(ha); b.calculatePacketHash(hb); c.calculatePacketHash(hc);
    EXPECT_EQ(memcmp(ha, hb, MAX_HASH_SIZE), 0) << "type " << (int)type;
    EXPECT_NE(memcmp(ha, hc, MAX_HASH_SIZE), 0) << "type " << (int)type;
  }
}

TEST(HamFrame, U10_HashUnchangedWhenRepeaterSwapsStn) {
  Harness h("LA1ABC", 2);
  Bytes in = frame(hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG), 0x00, {}, block("LB1XX"), opPayload("LB1XX", 50));
  Packet before; ASSERT_TRUE(parse(in, before));
  h.receive(in);
  ASSERT_EQ(h.radio.tx.size(), 1u);
  Packet after; ASSERT_TRUE(parse(h.radio.tx[0], after));
  uint8_t h1[MAX_HASH_SIZE], h2[MAX_HASH_SIZE];
  before.calculatePacketHash(h1); after.calculatePacketHash(h2);
  EXPECT_EQ(memcmp(h1, h2, MAX_HASH_SIZE), 0);
}

// ---------- STN when sending ----------

TEST(HamFrame, OwnPacketGetsOwnStn) {
  Harness h("LA8DKA", 4);
  Packet* p = h.d.obtainNewPacket();
  ASSERT_NE(p, nullptr);
  p->header = hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
  p->path_len = 0;
  Bytes op = opPayload("LA8DKA", 20, 4);
  memcpy(p->payload, op.data(), op.size()); p->payload_len = op.size();
  h.d.sendPacket(p, 0);
  h.run();
  ASSERT_EQ(h.radio.tx.size(), 1u);
  EXPECT_EQ(h.radio.tx[0], frame(hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT), 0x00, {}, block("LA8DKA", 4), op));
}

TEST(HamFrame, RepeaterReplacesStnAndKeepsPayload) {
  Harness h("LA1ABC", 2);
  h.d.add_path = 1;
  Bytes op = opPayload("LB1XX", 60, 7);
  h.receive(frame(hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT), 0x01, {0x11}, block(LONGEST_CALL, 3), op));
  ASSERT_EQ(h.radio.tx.size(), 1u);
  // STN shorter than received one: frame shrinks, payload (with OP) untouched
  EXPECT_EQ(h.radio.tx[0], frame(hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT), 0x02, {0x11, 0xEE}, block("LA1ABC", 2), op));
}

// ---------- U11: frame length ----------

TEST(HamFrame, U11_ReceiveLimit255) {
  // 1 + 4 + 1 + 64 + 12 (longest valid STN) = 82; payload 173 gives 255, 174 gives 256
  // 64 path bytes = 32 two-byte hashes (path_len 0x60); 1-byte hashes stop at 63
  uint8_t h = hdr(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  Bytes f255 = frame(h, 0x60, pathBytes(64), block(LONGEST_CALL), opPayload("LA8DKA", 173));
  Bytes f256 = frame(h, 0x60, pathBytes(64), block(LONGEST_CALL), opPayload("LA8DKA", 174));
  ASSERT_EQ(f255.size(), 255u);
  ASSERT_EQ(f256.size(), 256u);
  FakeClock c; FakeRadio r; StaticPoolPacketManager m(4); TestDispatcher d(r, c, m);
  Packet p;
  EXPECT_TRUE(d.tryParsePacket(&p, f255.data(), (int)f255.size()));
  EXPECT_EQ(write(p), f255);
  EXPECT_FALSE(d.tryParsePacket(&p, f256.data(), (int)f256.size()));
}

TEST(HamFrame, U11_PayloadLimit184) {
  uint8_t h = hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  Packet p;
  EXPECT_TRUE(parse(frame(h, 0, {}, block("LB1XX"), opPayload("LA8DKA", MAX_PACKET_PAYLOAD)), p));
  EXPECT_FALSE(parse(frame(h, 0, {}, block("LB1XX"), opPayload("LA8DKA", MAX_PACKET_PAYLOAD + 1)), p));
}

// path_n bytes as 2-byte hashes (path_n even, up to 64)
static Packet* ownPacket(Harness& h, int path_n, int payload_n) {
  Packet* p = h.d.obtainNewPacket();
  p->header = hdr(ROUTE_TYPE_TRANSPORT_DIRECT, PAYLOAD_TYPE_REQ);
  p->transport_codes[0] = 1; p->transport_codes[1] = 2;
  p->setPathHashSizeAndCount(2, path_n / 2);
  memcpy(p->path, pathBytes(path_n).data(), path_n);
  Bytes op = opPayload("LA8DKA", payload_n);
  memcpy(p->payload, op.data(), payload_n); p->payload_len = payload_n;
  return p;
}

TEST(HamFrame, U11_SendLimitOwnPacket) {
  Harness h(LONGEST_CALL, 15);
  Packet* p = ownPacket(h, 64, 173);   // 1+4+1+64+12+173 = 255
  EXPECT_EQ(p->getPathByteLen(), 64);
  EXPECT_TRUE(h.d.hamFitsFrame(p));
  EXPECT_FALSE(h.d.hamFitsFrame(p, 1));
  h.d.sendPacket(p, 0); h.run();
  ASSERT_EQ(h.radio.tx.size(), 1u);
  EXPECT_EQ(h.radio.tx[0].size(), 255u);

  p = ownPacket(h, 64, 174);            // 256
  EXPECT_FALSE(h.d.hamFitsFrame(p));
  h.d.sendPacket(p, 0); h.run();
  EXPECT_EQ(h.radio.tx.size(), 1u);
  EXPECT_EQ(h.d.getNumHamTxTooLong(), 1u);
  EXPECT_EQ(h.mgr.getFreeCount(), 16);  // dropped packet returned to pool
}

TEST(HamFrame, U11_ForwardWithLongerStnAndAddedPath) {
  // received with STN K1A (4 bytes), repeater STN 12 bytes and one more path byte: +9 bytes
  uint8_t hh = hdr(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  // 1+4+1+62+4 = 72 before payload; payload 174 -> 246 received, 255 after forwarding
  Bytes ok = frame(hh, 62, pathBytes(62), block("K1A"), opPayload("LB1XX", 174));
  Bytes over = frame(hh, 62, pathBytes(62), block("K1A"), opPayload("LB1XX", 175));
  ASSERT_EQ(ok.size(), 246u);
  {
    Harness h(LONGEST_CALL, 1);
    h.d.add_path = 1;
    h.receive(ok);
    ASSERT_EQ(h.radio.tx.size(), 1u);
    EXPECT_EQ(h.radio.tx[0].size(), 255u);
    Packet p; ASSERT_TRUE(parse(h.radio.tx[0], p));
    EXPECT_EQ(p.getPathByteLen(), 63);
  }
  {
    Harness h(LONGEST_CALL, 1);
    h.d.add_path = 1;
    h.receive(over);
    EXPECT_EQ(h.d.n_recv, 1);
    EXPECT_EQ(h.radio.tx.size(), 0u);
    EXPECT_EQ(h.d.getNumHamTxTooLong(), 1u);
  }
}

// ---------- U12: receive filter, rejected frames are not forwarded ----------

static std::vector<std::pair<const char*, Bytes>> badFrames() {
  const uint8_t H = hdr(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
  const Bytes STN = block("LB1XX");
  const Bytes OP = opPayload("LA8DKA", 20);
  std::vector<std::pair<const char*, Bytes>> v;
  v.push_back({"VER_1", frame(hdr(1, 2, PAYLOAD_VER_1), 0, {}, STN, OP)});
  v.push_back({"VER_2", frame(hdr(1, 2, PAYLOAD_VER_2), 0, {}, STN, OP)});
  v.push_back({"VER_3", frame(hdr(1, 2, PAYLOAD_VER_3), 0, {}, STN, OP)});
  v.push_back({"type 0x0C", frame(hdr(1, 0x0C), 0, {}, STN, OP)});
  v.push_back({"type 0x0D", frame(hdr(1, 0x0D), 0, {}, STN, OP)});
  v.push_back({"type 0x0E", frame(hdr(1, 0x0E), 0, {}, STN, OP)});
  v.push_back({"RAW_CUSTOM", frame(hdr(1, PAYLOAD_TYPE_RAW_CUSTOM), 0, {}, STN, OP)});
  v.push_back({"do-not-retransmit marker 0xFF", frame(0xFF, 0, {}, STN, OP)});
  v.push_back({"STN missing (len 0)", frame(H, 0, {}, {0x00}, OP)});
  v.push_back({"STN len 2", frame(H, 0, {}, {0x02, 'K', '1'}, OP)});
  for (uint8_t n = 13; n <= 15; n++) {
    Bytes s = {n}; for (int i = 0; i < n; i++) s.push_back('A');
    v.push_back({"STN len 13-15", frame(H, 0, {}, s, OP)});
  }
  v.push_back({"STN lower case", frame(H, 0, {}, {0x05, 'l', 'b', '1', 'x', 'x'}, OP)});
  v.push_back({"STN dash", frame(H, 0, {}, {0x06, 'L', 'B', '1', 'X', 'X', '-'}, OP)});
  v.push_back({"STN not ITU", frame(H, 0, {}, {0x03, 'A', 'B', 'C'}, OP)});
  v.push_back({"STN ends in digit", frame(H, 0, {}, {0x04, 'L', 'B', '1', '2'}, OP)});
  v.push_back({"OP missing (no payload)", frame(H, 0, {}, STN, {})});
  v.push_back({"OP len 0", frame(H, 0, {}, STN, {0x00, 0x01, 0x02})});
  v.push_back({"OP invalid char", frame(H, 0, {}, STN, {0x05, 'L', 'B', '1', 'X', '*', 0x01})});
  v.push_back({"OP not ITU", frame(H, 0, {}, STN, {0x04, 'L', 'B', 'X', 'X', 0x01})});
  v.push_back({"OP truncated", frame(H, 0, {}, STN, {0x06, 'L', 'A', '8', 'D'})});
  v.push_back({"path hash size 4 (reserved)", frame(H, 0xC1, pathBytes(4), STN, OP)});
  v.push_back({"path over 64 bytes", frame(H, 0x40 | 33, pathBytes(66), STN, OP)});
  v.push_back({"path_len claims more than frame", frame(H, 40, pathBytes(3), {}, {})});
  v.push_back({"empty frame", {}});
  // every truncation of a valid frame that cuts the header area, STN or OP
  Bytes good = frame(hdr(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_TXT_MSG), 0x02, pathBytes(2), STN, OP);
  size_t op_end = 1 + 4 + 1 + 2 + STN.size() + 7;   // OP "LA8DKA" block is 7 bytes
  for (size_t n = 1; n < op_end; n++) v.push_back({"truncated before end of OP", Bytes(good.begin(), good.begin() + n)});
  return v;
}

TEST(HamFrame, U12_ParserRejects) {
  for (auto& b : badFrames()) {
    Packet p;
    EXPECT_FALSE(parse(b.second, p)) << b.first;
  }
}

TEST(HamFrame, U12_RejectedFramesAreNotProcessedOrForwarded) {
  Harness h;
  int n = 0;
  for (auto& b : badFrames()) {
    if (b.second.empty()) continue;   // radio never delivers 0 bytes
    h.receive(b.second);
    n++;
  }
  EXPECT_EQ(h.d.n_recv, 0);
  EXPECT_EQ(h.radio.tx.size(), 0u);
  EXPECT_EQ(h.d.getNumHamRxRejected(), (uint32_t)n);
  // a valid frame after all that is still processed and forwarded
  h.receive(frame(hdr(1, 2), 0, {}, block("LB1XX"), opPayload("LA8DKA", 20)));
  EXPECT_EQ(h.d.n_recv, 1);
  EXPECT_EQ(h.radio.tx.size(), 1u);
}

// ---------- send guard ----------

TEST(HamFrame, NothingIsSentWithoutOwnCallsign) {
  Harness h(nullptr);
  EXPECT_FALSE(h.d.hasHamStation());
  h.receive(frame(hdr(1, 2), 0, {}, block("LB1XX"), opPayload("LA8DKA", 20)));
  EXPECT_EQ(h.d.n_recv, 1);   // receiving works without callsign (spec 3.3)
  EXPECT_EQ(h.radio.tx.size(), 0u);
  EXPECT_EQ(h.d.getNumHamTxNoStation(), 1u);
}

TEST(HamFrame, SetHamStationRejectsInvalid) {
  Harness h;
  EXPECT_TRUE(h.d.hasHamStation());
  EXPECT_FALSE(h.d.setHamStation(cs("ABC")));
  EXPECT_FALSE(h.d.hasHamStation());          // invalid call clears STN: node goes silent
  EXPECT_FALSE(h.d.setHamStation(cs("la8dka")));
  EXPECT_FALSE(h.d.setHamStation(cs("LA8DKA", 16)));
  EXPECT_TRUE(h.d.setHamStation(cs("JW/LB1XX", 15)));
}

TEST(HamFrame, SendGuardDropsFramesFailingReceiveFilter) {
  Harness h;
  struct Case { uint8_t header; Bytes payload; };
  Case cases[] = {
    { hdr(1, 2, PAYLOAD_VER_1), opPayload("LA8DKA", 20) },      // not VER_4 (unchanged Mesh code)
    { hdr(1, PAYLOAD_TYPE_RAW_CUSTOM), opPayload("LA8DKA", 20) },
    { hdr(1, 0x0C), opPayload("LA8DKA", 20) },
    { hdr(1, 2), Bytes{0x01, 0x02, 0x03} },                      // no valid OP
  };
  for (auto& c : cases) {
    Packet* p = h.d.obtainNewPacket();
    p->header = c.header; p->path_len = 0;
    memcpy(p->payload, c.payload.data(), c.payload.size()); p->payload_len = c.payload.size();
    h.d.sendPacket(p, 0);
    h.run();
  }
  EXPECT_EQ(h.radio.tx.size(), 0u);
  EXPECT_EQ(h.d.getNumHamTxInvalid(), 4u);
  EXPECT_EQ(h.mgr.getFreeCount(), 16);
}

// ---------- last guard before transmit (spec 6.1, onBeforeTransmit hook) ----------

TEST(HamFrame, TransmitHookBlocksOwnAndForwardedFrames) {
  Harness h;
  h.d.tx_allowed = false;                       // e.g. active frequency outside the segment
  h.receive(frame(hdr(1, 2), 0, {}, block("LB1XX"), opPayload("LA8DKA", 20)));
  EXPECT_EQ(h.d.n_recv, 1);                     // receiving still works
  Packet* own = h.d.obtainNewPacket();
  ASSERT_NE(own, nullptr);
  own->header = hdr(1, 2);
  Bytes pl = opPayload("LA8DKA", 30);
  memcpy(own->payload, pl.data(), pl.size()); own->payload_len = pl.size();
  h.d.sendPacket(own, 1);
  h.run(40);
  EXPECT_EQ(h.radio.tx.size(), 0u);             // neither the forward nor our own packet went out
  EXPECT_EQ(h.d.getNumHamTxBlocked(), 2u);
  EXPECT_EQ(h.mgr.getOutboundTotal(), 0);       // dropped, not left in the queue

  h.d.tx_allowed = true;                        // settings fixed: transmitting works again
  h.receive(frame(hdr(1, 2), 0, {}, block("LB1XX"), opPayload("LA8DKA", 21)));
  h.run(40);
  EXPECT_EQ(h.radio.tx.size(), 1u);
  EXPECT_EQ(h.d.getNumHamTxBlocked(), 2u);
}
