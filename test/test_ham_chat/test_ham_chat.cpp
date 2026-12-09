// Companion side of amateur mode through BaseChatMesh (spec 1.6, 4.2, 6.4, 7.5):
// login without password, ANON_REQ type field, DM text cut for long callsigns,
// export/import of the node's own advert with STN, and end-to-end DM with ACK.
#include <gtest/gtest.h>
#include <string.h>
#include <algorithm>
#include <deque>
#include <string>
#include <vector>
#include "helpers/BaseChatMesh.h"
#include "helpers/SimpleMeshTables.h"
#include "helpers/StaticPoolPacketManager.h"
#include "helpers/ham/HamCallsign.h"
#include "helpers/ham/HamCrypto.h"
#include "helpers/ham/HamCompanion.h"
#include "Utils.h"

using namespace mesh;
typedef std::vector<uint8_t> Bytes;

static Bytes hex(const char* h) {
  Bytes b;
  for (size_t i = 0; h[i] && h[i + 1]; i += 2) { unsigned v; sscanf(&h[i], "%2x", &v); b.push_back((uint8_t)v); }
  return b;
}
static std::string tohex(const uint8_t* p, size_t n) {
  std::string s; char t[3];
  for (size_t i = 0; i < n; i++) { snprintf(t, sizeof(t), "%02x", p[i]); s += t; }
  return s;
}
static ham::Callsign cs(const char* c, uint8_t ssid = 0) {
  ham::Callsign x; memset(&x, 0, sizeof(x)); strncpy(x.call, c, sizeof(x.call) - 1); x.ssid = ssid; return x;
}
static Bytes block(const char* c, uint8_t ssid = 0) {
  uint8_t b[HAM_CALL_BLOCK_MAX]; size_t n = ham::encodeBlock(cs(c, ssid), b, sizeof(b)); return Bytes(b, b + n);
}

static const char* SEED_A = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
static const char* SEED_B = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
static const char* PUB_B  = "cd14b37f956e953194ff7fb73b3d81dcc561d61a7538094b7c3e1a643ee5f3aa";
static const char* S_AB   = "41f2b580306790d92530e0a8e848c5ebb570aa412ad908b9713a0d11225b2758";
static const char* LONGEST_CALL = "JWX/LA1ABCD";   // 11 chars, OP block 12 bytes

// ---------- harness ----------

struct FakeClock : public MillisecondClock { unsigned long t = 1000; unsigned long getMillis() override { return t; } };
struct FixedRTC : public RTCClock {
  uint32_t now = 0x65000000;
  uint32_t getCurrentTime() override { return now; }
  void setCurrentTime(uint32_t time) override { now = time; }
};
struct SeqRNG : public RNG {
  std::deque<uint8_t> q; uint8_t ctr = 0x55;
  void push(const Bytes& b) { q.insert(q.end(), b.begin(), b.end()); }
  void random(uint8_t* d, size_t n) override { for (size_t i = 0; i < n; i++) { if (!q.empty()) { d[i] = q.front(); q.pop_front(); } else d[i] = ctr++; } }
};
struct FakeRadio : public Radio {
  std::deque<Bytes> rx; std::vector<Bytes> tx; size_t delivered = 0; bool sending = false;
  int recvRaw(uint8_t* bytes, int sz) override {
    if (rx.empty()) return 0;
    Bytes f = rx.front(); rx.pop_front();
    int n = (int)f.size() < sz ? (int)f.size() : sz; memcpy(bytes, f.data(), n); return n;
  }
  uint32_t getEstAirtimeFor(int) override { return 10; }
  float packetScore(float, int) override { return 1.0f; }
  bool startSendRaw(const uint8_t* b, int len) override { tx.emplace_back(b, b + len); sending = true; return true; }
  bool isSendComplete() override { return sending; }
  void onSendFinished() override { sending = false; }
  bool isInRecvMode() const override { return !sending; }
};

struct MsgRx { std::string text; uint32_t ts; };

class TestChat : public BaseChatMesh {
public:
  std::vector<MsgRx> msgs;
  std::vector<uint32_t> acks;
  std::vector<std::string> discovered;
  std::vector<GroupChannel> chans;
  std::vector<std::string> chan_msgs;

  TestChat(Radio& r, MillisecondClock& ms, RNG& rng, RTCClock& rtc, PacketManager& m, MeshTables& t)
    : BaseChatMesh(r, ms, rng, rtc, m, t) { }

  Packet* exportSelf(uint8_t* raw, int& len) {
    Packet* p = createSelfAdvert("LA8DKA-7 Test");
    if (p == NULL) { len = 0; return NULL; }
    p->header |= ROUTE_TYPE_FLOOD;
    len = hamWriteOwnFrame(p, raw);
    return p;
  }
  void release(Packet* p) { releasePacket(p); }
  int ownStnLen() const { return ham_stn_len; }

protected:
  void onDiscoveredContact(ContactInfo& c, bool, uint8_t, const uint8_t*) override { discovered.push_back(c.name); }
  ContactInfo* processAck(const uint8_t* data) override { uint32_t a; memcpy(&a, data, 4); acks.push_back(a); return NULL; }
  void onContactPathUpdated(const ContactInfo&) override { }
  void onMessageRecv(const ContactInfo&, Packet*, uint32_t ts, const char* text) override { msgs.push_back({text, ts}); }
  void onCommandDataRecv(const ContactInfo&, Packet*, uint32_t, const char*) override { }
  void onCLICommandRecv(const ContactInfo&, Packet*, uint32_t, const char*, char*) override { }
  void onSignedMessageRecv(const ContactInfo&, Packet*, uint32_t, const uint8_t*, const char*) override { }
  uint32_t calcFloodTimeoutMillisFor(uint32_t t) const override { return 1000 + t; }
  uint32_t calcDirectTimeoutMillisFor(uint32_t t, uint8_t) const override { return 1000 + t; }
  void onSendTimeout() override { }
  void onChannelMessageRecv(const GroupChannel&, Packet*, uint32_t, const char* text) override { chan_msgs.push_back(text); }
  uint8_t onContactRequest(const ContactInfo&, uint32_t, const uint8_t*, uint8_t, uint8_t*) override { return 0; }
  void onContactResponse(const ContactInfo&, const uint8_t*, uint8_t) override { }
  int searchChannelsByHash(const uint8_t* hash, GroupChannel out[], int max) override {
    int n = 0; for (auto& c : chans) if (c.hash[0] == hash[0] && n < max) out[n++] = c; return n;
  }
  uint32_t getRetransmitDelay(const Packet*) override { return 0; }
};

struct Node {
  FakeClock clock; FakeRadio radio; FixedRTC rtc; SeqRNG rng;
  StaticPoolPacketManager mgr{16}; SimpleMeshTables tables;
  TestChat mesh{radio, clock, rng, rtc, mgr, tables};
  Node(const char* seed, const char* call, uint8_t ssid = 0) {
    rng.push(hex(seed));
    mesh.self_id = LocalIdentity(&rng);
    mesh.begin();
    if (call) EXPECT_TRUE(mesh.setHamStation(cs(call, ssid)));
  }
  ContactInfo contactOf(const Node& other, uint8_t type = ADV_TYPE_REPEATER) const {
    ContactInfo c; memset(&c, 0, sizeof(c));
    c.id = Identity(other.mesh.self_id.pub_key);
    c.type = type;
    c.out_path_len = OUT_PATH_UNKNOWN;
    strcpy(c.name, "peer");
    return c;
  }
  void step() { clock.t += 5; mesh.loop(); }
  void flush() { for (int i = 0; i < 50; i++) step(); }
};

static void runPair(Node& a, Node& b, int steps = 400) {
  for (int s = 0; s < steps; s++) {
    a.step(); b.step();
    while (a.radio.delivered < a.radio.tx.size()) b.radio.rx.push_back(a.radio.tx[a.radio.delivered++]);
    while (b.radio.delivered < b.radio.tx.size()) a.radio.rx.push_back(b.radio.tx[b.radio.delivered++]);
  }
}

static Packet parse(const Bytes& f) { Packet p; EXPECT_TRUE(p.readFrom(f.data(), (uint8_t)f.size())); return p; }

static Bytes refTag(const Bytes& key, uint8_t header, const Bytes& payload, size_t ofs, size_t n) {
  Bytes m; m.push_back(header & 0xFC);
  m.insert(m.end(), payload.begin(), payload.begin() + ofs);
  m.insert(m.end(), payload.begin() + ofs + n, payload.end());
  uint8_t out[32]; ham::hmacSha256(key.data(), key.size(), m.data(), m.size(), out);
  return Bytes(out, out + n);
}

static bool contains(const Bytes& hay, const std::string& needle) {
  return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

// ---------- login without password (spec 4.2, 6.4, test N5 on the host) ----------

TEST(HamChat, LoginSendsTypeZeroAndNoPassword) {
  for (uint8_t type : {(uint8_t)ADV_TYPE_REPEATER, (uint8_t)ADV_TYPE_ROOM, (uint8_t)ADV_TYPE_CHAT}) {
    Node a(SEED_A, "LA8DKA", 7), b(SEED_B, "LA8DKA", 4);
    ContactInfo rep = a.contactOf(b, type);
    uint32_t est;
    ASSERT_EQ(a.mesh.sendLogin(rep, "hemmelig-passord", est), MSG_SEND_SENT_FLOOD);
    a.flush();
    ASSERT_EQ(a.radio.tx.size(), 1u);
    const Bytes& f = a.radio.tx[0];
    EXPECT_FALSE(contains(f, "hemmelig")) << "password on air";

    Packet p = parse(f);
    ASSERT_EQ(p.getPayloadType(), PAYLOAD_TYPE_ANON_REQ);
    Bytes pl(p.payload, p.payload + p.payload_len);
    Bytes op = block("LA8DKA", 7);
    ASSERT_EQ(Bytes(pl.begin(), pl.begin() + op.size()), op);
    size_t o = op.size();
    EXPECT_EQ(pl[o], b.mesh.self_id.pub_key[0]);                                     // dest
    EXPECT_EQ(Bytes(pl.begin() + o + 1, pl.begin() + o + 33), Bytes(a.mesh.self_id.pub_key, a.mesh.self_id.pub_key + 32));
    size_t tag = o + 33;
    // data after tag: timestamp(4) + type 0x00, nothing more
    ASSERT_EQ(pl.size(), tag + 6 + 5);
    EXPECT_EQ(pl[tag + 6 + 4], 0x00);
    uint32_t ts; memcpy(&ts, &pl[tag + 6], 4);
    EXPECT_EQ(ts, a.rtc.now);
    // tag with K_dm from S (independent HMAC)
    uint8_t k[32]; ham::deriveDmKey(hex(S_AB).data(), k);
    EXPECT_EQ(Bytes(pl.begin() + tag, pl.begin() + tag + 6), refTag(Bytes(k, k + 32), p.header, pl, tag, 6));
  }
}

TEST(HamChat, LoginWithoutCallsignSendsNothing) {
  Node a(SEED_A, NULL), b(SEED_B, "LA8DKA", 4);
  ContactInfo rep = a.contactOf(b);
  uint32_t est;
  EXPECT_EQ(a.mesh.sendLogin(rep, "x", est), MSG_SEND_FAILED);
  a.flush();
  EXPECT_TRUE(a.radio.tx.empty());
}

// ---------- ANON_REQ translation (spec 6.4) ----------

static Bytes anonDataSent(Node& a, const ContactInfo& rep) {
  a.flush();
  if (a.radio.tx.size() <= a.radio.delivered) return Bytes();
  Packet p = parse(a.radio.tx.back());
  a.radio.delivered = a.radio.tx.size();
  Bytes pl(p.payload, p.payload + p.payload_len);
  size_t start = p.getHamOpLen() + 1 + 32 + 6 + 4;   // OP, dest, pubkey, tag, timestamp
  return Bytes(pl.begin() + start, pl.end());
}

TEST(HamChat, AnonReqTypes) {
  Node a(SEED_A, "LA8DKA", 7), b(SEED_B, "LA8DKA", 4);
  ContactInfo rep = a.contactOf(b);
  uint32_t tag, est;
  const uint8_t regions[] = {0x01, 0x00};
  ASSERT_NE(a.mesh.sendAnonReq(rep, regions, sizeof(regions), tag, est), MSG_SEND_FAILED);
  EXPECT_EQ(anonDataSent(a, rep), Bytes({0x01, 0x00}));
  const uint8_t owner[] = {0x02};
  ASSERT_NE(a.mesh.sendAnonReq(rep, owner, 1, tag, est), MSG_SEND_FAILED);
  EXPECT_EQ(anonDataSent(a, rep), Bytes({0x02}));
  const uint8_t clock[] = {0x03};
  ASSERT_NE(a.mesh.sendAnonReq(rep, clock, 1, tag, est), MSG_SEND_FAILED);
  EXPECT_EQ(anonDataSent(a, rep), Bytes({0x03}));
  const uint8_t pw[] = {'p', 'a', 's', 's'};
  ASSERT_NE(a.mesh.sendAnonReq(rep, pw, sizeof(pw), tag, est), MSG_SEND_FAILED);
  Bytes sent = anonDataSent(a, rep);
  EXPECT_EQ(sent, Bytes({0x00}));
  const uint8_t bad[] = {0x07, 1};
  size_t before = a.radio.tx.size();
  EXPECT_EQ(a.mesh.sendAnonReq(rep, bad, sizeof(bad), tag, est), MSG_SEND_FAILED);
  a.flush();
  EXPECT_EQ(a.radio.tx.size(), before);
  for (auto& f : a.radio.tx) EXPECT_FALSE(contains(f, "pass"));
}

// ---------- DM text and the payload limit (spec 1.6) ----------

TEST(HamChat, DmFullLengthWithShortCallsignUnchanged) {
  Node a(SEED_A, "LA8DKA", 7), b(SEED_B, "LB1XX");
  ContactInfo cb = a.contactOf(b, ADV_TYPE_CHAT);
  ASSERT_TRUE(a.mesh.addContact(cb));   // A must know B to take the ACK (PATH from B)
  ASSERT_TRUE(b.mesh.addContact(b.contactOf(a, ADV_TYPE_CHAT)));
  std::string text(MAX_TEXT_LEN, 'a');
  uint32_t ack, est;
  ASSERT_EQ(a.mesh.sendMessage(cb, a.rtc.now, 0, text.c_str(), ack, est), MSG_SEND_SENT_FLOOD);
  runPair(a, b);
  ASSERT_EQ(b.mesh.msgs.size(), 1u);
  EXPECT_EQ(b.mesh.msgs[0].text, text);
  ASSERT_FALSE(a.mesh.acks.empty());
  EXPECT_EQ(a.mesh.acks[0], ack);
}

TEST(HamChat, DmCutForLongestCallsignAndAckMatches) {
  Node a(SEED_A, LONGEST_CALL, 15), b(SEED_B, "LB1XX");
  ContactInfo cb = a.contactOf(b, ADV_TYPE_CHAT);
  ASSERT_TRUE(a.mesh.addContact(cb));   // A must know B to take the ACK (PATH from B)
  ASSERT_TRUE(b.mesh.addContact(b.contactOf(a, ADV_TYPE_CHAT)));
  // 158 ASCII + "æ" (2 bytes) = 160 bytes; room is 159, so "æ" must go whole
  std::string text = std::string(158, 'a') + "\xC3\xA6";
  ASSERT_EQ(text.size(), (size_t)MAX_TEXT_LEN);
  uint32_t ack, est;
  ASSERT_EQ(a.mesh.sendMessage(cb, a.rtc.now, 0, text.c_str(), ack, est), MSG_SEND_SENT_FLOOD);
  a.flush();
  ASSERT_EQ(a.radio.tx.size(), 1u);
  Packet p = parse(a.radio.tx[0]);
  EXPECT_LE(p.payload_len, MAX_PACKET_PAYLOAD);
  a.radio.delivered = 0;   // deliver it to b
  runPair(a, b);
  ASSERT_EQ(b.mesh.msgs.size(), 1u);
  EXPECT_EQ(b.mesh.msgs[0].text, std::string(158, 'a'));
  ASSERT_FALSE(a.mesh.acks.empty());
  EXPECT_EQ(a.mesh.acks[0], ack);   // expected ACK was computed over the text actually sent
}

TEST(HamChat, DmAsciiCutTo159AndAttemptTail) {
  Node a(SEED_A, LONGEST_CALL), b(SEED_B, "LB1XX");
  ContactInfo cb = a.contactOf(b, ADV_TYPE_CHAT);
  ASSERT_TRUE(a.mesh.addContact(cb));   // A must know B to take the ACK (PATH from B)
  ASSERT_TRUE(b.mesh.addContact(b.contactOf(a, ADV_TYPE_CHAT)));
  uint32_t ack, est;
  std::string t160(160, 'b');
  ASSERT_NE(a.mesh.sendMessage(cb, a.rtc.now, 0, t160.c_str(), ack, est), MSG_SEND_FAILED);
  runPair(a, b);
  ASSERT_EQ(b.mesh.msgs.size(), 1u);
  EXPECT_EQ(b.mesh.msgs[0].text.size(), 159u);
  EXPECT_EQ(a.radio.tx.empty() ? 0 : parse(a.radio.tx[0]).payload_len, MAX_PACKET_PAYLOAD);
  // attempt > 3 puts 2 bytes after the text: room 157
  std::string t158(158, 'c');
  a.rtc.now += 10;
  ASSERT_NE(a.mesh.sendMessage(cb, a.rtc.now, 4, t158.c_str(), ack, est), MSG_SEND_FAILED);
  runPair(a, b);
  ASSERT_EQ(b.mesh.msgs.size(), 2u);
  EXPECT_EQ(b.mesh.msgs[1].text, std::string(157, 'c'));
  // over MAX_TEXT_LEN is refused as upstream (not cut)
  std::string t161(161, 'd');
  EXPECT_EQ(a.mesh.sendMessage(cb, a.rtc.now, 0, t161.c_str(), ack, est), MSG_SEND_FAILED);
}

TEST(HamChat, CommandDataIsRefusedNotCut) {
  Node a(SEED_A, LONGEST_CALL), b(SEED_B, "LB1XX");
  ContactInfo cb = a.contactOf(b, ADV_TYPE_REPEATER);
  uint32_t est;
  std::string cmd(160, 'e');
  EXPECT_EQ(a.mesh.sendCommandData(cb, a.rtc.now, 0, TXT_TYPE_CLI_DATA, cmd.c_str(), est), MSG_SEND_FAILED);
  std::string ok(159, 'e');
  EXPECT_NE(a.mesh.sendCommandData(cb, a.rtc.now, 0, TXT_TYPE_CLI_DATA, ok.c_str(), est), MSG_SEND_FAILED);
}

TEST(HamChat, ChannelMessageFullLengthFitsWithLongestCallsign) {
  Node a(SEED_A, LONGEST_CALL, 15), b(SEED_B, "LB1XX");
  GroupChannel ch; memset(&ch, 0, sizeof(ch));
  Bytes psk = hex("8b3387e9c5cdea6ac9e5edbaa115cd72");
  memcpy(ch.secret, psk.data(), psk.size());
  Utils::sha256(ch.hash, PATH_HASH_SIZE, psk.data(), (int)psk.size());
  b.mesh.chans.push_back(ch);
  std::string name = "JWX/LA1ABCD-15 Langt Navn Her";   // 29 chars
  std::string text(200, 'f');                            // cut to MAX_TEXT_LEN - "name: " as upstream
  ASSERT_TRUE(a.mesh.sendGroupMessage(a.rtc.now, ch, name.c_str(), text.c_str(), (int)text.size()));
  runPair(a, b);
  ASSERT_EQ(b.mesh.chan_msgs.size(), 1u);
  EXPECT_EQ(b.mesh.chan_msgs[0].size(), (size_t)MAX_TEXT_LEN);
}

// ---------- own advert export/import with STN (spec 1.5, 7.5 nr 17/18) ----------

TEST(HamChat, ExportOwnAdvertHasStnAndImports) {
  Node a(SEED_A, "LA8DKA", 7), b(SEED_B, "LB1XX");
  uint8_t raw[MAX_TRANS_UNIT];
  int len;
  Packet* p = a.mesh.exportSelf(raw, len);
  ASSERT_NE(p, nullptr);
  ASSERT_GT(len, 0);
  // plain writeTo of a locally made packet has an empty STN and fails the receive filter
  uint8_t raw2[MAX_TRANS_UNIT];
  Packet fresh; fresh.header = p->header; fresh.path_len = p->path_len; fresh.payload_len = p->payload_len;
  memcpy(fresh.payload, p->payload, p->payload_len); fresh.stn_len = 0;
  int len2 = fresh.writeTo(raw2);
  Packet chk;
  EXPECT_FALSE(len2 > 0 && chk.readFrom(raw2, (uint8_t)len2));
  a.mesh.release(p);

  Packet q;
  ASSERT_TRUE(q.readFrom(raw, (uint8_t)len));
  EXPECT_EQ(Bytes(q.stn, q.stn + q.stn_len), block("LA8DKA", 7));
  EXPECT_EQ(q.getPayloadType(), PAYLOAD_TYPE_ADVERT);

  ASSERT_TRUE(b.mesh.importContact(raw, (uint8_t)len));
  b.flush();
  ASSERT_EQ(b.mesh.discovered.size(), 1u);
  EXPECT_EQ(b.mesh.discovered[0], "LA8DKA-7 Test");
}

TEST(HamChat, ExportWithoutCallsignFails) {
  Node a(SEED_A, NULL);
  uint8_t raw[MAX_TRANS_UNIT];
  int len = -1;
  EXPECT_EQ(a.mesh.exportSelf(raw, len), nullptr);   // createSelfAdvert gives NULL (spec 3.3)
  EXPECT_EQ(len, 0);
  EXPECT_EQ(a.mesh.ownStnLen(), 0);
}

TEST(HamChat, ImportRejectsNonVer4) {
  Node b(SEED_B, "LB1XX");
  // a VER_1 advert as an ordinary MeshCore app would export it
  Bytes v1 = hex("1100");   // header ADVERT flood VER_1, path_len 0
  Bytes body(32 + 4 + 64 + 1, 0x11);
  v1.insert(v1.end(), body.begin(), body.end());
  EXPECT_FALSE(b.mesh.importContact(v1.data(), (uint8_t)v1.size()));
}
