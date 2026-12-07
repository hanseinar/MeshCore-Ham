#include "HamCrypto.h"
#include <string.h>
#include <SHA256.h>

extern "C" {
#include <ed_25519.h>
#include "../../../lib/ed25519/ge.h"
}

#ifdef USE_CC310_HW_CRYPTO
#include <Adafruit_nRFCrypto.h>
#include "nrf_cc310/include/crys_hmac.h"
#endif

namespace mesh {
namespace ham {

static const char LABEL_DM[]   = "MC-HAM-1 dm";
static const char LABEL_CHAN[] = "MC-HAM-1 chan";

bool isValidPublicKey(const uint8_t* pub_key) {
  ge_p3 p;
  return ge_frombytes_negate_vartime(&p, pub_key) == 0;
}

bool sharedSecret(const uint8_t* prv_key, const uint8_t* peer_pub, uint8_t* secret) {
  if (!isValidPublicKey(peer_pub)) {
    memset(secret, 0, HAM_KEY_SIZE);
    return false;
  }
  ed25519_key_exchange(secret, peer_pub, prv_key);

  uint8_t acc = 0;
  for (int i = 0; i < HAM_KEY_SIZE; i++) acc |= secret[i];
  if (acc == 0) {     // small-order point
    return false;
  }
  return true;
}

// HMAC-SHA256 over up to three fragments
static void hmac3(const uint8_t* key, size_t key_len,
                  const uint8_t* m0, size_t l0,
                  const uint8_t* m1, size_t l1,
                  const uint8_t* m2, size_t l2,
                  uint8_t* out, size_t out_len) {
#ifdef USE_CC310_HW_CRYPTO
  static CRYS_HMACUserContext_t ctx;
  static CRYS_HASH_Result_t result;
  CRYS_HMAC_Init(&ctx, CRYS_HASH_SHA256_mode, (uint8_t*)key, key_len);
  if (l0) CRYS_HMAC_Update(&ctx, (uint8_t*)m0, l0);
  if (l1) CRYS_HMAC_Update(&ctx, (uint8_t*)m1, l1);
  if (l2) CRYS_HMAC_Update(&ctx, (uint8_t*)m2, l2);
  CRYS_HMAC_Finish(&ctx, result);
  memcpy(out, result, out_len);
#else
  SHA256 sha;
  sha.resetHMAC(key, key_len);
  if (l0) sha.update(m0, l0);
  if (l1) sha.update(m1, l1);
  if (l2) sha.update(m2, l2);
  sha.finalizeHMAC(key, key_len, out, out_len);
#endif
}

void hmacSha256(const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len, uint8_t* out) {
  hmac3(key, key_len, msg, msg_len, NULL, 0, NULL, 0, out, 32);
}

void deriveDmKey(const uint8_t* shared_secret, uint8_t* k_dm) {
  hmacSha256(shared_secret, HAM_KEY_SIZE, (const uint8_t*)LABEL_DM, sizeof(LABEL_DM) - 1, k_dm);
}

void deriveChanKey(const uint8_t* psk, size_t psk_len, uint8_t* k_chan) {
  hmacSha256(psk, psk_len, (const uint8_t*)LABEL_CHAN, sizeof(LABEL_CHAN) - 1, k_chan);
}

void hmacTag(const uint8_t* key, uint8_t hdr,
             const uint8_t* part1, size_t len1,
             const uint8_t* part2, size_t len2,
             uint8_t* tag, size_t tag_len) {
  if (tag_len > 32) tag_len = 32;
  uint8_t h = hdr & 0xFC;   // route bits are not authenticated
  hmac3(key, HAM_KEY_SIZE, &h, 1, part1, len1, part2, len2, tag, tag_len);
}

bool ctEqual(const uint8_t* a, const uint8_t* b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

}
}
