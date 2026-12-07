#pragma once

/*
 * HamCrypto -- authentication primitives for MeshCore amateur radio mode (VER_4).
 *
 * Nothing in here hides content. All payloads are sent in clear text; these
 * functions only authenticate them (HMAC) and derive the keys used for that.
 * See docs/ham (chapter 1a.2 and 2 of the specification).
 *
 *   S      = X25519(a, u(peer_pub))            shared secret, 32 bytes
 *   K_dm   = HMAC-SHA256(S,   "MC-HAM-1 dm")   32 bytes
 *   K_chan = HMAC-SHA256(PSK, "MC-HAM-1 chan") 32 bytes
 *   tag    = HMAC-SHA256(K, M)[0..n-1]
 */

#include <stdint.h>
#include <stddef.h>

#define HAM_KEY_SIZE        32
#define HAM_HMAC_SIZE        6    // DM, REQ, RESPONSE, PATH, ANON_REQ
#define HAM_CHAN_MAC_SIZE    2    // channel separation only, not authentication

namespace mesh {
namespace ham {

/**
 * \brief  Shared secret with a peer, with validation.
 * \param  prv_key  own 64-byte MeshCore private key (SHA-512(seed), clamped)
 * \param  peer_pub peer's 32-byte Ed25519 public key
 * \param  secret   (OUT) 32-byte shared secret S
 * \returns false if peer_pub is not a valid Ed25519 point, or if S is all zero
 *          (small-order point, RFC 7748 section 6.1). 'secret' is zeroed then.
 */
bool sharedSecret(const uint8_t* prv_key, const uint8_t* peer_pub, uint8_t* secret);

/** \brief  true if 'pub_key' decodes as a valid Ed25519 point */
bool isValidPublicKey(const uint8_t* pub_key);

/** \brief  K_dm = HMAC-SHA256(S, "MC-HAM-1 dm") */
void deriveDmKey(const uint8_t* shared_secret, uint8_t* k_dm);

/** \brief  K_chan = HMAC-SHA256(PSK, "MC-HAM-1 chan"), psk_len is 16 or 32 */
void deriveChanKey(const uint8_t* psk, size_t psk_len, uint8_t* k_chan);

/**
 * \brief  Truncated HMAC-SHA256 over (hdr || part1 || part2).
 *         hdr is the packet header with route bits cleared (header & 0xFC);
 *         part1/part2 are the payload before and after the tag field.
 * \param  key      32-byte key (K_dm or K_chan)
 * \param  tag      (OUT) first 'tag_len' bytes of the HMAC (1..32)
 */
void hmacTag(const uint8_t* key, uint8_t hdr,
             const uint8_t* part1, size_t len1,
             const uint8_t* part2, size_t len2,
             uint8_t* tag, size_t tag_len);

/** \brief  Constant-time comparison. true if equal. */
bool ctEqual(const uint8_t* a, const uint8_t* b, size_t len);

/** \brief  HMAC-SHA256 over a single message, full 32-byte output */
void hmacSha256(const uint8_t* key, size_t key_len, const uint8_t* msg, size_t msg_len, uint8_t* out);

}
}
