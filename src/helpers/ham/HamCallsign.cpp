#include "HamCallsign.h"
#include <string.h>

namespace mesh {
namespace ham {

static bool isUpper(char c) { return c >= 'A' && c <= 'Z'; }
static bool isDigit(char c) { return c >= '0' && c <= '9'; }
static bool isAlnum(char c) { return isUpper(c) || isDigit(c); }
static char toUpper(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c; }

// on-air character set: A-Z, 0-9, '/'
static bool isOnAirChar(char c) { return isAlnum(c) || c == '/'; }

static bool validChars(const char* s, size_t n) {
  for (size_t i = 0; i < n; i++) if (!isOnAirChar(s[i])) return false;
  return true;
}

size_t encodeBlock(const Callsign& cs, uint8_t* out, size_t out_size) {
  size_t n = strnlen(cs.call, HAM_CALL_MAX_LEN + 1);
  if (n < HAM_CALL_MIN_LEN || n > HAM_CALL_MAX_LEN) return 0;
  if (cs.ssid > HAM_SSID_MAX) return 0;
  if (!validChars(cs.call, n)) return 0;
  if (out_size < 1 + n) return 0;
  out[0] = (uint8_t)((cs.ssid << 4) | n);
  memcpy(&out[1], cs.call, n);
  return 1 + n;
}

size_t decodeBlock(const uint8_t* in, size_t avail, Callsign& cs) {
  if (avail < 1) return 0;
  size_t n = in[0] & 0x0F;
  uint8_t ssid = in[0] >> 4;
  if (n < HAM_CALL_MIN_LEN || n > HAM_CALL_MAX_LEN) return 0;
  if (avail < 1 + n) return 0;                 // truncated
  if (!validChars((const char*)&in[1], n)) return 0;
  memcpy(cs.call, &in[1], n);
  cs.call[n] = 0;
  cs.ssid = ssid;
  return 1 + n;
}

// PREFIX DIGIT SUFFIX, no location prefix
static bool isValidBase(const char* s, size_t n) {
  for (size_t p = 1; p <= 2; p++) {            // prefix length
    if (n < p + 2) continue;                   // need digit + at least 1 suffix char
    bool has_letter = false, ok = true;
    for (size_t i = 0; i < p; i++) {
      if (!isAlnum(s[i])) { ok = false; break; }
      if (isUpper(s[i])) has_letter = true;
    }
    if (!ok || !has_letter) continue;
    if (!isDigit(s[p])) continue;
    size_t suf = n - p - 1;
    if (suf < 1 || suf > 4) continue;
    for (size_t i = p + 1; i < n; i++) if (!isAlnum(s[i])) { ok = false; break; }
    if (!ok) continue;
    if (!isUpper(s[n - 1])) continue;
    return true;
  }
  return false;
}

// splits optional "LOC/"; returns pointer to base and its length, or NULL if malformed
static const char* splitLocation(const char* call, size_t n, size_t& base_len, const char*& loc, size_t& loc_len) {
  const char* slash = (const char*)memchr(call, '/', n);
  loc = NULL; loc_len = 0;
  if (slash == NULL) { base_len = n; return call; }
  if (memchr(slash + 1, '/', n - (slash - call) - 1) != NULL) return NULL;   // at most one '/'
  loc = call; loc_len = slash - call;
  if (loc_len < 1 || loc_len > 3) return NULL;
  bool has_letter = false;
  for (size_t i = 0; i < loc_len; i++) {
    if (!isAlnum(loc[i])) return NULL;
    if (isUpper(loc[i])) has_letter = true;
  }
  if (!has_letter) return NULL;
  base_len = n - loc_len - 1;
  return slash + 1;
}

bool isValidItu(const char* call) {
  size_t n = strnlen(call, HAM_CALL_MAX_LEN + 1);
  if (n < HAM_CALL_MIN_LEN || n > HAM_CALL_MAX_LEN) return false;
  if (!validChars(call, n)) return false;
  size_t base_len, loc_len; const char* loc;
  const char* base = splitLocation(call, n, base_len, loc, loc_len);
  if (base == NULL) return false;
  return isValidBase(base, base_len);
}

// LA..LN + digit + 1-4 chars ending in a letter
static bool isNorwegianBase(const char* s, size_t n) {
  if (n < 4 || n > 7) return false;
  if (s[0] != 'L' || s[1] < 'A' || s[1] > 'N') return false;
  if (!isDigit(s[2])) return false;
  for (size_t i = 3; i < n; i++) if (!isAlnum(s[i])) return false;
  return isUpper(s[n - 1]);
}

// JW0x, JX0x, 3Y0x expedition series (one letter)
static bool isExpedition(const char* s, size_t n) {
  if (n != 4) return false;
  bool pre = (s[0] == 'J' && (s[1] == 'W' || s[1] == 'X')) || (s[0] == '3' && s[1] == 'Y');
  return pre && s[2] == '0' && isUpper(s[3]);
}

bool isValidNorwegian(const char* call) {
  size_t n = strnlen(call, HAM_CALL_MAX_LEN + 1);
  if (n < HAM_CALL_MIN_LEN || n > HAM_CALL_MAX_LEN) return false;
  if (!validChars(call, n)) return false;
  size_t base_len, loc_len; const char* loc;
  const char* base = splitLocation(call, n, base_len, loc, loc_len);
  if (base == NULL) return false;
  if (loc != NULL) {
    bool loc_ok = loc_len == 2 && ((loc[0] == 'J' && (loc[1] == 'W' || loc[1] == 'X')) || (loc[0] == '3' && loc[1] == 'Y'));
    if (!loc_ok) return false;
    return isNorwegianBase(base, base_len);     // JW/LB1XX
  }
  return isNorwegianBase(base, base_len) || isExpedition(base, base_len);
}

// parses "-N", N = 1..15 without leading zero
static bool parseSsid(const char* s, size_t n, uint8_t& ssid) {
  if (n < 2 || n > 3 || s[0] != '-') return false;
  if (!isDigit(s[1]) || s[1] == '0') return false;
  int v = s[1] - '0';
  if (n == 3) {
    if (!isDigit(s[2])) return false;
    v = v * 10 + (s[2] - '0');
  }
  if (v < 1 || v > HAM_SSID_MAX) return false;
  ssid = (uint8_t)v;
  return true;
}

bool fromNodeName(const char* name, size_t max_name_bytes, const HamRegion& reg, Callsign& out) {
  size_t total = strnlen(name, max_name_bytes);
  size_t i = 0;
  while (i < total) {
    while (i < total && name[i] == ' ') i++;
    size_t start = i;
    while (i < total && name[i] != ' ') i++;
    size_t wlen = i - start;
    if (wlen == 0) break;

    // a word cut by the advert limit is not a whole word
    if (i == total && total == max_name_bytes && name[total] != 0 && name[total] != ' ') break;

    // split optional SSID suffix at the last '-'
    const char* w = &name[start];
    size_t call_len = wlen;
    uint8_t ssid = 0;
    const char* dash = NULL;
    for (size_t k = 0; k < wlen; k++) if (w[k] == '-') dash = &w[k];
    if (dash != NULL) {
      if (!parseSsid(dash, wlen - (dash - w), ssid)) continue;
      call_len = dash - w;
    }
    if (call_len < HAM_CALL_MIN_LEN || call_len > HAM_CALL_MAX_LEN) continue;

    char tmp[HAM_CALL_MAX_LEN + 1];
    for (size_t k = 0; k < call_len; k++) tmp[k] = toUpper(w[k]);
    tmp[call_len] = 0;
    if (!reg.isValidOwnCallsign(tmp)) continue;

    memcpy(out.call, tmp, call_len + 1);
    out.ssid = ssid;
    return true;
  }
  return false;
}

}
}
