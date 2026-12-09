#include "HamAdmin.h"
#include <string.h>
#include <SHA256.h>

namespace mesh {
namespace ham {

// ---------------------------------------------------------------------------------------------
// Replay protection (spec 4.4)
// ---------------------------------------------------------------------------------------------

AdminVerdict adminReplayCheck(uint32_t last_ts, uint32_t last_hash, bool hash_valid,
                              uint32_t ts, uint32_t hash) {
  if (ts == 0) return ADMIN_REJECT;               // 0 = local in the CLI, never from radio
  if (ts > last_ts) return ADMIN_EXECUTE;
  if (ts == last_ts && hash_valid && hash == last_hash) return ADMIN_RETRY;
  return ADMIN_REJECT;                            // lower, or same with other text
}

uint32_t adminCommandHash(const char* text, size_t len) {
  uint8_t h[4];
  SHA256 sha;
  sha.update(text, len);
  sha.finalize(h, sizeof(h));
  return (uint32_t)h[0] | ((uint32_t)h[1] << 8) | ((uint32_t)h[2] << 16) | ((uint32_t)h[3] << 24);
}

// ---------------------------------------------------------------------------------------------
// Stored admin timestamps (spec 2.4)
// ---------------------------------------------------------------------------------------------

static const uint8_t TS_MAGIC[4] = { 'H', 'A', 'T', '1' };

static void put32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint32_t get32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void checksum(const uint8_t* data, size_t len, uint8_t* out) {
  SHA256 sha;
  sha.update(data, len);
  sha.finalize(out, HAM_ADMIN_TS_SUM_SIZE);
}

void AdminTsTable::clear() {
  memset(entries, 0, sizeof(entries));
  count = 0;
}

uint32_t AdminTsTable::get(const uint8_t* key) const {
  for (int i = 0; i < count; i++) {
    if (memcmp(entries[i].key, key, HAM_ADMIN_TS_KEY_SIZE) == 0) return entries[i].ts;
  }
  return 0;
}

bool AdminTsTable::set(const uint8_t* key, uint32_t ts) {
  for (int i = 0; i < count; i++) {
    if (memcmp(entries[i].key, key, HAM_ADMIN_TS_KEY_SIZE) == 0) { entries[i].ts = ts; return true; }
  }
  if (count >= HAM_ADMIN_TS_MAX) return false;
  memcpy(entries[count].key, key, HAM_ADMIN_TS_KEY_SIZE);
  entries[count].ts = ts;
  count++;
  return true;
}

bool AdminTsTable::remove(const uint8_t* key) {
  for (int i = 0; i < count; i++) {
    if (memcmp(entries[i].key, key, HAM_ADMIN_TS_KEY_SIZE) == 0) {
      for (int j = i; j + 1 < count; j++) entries[j] = entries[j + 1];
      count--;
      memset(&entries[count], 0, sizeof(entries[count]));
      return true;
    }
  }
  return false;
}

int AdminTsTable::retain(bool (*keep)(const uint8_t* key, void* ctx), void* ctx) {
  int removed = 0;
  int i = 0;
  while (i < count) {
    if (keep(entries[i].key, ctx)) { i++; continue; }
    for (int j = i; j + 1 < count; j++) entries[j] = entries[j + 1];
    count--;
    memset(&entries[count], 0, sizeof(entries[count]));
    removed++;
  }
  return removed;
}

size_t AdminTsTable::serialise(uint8_t* buf, size_t buf_size) const {
  size_t need = HAM_ADMIN_TS_HDR_SIZE + (size_t)count * HAM_ADMIN_TS_REC_SIZE + HAM_ADMIN_TS_SUM_SIZE;
  if (buf_size < need) return 0;
  memcpy(buf, TS_MAGIC, 4);
  buf[4] = (uint8_t)count;
  buf[5] = 0;
  uint8_t* p = &buf[HAM_ADMIN_TS_HDR_SIZE];
  for (int i = 0; i < count; i++) {
    memcpy(p, entries[i].key, HAM_ADMIN_TS_KEY_SIZE);
    put32(p + HAM_ADMIN_TS_KEY_SIZE, entries[i].ts);
    p += HAM_ADMIN_TS_REC_SIZE;
  }
  checksum(buf, p - buf, p);
  return need;
}

AdminTsLoad AdminTsTable::deserialise(const uint8_t* buf, size_t len) {
  clear();
  if (len == 0) return ADMIN_TS_EMPTY;
  if (len < HAM_ADMIN_TS_HDR_SIZE + HAM_ADMIN_TS_SUM_SIZE || memcmp(buf, TS_MAGIC, 4) != 0 || buf[5] != 0) {
    return ADMIN_TS_CORRUPT;
  }
  int n = buf[4];
  if (n > HAM_ADMIN_TS_MAX) return ADMIN_TS_CORRUPT;
  size_t body = HAM_ADMIN_TS_HDR_SIZE + (size_t)n * HAM_ADMIN_TS_REC_SIZE;
  if (len != body + HAM_ADMIN_TS_SUM_SIZE) return ADMIN_TS_CORRUPT;
  uint8_t sum[HAM_ADMIN_TS_SUM_SIZE];
  checksum(buf, body, sum);
  if (memcmp(sum, &buf[body], HAM_ADMIN_TS_SUM_SIZE) != 0) return ADMIN_TS_CORRUPT;

  const uint8_t* p = &buf[HAM_ADMIN_TS_HDR_SIZE];
  for (int i = 0; i < n; i++) {
    for (int j = 0; j < count; j++) {   // duplicate key: corrupt
      if (memcmp(entries[j].key, p, HAM_ADMIN_TS_KEY_SIZE) == 0) { clear(); return ADMIN_TS_CORRUPT; }
    }
    memcpy(entries[count].key, p, HAM_ADMIN_TS_KEY_SIZE);
    entries[count].ts = get32(p + HAM_ADMIN_TS_KEY_SIZE);
    count++;
    p += HAM_ADMIN_TS_REC_SIZE;
  }
  return ADMIN_TS_LOADED;
}

// ---------------------------------------------------------------------------------------------
// HMAC failure lockout (spec 2.3)
// ---------------------------------------------------------------------------------------------

void AuthLimiter::reset() {
  memset(slots, 0, sizeof(slots));
  memset(g_times, 0, sizeof(g_times));
  g_n = g_head = 0;
  g_paused_until = 0;
  now64 = 0;
  last_ms = 0;
  clock_started = false;
  n_prefix_blocks = n_global_pauses = n_ignored = n_untracked = 0;
}

// 64-bit clock from the 32-bit millisecond counter. Starts at 1, so 0 can mean "never".
uint64_t AuthLimiter::extend(uint32_t now_ms) {
  if (!clock_started) {
    clock_started = true;
    last_ms = now_ms;
    now64 = 1;
  } else {
    now64 += (uint32_t)(now_ms - last_ms);   // unsigned difference handles wrap-around
    last_ms = now_ms;
  }
  return now64;
}

AuthLimiter::Slot* AuthLimiter::find(uint8_t prefix) {
  for (int i = 0; i < HAM_AUTH_PREFIX_SLOTS; i++) {
    if (slots[i].used && slots[i].prefix == prefix) return &slots[i];
  }
  return NULL;
}

bool AuthLimiter::prefixBlocked(uint8_t prefix, uint32_t now_ms) {
  uint64_t now = extend(now_ms);
  Slot* s = find(prefix);
  if (s == NULL || s->blocked_until == 0) return false;
  if (now < s->blocked_until) return true;
  s->blocked_until = 0;   // block expired, start counting afresh
  s->n = s->head = 0;
  return false;
}

bool AuthLimiter::globalPaused(uint32_t now_ms) {
  uint64_t now = extend(now_ms);
  if (g_paused_until == 0) return false;
  if (now < g_paused_until) return true;
  g_paused_until = 0;   // failures recorded during the pause stay in the window
  return false;
}

int AuthLimiter::numBlockedNow(uint32_t now_ms) {
  int n = 0;
  for (int i = 0; i < HAM_AUTH_PREFIX_SLOTS; i++) {
    if (slots[i].used && prefixBlocked(slots[i].prefix, now_ms)) n++;
  }
  return n;
}

uint8_t AuthLimiter::recordFail(uint8_t prefix, uint32_t now_ms) {
  uint64_t now = extend(now_ms);
  uint8_t events = AUTH_EVENT_NONE;

  // total, over all senders (ring of the last GLOBAL_LIMIT + 1 failures)
  const uint8_t G = HAM_AUTH_GLOBAL_LIMIT + 1;
  g_times[g_head] = now;
  g_head = (uint8_t)((g_head + 1) % G);
  if (g_n < G) g_n++;
  if (g_paused_until != 0 && now >= g_paused_until) g_paused_until = 0;   // expired pause
  if (g_n == G && g_paused_until == 0) {
    uint64_t oldest = g_times[g_head];   // after the write, head points at the oldest entry
    if (now - oldest <= HAM_AUTH_WINDOW_MS) {
      g_paused_until = now + HAM_AUTH_BLOCK_MS;
      g_n = g_head = 0;
      n_global_pauses++;
      events |= AUTH_EVENT_GLOBAL_PAUSE;
    }
  }

  // per sender prefix
  Slot* s = find(prefix);
  if (s == NULL) {
    // free slot, else the unblocked slot with the oldest failure. Blocked slots are never
    // evicted, so cycling through other prefixes cannot lift a block.
    for (int i = 0; i < HAM_AUTH_PREFIX_SLOTS && s == NULL; i++) {
      if (!slots[i].used) s = &slots[i];
    }
    if (s == NULL) {
      for (int i = 0; i < HAM_AUTH_PREFIX_SLOTS; i++) {
        Slot* c = &slots[i];
        bool blocked = c->blocked_until != 0 && now < c->blocked_until;
        if (blocked) continue;
        if (s == NULL || c->last_fail < s->last_fail) s = c;
      }
    }
    if (s == NULL) {   // all slots blocked: only the total limit applies
      n_untracked++;
      return events;
    }
    memset(s, 0, sizeof(*s));
    s->used = true;
    s->prefix = prefix;
  }
  if (s->blocked_until != 0 && now >= s->blocked_until) {   // expired block
    s->blocked_until = 0;
    s->n = s->head = 0;
  }
  s->last_fail = now;
  if (s->blocked_until != 0) return events;   // already blocked (caller should not have checked)

  s->times[s->head] = now;
  s->head = (uint8_t)((s->head + 1) % HAM_AUTH_PREFIX_LIMIT);
  if (s->n < HAM_AUTH_PREFIX_LIMIT) s->n++;
  if (s->n == HAM_AUTH_PREFIX_LIMIT) {
    uint64_t oldest = s->times[s->head];
    if (now - oldest <= HAM_AUTH_WINDOW_MS) {
      s->blocked_until = now + HAM_AUTH_BLOCK_MS;
      s->n = s->head = 0;
      n_prefix_blocks++;
      events |= AUTH_EVENT_PREFIX_BLOCK;
    }
  }
  return events;
}

}  // namespace ham
}  // namespace mesh
