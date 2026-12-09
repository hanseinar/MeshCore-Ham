#pragma once
// Arduino.h for the host build of BaseChatMesh (test_ham_chat): the same as the PlatformIO
// native mock (test/mocks/Arduino.h: millis/delay) plus what the Arduino core normally brings
// in (stdio, stdlib, ltoa). Stream.h is the copy in stream_mock/ (see CMakeLists.txt).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cstdint>
#include <cmath>
#include <Stream.h>

inline uint32_t g_mock_millis = 0;
using std::isnan;
inline uint32_t millis() { return g_mock_millis; }
inline void delay(uint32_t ms) { g_mock_millis += ms; }

inline char* ltoa(long value, char* buf, int base) {
  if (base == 10) { sprintf(buf, "%ld", value); return buf; }
  if (base == 16) { sprintf(buf, "%lx", (unsigned long)value); return buf; }
  char tmp[66]; int i = 0; unsigned long v = value < 0 ? -(unsigned long)value : value;
  do { int d = v % base; tmp[i++] = d < 10 ? '0' + d : 'a' + d - 10; v /= base; } while (v);
  int j = 0; if (value < 0) buf[j++] = '-';
  while (i) buf[j++] = tmp[--i];
  buf[j] = 0; return buf;
}
