// rweather Ed25519/Curve25519 reference the global RNG only for key generation, which the
// firmware does not use (MeshCore makes keys with lib/ed25519). RNG.cpp needs Arduino, so the
// host tests link this stub instead. Any call is a test error.
#include <RNG.h>
#include <stdlib.h>

RNGClass::RNGClass() { }
RNGClass::~RNGClass() { }
void RNGClass::rand(uint8_t*, size_t) { abort(); }
RNGClass RNG;
