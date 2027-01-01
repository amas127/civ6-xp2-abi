// Standalone header hygiene test: CivHash.h must compile cleanly on its own.
#include "civ6_xp2_abi/CivHash.h"

static_assert(civ6_xp2_abi::MakeHash(nullptr) == 0u);
static_assert(civ6_xp2_abi::MakeHash("") == 0xFFFFFFFFu);
static_assert(civ6_xp2_abi::MakeHash("123456789") == 0x340BC6D9u);
