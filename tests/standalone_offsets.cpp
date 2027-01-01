// Standalone header hygiene test: GameCoreXP2Offsets.h must compile cleanly on its own.
#include "civ6_xp2_abi/GameCoreXP2Offsets.h"

static_assert(civ6_xp2_abi::offsets::kOffGameCurrentTurn == 0x0C0u);
static_assert(civ6_xp2_abi::offsets::kHashPlayerOpChooseTech == 0x6E273371u);
static_assert(civ6_xp2_abi::offsets::kResTargetTypePlayer == 0);
static_assert(civ6_xp2_abi::offsets::kHashCityCmdPurchase == 0x58DBB288u);
static_assert(sizeof(civ6_xp2_abi::UnitInitializationParameters) == 32u);
