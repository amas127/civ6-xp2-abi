// Standalone header hygiene test: GameCoreXP2Abi.h must compile cleanly on its own.
#include "civ6_xp2_abi/GameCoreXP2Abi.h"

static_assert(sizeof(civ6_xp2_abi::ComponentID) == 8u);
static_assert(sizeof(civ6_xp2_abi::UnitInitializationParameters) == 32u);
static_assert(sizeof(civ6_xp2_abi::TradeRouteRaw) == 0x70u);
static_assert(civ6_xp2_abi::game::kCurrentTurn == 0x0C0u);
