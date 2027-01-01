// Standalone header hygiene test: GameCoreXP2Rvas.h must compile cleanly on its own.
#include "civ6_xp2_abi/GameCoreXP2Rvas.h"

static_assert(civ6_xp2_abi::rva::kGameInstanceEdit == 0x951580u);
static_assert(civ6_xp2_abi::rva::kDllCreateGameContext == 0x752D90u);
