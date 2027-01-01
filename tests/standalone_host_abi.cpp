// Standalone header hygiene test: GameCoreXP2HostAbi.h must compile cleanly on its own.
#include "civ6_xp2_abi/GameCoreXP2HostAbi.h"

static_assert(sizeof(civ6_xp2_abi::host::Guid) == 16u);
static_assert(sizeof(civ6_xp2_abi::host::TempHeap) == 0x80u);
static_assert(civ6_xp2_abi::host::context_vtbl::kSlotCount == 80u);
static_assert(civ6_xp2_abi::host::ostream_vtbl::kSlotCount == 7u);
static_assert(static_cast<uint16_t>(civ6_xp2_abi::host::VariantValueType::ZLibDDSImage) == 24u);
