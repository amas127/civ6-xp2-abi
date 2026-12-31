#pragma once

// Clean-room C++17 Relative Virtual Address (RVA) table for Civilization VI:
// Gathering Storm (XP2) single-player modding interoperability
// (Windows x86-64 GameCore_XP2_FinalRelease.dll; tested on build 1.0.12.74).
//
// Scope & versioning:
//   - civ6-xp2-abi targets Civilization VI: Gathering Storm (XP2, x86-64) across
//     versions; the current RVA values below are tested and verified on build
//     1.0.12.74.
//   - Opt-in header: runtime mods and loaders targeting multi-build portability
//     should resolve functions dynamically (e.g., via symbols or patterns) rather
//     than hardcoding RVAs from this header; include GameCoreXP2Abi.h and
//     GameCoreXP2Offsets.h instead.
//
// Design constraints:
//   - Pure C++17 constexpr header: zero Windows headers, zero STL, zero runtime logic,
//     zero static destructors, zero machine-code bytes.

#include <cstdint>

namespace civ6_xp2_abi::rva {

// --- Core Singletons, Rules, Memory & Operations ---
inline constexpr std::uintptr_t kReqPlayerIsHumanTest        = 0x808D00; // int32_t (GameEffects::Requirements::PlayerIsHuman*) -> 0=Met(Human), 1=NotMet(AI)
inline constexpr std::uintptr_t kGameInstanceEdit            = 0x951580; // GameCore::Game::Instance* ()
inline constexpr std::uintptr_t kGameProcessorEndTurn        = 0x049900; // void () GameCore::Game::Processor::EndTurn [static]
inline constexpr std::uintptr_t kMessagesProcess             = 0x0372F0; // void () GameCore::Messages::Manager::ProcessMessages
inline constexpr std::uintptr_t kGlobalsEditMap              = 0x044D40; // Map::Instance* ()
inline constexpr std::uintptr_t kGlobalsEditPlayer           = 0x044F00; // Player::Instance* (int32_t playerId)
inline constexpr std::uintptr_t kPlayerMgrGetInstance        = 0x305DC0; // Player::Manager* ()
inline constexpr std::uintptr_t kPlayerMgrSetAsAI            = 0x307B70; // bool (Player::Manager*, int32_t playerId)
inline constexpr std::uintptr_t kRulesYieldsGet              = 0x37E460; // Rules::Yields::Instance* ()
inline constexpr std::uintptr_t kRulesYieldsGetYield         = 0x37E520; // int32_t (Yields*, Plot*, int32_t yieldType, int32_t playerId, bool)
inline constexpr std::uintptr_t kRulesEconGet                = 0x3707F0; // Rules::Economic::Instance* ()
inline constexpr std::uintptr_t kRulesEconGetDiploCost       = 0x370870; // int32_t (Rules::Economic::Instance*, uint32_t diploActionHash)
inline constexpr std::uintptr_t kRulesEconMaxVotes           = 0x370DC0; // int32_t (Rules::Economic::Instance*, int32_t favor)
inline constexpr std::uintptr_t kDefLookupByHash             = 0x2210A0; // const void* (const DefsVector*, uint32_t hashOrIdx) [ICF: DefinitionCollectionWithTypeIndex<Government>::Find]
inline constexpr std::uintptr_t kFiraxisFree                 = 0x990950; // void (void* ptr) -> CRT IAT thunk to _aligned_free (expects _aligned_malloc-compatible pointers)
inline constexpr std::uintptr_t kAlignedFree                 = kFiraxisFree; // explicit alias for CRT _aligned_free thunk (0x990950)
inline constexpr std::uintptr_t kEastlAllocDeallocate        = 0x036E20; // void (void* alloc, void* ptr, size_t nBytes)
inline constexpr std::uintptr_t kRulesEspGet                 = 0x3731D0; // Rules::Espionage::Instance* ()
inline constexpr std::uintptr_t kRulesEspGetEscapeArr        = 0x3734F0; // eastl::vector<int32_t>* (Rules::Espionage*, sret*, Unit* spy, Unit* cspy, bool bPolice)
inline constexpr std::uintptr_t kRulesEspGetResultProb       = 0x3738C0; // int32_t* (Rules::Espionage*, int32_t* outFp, int32_t resEnum, int32_t opIdx, const Unit* spy, const Unit* cspy, const PlotCoord*)
inline constexpr std::uintptr_t kRulesEspGetTimeToComp       = 0x373BB0; // int32_t (Rules::Espionage*, int32_t opIdx, const Unit* spy)
inline constexpr std::uintptr_t kRulesEspGetTravelTime       = 0x373CA0; // int32_t (Rules::Espionage*, const Unit* spy, const City* city)
inline constexpr std::uintptr_t kRulesEspResolveEscape       = 0x3749C0; // void (Rules::Espionage*, Unit* spy)
inline constexpr std::uintptr_t kFAutoVarEdit                = 0x72A960; // void* (void* fAutoVar) [ICF: FAutoVariable<Data::VariantMap, Game::Instance>::edit]
inline constexpr std::uintptr_t kVariantVecMapCtor           = 0x9A4FC0; // Data::TypedVariantVectorMap* (Data::TypedVariantVectorMap*) [constructor]
inline constexpr std::uintptr_t kVariantVecMapDtor           = 0x9A5040; // void (Data::TypedVariantVectorMap*) [destructor]
inline constexpr std::uintptr_t kGameGetEndTurn              = 0x63D160; // int32_t (Game::Instance*) -> m_iMaxTurns + GetStartTurn()
inline constexpr std::uintptr_t kRulesPlayersGet             = 0x37B110; // Rules::Players::Instance* ()
inline constexpr std::uintptr_t kRulesPlayersCanRaze         = 0x37AE60; // bool (Rules::Players*, const City*, int32_t playerId)
inline constexpr std::uintptr_t kRulesEconFavorCostVotes     = 0x3708E0; // int32_t (Rules::Economic::Instance*, int32_t numVotes)
inline constexpr std::uintptr_t kRulesEspGetEstabTime        = 0x373730; // int32_t (Rules::Espionage::Instance*, const Unit*, const City*)
inline constexpr std::uintptr_t kRulesCombatGet              = 0x367C60; // Rules::Combat::Instance* ()
inline constexpr std::uintptr_t kRulesCombatCanUseWmd        = 0x3679D0; // bool (Rules::Combat::Instance*, const Unit::Instance*, Combat::Results* outResults)
inline constexpr std::uintptr_t kRulesEconGrowthThresh       = 0x370940; // int32_t (Rules::Economic*, int32_t population)
inline constexpr std::uintptr_t kRulesMovementGet            = 0x377A90; // Rules::Movement::Instance* ()
inline constexpr std::uintptr_t kRulesMoveIsRiverCrossing    = 0x3788C0; // bool (Rules::Movement::Instance*, const Plot*, const Plot*)
inline constexpr std::uintptr_t kPlayerOpsCanStartReq        = 0x30B340; // bool (int32_t ePlayer, const Player::Operations::Request*, bool bTestVisible, TypedVariantVectorMap* pResults) [static]
inline constexpr std::uintptr_t kPlayerOpsCanStartMap        = 0x30B4E0; // bool (int32_t ePlayer, uint32_t eOpHash, const TypedVariantVectorMap* pParams, bool bTestVisible, TypedVariantVectorMap* pResults) [static]
inline constexpr std::uintptr_t kPlayerOpsMakeRequest        = 0x30BE20; // bool (int32_t ePlayer, uint32_t eOpHash, const TypedVariantVectorMap* pParams, Player::Operations::Request* outReq) [static]
inline constexpr std::uintptr_t kPlayerOpsProcess            = 0x30C570; // void (int32_t ePlayer, const Player::Operations::Request* pReq) [static, synchronous]
inline constexpr std::uintptr_t kRequestPlayerOp             = 0x591550; // void (void* ctx, int32_t ePlayer, uint32_t eOpHash, const TypedVariantVectorMap* pParams) [async queued msg]
inline constexpr std::uintptr_t kCityMgrEditCityAt           = 0x042F90; // City::Instance* (uint32_t plotIdx)
inline constexpr std::uintptr_t kObjPairingGetInstance       = 0x640DE0; // ObjectPairing::Manager* ()
inline constexpr std::uintptr_t kObjPairingGetChildren       = 0x640E40; // const eastl::vector<ComponentID>* (const ObjectPairing::Manager*, const ComponentID* parentId) [non-owning]
inline constexpr std::uintptr_t kObjPairingGetNumChildren    = 0x640F10; // size_t (const ObjectPairing::Manager*, const ComponentID* parentId)
inline constexpr std::uintptr_t kObjPairingGetParent         = 0x640F90; // const ComponentID* (const ObjectPairing::Manager*, const ComponentID* childId) [non-owning]

// --- AI Controllers & Sub-Managers ---
inline constexpr std::uintptr_t kAiControlBeginTurn          = 0x400590; // void (AI::Control::Manager*)
inline constexpr std::uintptr_t kAiControlDoTurn             = 0x401030; // void (AI::Control::Manager*)
inline constexpr std::uintptr_t kAiControlDoTurnActivate     = 0x4012D0; // void (AI::Control::Manager*, bool)
inline constexpr std::uintptr_t kAiCityQueueNextBuild        = 0x3E7A50; // void (AI::CityBuild*)       [+0x90]=City*, City+0xd8=owner
inline constexpr std::uintptr_t kAiCultureQueueNextCivic     = 0x418840; // void (AI::CultureAi*, int)  [+0x90]=Player*, Player+0xd8=id
inline constexpr std::uintptr_t kAiResearchQueueNextTech     = 0x4FA2D0; // void (AI::Research*, int)   [+0x98]=Player*, Player+0xd8=id
inline constexpr std::uintptr_t kAiGovernorsDoTurnAct        = 0x4A7AC0; // void (AI::Governors*, int32_t prio, bool)     [+0x98]=Player*
inline constexpr std::uintptr_t kAiGrandStratCommem          = 0x4B0EF0; // void (AI::GrandStrategic*)                    [+0x90]=Player*
inline constexpr std::uintptr_t kAiReligiousDoTurnAct        = 0x4EC7B0; // void (AI::Religious*, int32_t prio, bool)     [+0x98]=Player*
inline constexpr std::uintptr_t kAiCultureVoteWC             = 0x4199F0; // void (AI::CultureAi*, Congress::Manager*)     [+0x90]=Player*
inline constexpr std::uintptr_t kAiDiplomaticDoTurnAct       = 0x42DC20; // void (AI::Diplomatic*, int32_t prio, bool)    [+0x98]=Player*
inline constexpr std::uintptr_t kAiEconomicDoTurnAct         = 0x457100; // void (AI::Economic*, int32_t prio, bool)      [+0x98]=Player*
inline constexpr std::uintptr_t kAiCultureDoTurnAct          = 0x413B50; // void (AI::CultureAi*, int32_t prio, bool)     [+0x90]=Player*
inline constexpr std::uintptr_t kAiGrandStratDoTurnAct       = 0x4B1530; // void (AI::GrandStrategic*, int32_t prio, bool)[+0x90]=Player*
inline constexpr std::uintptr_t kAiMilitaryDoTurnAct         = 0x4CD7C0; // void (AI::Military*, int32_t prio, bool)      [+0x90]=Player*
inline constexpr std::uintptr_t kAiResearchDoTurnAct         = 0x4F8200; // void (AI::Research*, int32_t prio, bool)      [+0x98]=Player*
inline constexpr std::uintptr_t kAiCityBuildDoTurnAct        = 0x3E20E0; // void (AI::CityBuild*, int32_t prio, bool)     [+0x90]=City* (+0xD8 owner)
inline constexpr std::uintptr_t kAiDiploGetKnownScore        = 0x431130; // int32_t (AI::Diplomatic*, int32_t otherPid, int32_t visLevel 0..4)
inline constexpr std::uintptr_t kAiDiploProcessAction        = 0x434A50; // ProposalAction (AI::Diplomatic*, const Action::Instance*, int32_t sender)
inline constexpr std::uintptr_t kAiDiploProcessDeal          = 0x434EB0; // ProposalAction (AI::Diplomatic*, ProposalAction, const Deal::Instance*, bool)
inline constexpr std::uintptr_t kAiEspionageDoTurnAct        = 0x45CB70; // void (AI::Espionage*, int32_t prio, bool)
inline constexpr std::uintptr_t kAiControlOnUnitCreated      = 0x402D00; // void (AI::Control::Manager*, Unit*) [+0x90]=Player*
inline constexpr std::uintptr_t kAiTacticalOnTurnDeact       = 0x5077B0; // void (AI::Tactical*, int32_t prio)  [+0x98]=Player*
inline constexpr std::uintptr_t kAiCulturePurchaseSlot       = 0x418290; // void (AI::CultureAi*, int32_t civic) [+0x90]=Player*
inline constexpr std::uintptr_t kAiCultureBidWC              = 0x412820; // void (AI::CultureAi*, Congress::Manager*) [+0x90]=Player*
inline constexpr std::uintptr_t kAiReligiousOnCreated        = 0x4EDA60; // void (AI::Religious*) [+0x98]=Player*
inline constexpr std::uintptr_t kAiReligiousOnBelief         = 0x4EDE10; // void (AI::Religious*) [+0x98]=Player*
inline constexpr std::uintptr_t kAiDiploDisposeCaptured      = 0x42D3E0; // int32_t (AI::Diplomatic*, const City*) [+0x98]=Player*
inline constexpr std::uintptr_t kAiDiploDisposeRebelled      = 0x42D570; // int32_t (AI::Diplomatic*, const City*) [+0x98]=Player*
inline constexpr std::uintptr_t kGlobalAiGetLeaderType       = 0x49C6F0; // int32_t (const Player::Instance*) [static]

// --- Map, Plot, Visibility, Climate, Fallout & Features ---
inline constexpr std::uintptr_t kVisibilityMgrGet            = 0x35AC20; // Map::Player::Visibility::Manager* ()
inline constexpr std::uintptr_t kVisibilityGet               = 0x35AEE0; // PlayerVisibility* (Visibility::Manager*, int32_t playerId)
inline constexpr std::uintptr_t kMapGetAdjacentLoc           = 0x00F840; // PlotCoord* (Map*, PlotCoord* out, const PlotCoord* in, int32_t dir)
inline constexpr std::uintptr_t kPlotGetAdjacencyYield       = 0x05EFD0; // int32_t (Plot*, int32_t playerId, uint32_t cityId, int32_t distIdx, int32_t yieldIdx)
inline constexpr std::uintptr_t kPlotGetAppeal               = 0x05F030; // int32_t (Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotIsCoastalLand           = 0x05FE00; // bool (Map::Plot::Instance*, int32_t iMinWaterSize = -1)
inline constexpr std::uintptr_t kPlotIsFreshWater            = 0x060010; // bool (Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotIsWater                 = 0x060820; // bool (Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotCityAttrGetDistrict     = 0x05E720; // int32_t (Plot::CityAttributes*)
inline constexpr std::uintptr_t kMapGetRouteBuilder          = 0x053000; // Map::Route::Builder* (Map::Instance*)
inline constexpr std::uintptr_t kRouteBuilderGetBest         = 0x3601E0; // int32_t (Route::Builder*, const Plot*, int32_t playerId, int32_t unitType)
inline constexpr std::uintptr_t kVisIsUnitVisible            = 0x3578D0; // bool (const PlayerVisibility*, const Unit::Instance*)
inline constexpr std::uintptr_t kGameClimateEdit             = 0x1BD2C0; // Game::Climate::Manager* ()
inline constexpr std::uintptr_t kClimateGetDeforestPts       = 0x1BDDB0; // int32_t (Game::Climate::Manager*)
inline constexpr std::uintptr_t kGameFalloutEdit             = 0x1EE000; // Game::Fallout::Manager* ()
inline constexpr std::uintptr_t kFalloutGetAccidentRisk      = 0x1EE060; // [SRET] FixedPoint* (const Fallout::Manager*, int32_t* outFp, const City*, int32_t sev)
inline constexpr std::uintptr_t kFalloutGetTurnsRem          = 0x1EE310; // int32_t (const Fallout::Manager*, int32_t plotIdx)
inline constexpr std::uintptr_t kFalloutGetReactorAge        = 0x1EE340; // int32_t (const Fallout::Manager*, const City*)
inline constexpr std::uintptr_t kFalloutHasFalloutIdx        = 0x1EE4E0; // bool (const Fallout::Manager*, int32_t plotIdx)
inline constexpr std::uintptr_t kMapFeatureMgrEdit           = 0x7236F0; // Map::Feature::Manager* ()
inline constexpr std::uintptr_t kFeatureGetIceLossEvent      = 0x723A00; // int32_t (const Map::Feature::Manager*, int32_t idx)
inline constexpr std::uintptr_t kFeatureGetPlotYield         = 0x723D60; // int32_t (const Map::Feature::Manager*, int32_t plotIdx, int32_t yieldIdx)
inline constexpr std::uintptr_t kFeatureIsErupting           = 0x724520; // bool (const Map::Feature::IManager* [+0x18], int32_t plotIdx, int32_t* outSev, int32_t* outTurns)
inline constexpr std::uintptr_t kPlotCityAttrIsDistComp      = 0x05E800; // bool (const Plot::CityAttributes*)
inline constexpr std::uintptr_t kPlotCityAttrIsWondComp      = 0x05E980; // bool (const Plot::CityAttributes*)
inline constexpr std::uintptr_t kGameNatParksGet             = 0x2363C0; // const Game::NationalParks* ()
inline constexpr std::uintptr_t kGameNatParksIsPark          = 0x237810; // bool (const Game::NationalParks*, const PlotCoord*) [MSVC hidden ptr]
inline constexpr std::uintptr_t kNatParksCityTourism         = 0x236B20; // int32_t (const Game::NationalParks*, const City::Instance*)
inline constexpr std::uintptr_t kFeatureIsAffectedErupt      = 0x724400; // bool (const Map::Feature::IManager* [+0x18], int32_t plotIdx, int32_t* outSev, int32_t* outTurns)
inline constexpr std::uintptr_t kFeatureIsVolcanoActive      = 0x7243C0; // bool (const Map::Feature::IManager* [+0x18], int32_t plotIdx)
inline constexpr std::uintptr_t kFeatureIsVolcano            = 0x7247B0; // bool (const Map::Feature::IManager* [+0x18], int32_t plotIdx)
inline constexpr std::uintptr_t kPlotIsNaturalWonder         = 0x060280; // bool (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotIsShallowWater          = 0x060780; // bool (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotIsHills                 = 0x060220; // bool (const Map::Plot::Instance*) [terrain-definition-backed hills check]
inline constexpr std::uintptr_t kPlotIsLake                  = 0x060270; // bool (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotIsGoodyHut              = 0x060180; // bool (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotGetIndex                = 0x05F2D0; // int32_t (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotGetAreaID               = 0x05F070; // int32_t (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotGetCachedAppeal         = 0x05F080; // int32_t (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotGetWorkerCount          = 0x05F610; // int32_t (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotGetYield                = 0x05F6D0; // int32_t (const Map::Plot::Instance*, int32_t yieldIdx, int32_t playerId, bool)
inline constexpr std::uintptr_t kPlotCityAttrIsCity          = 0x05E770; // bool (const Map::Plot::CityAttributes*)
inline constexpr std::uintptr_t kPlotCityAttrIsDistPillaged  = 0x05E840; // bool (const Map::Plot::CityAttributes*)
inline constexpr std::uintptr_t kPlotGetDefenseMod           = 0x05F170; // int32_t (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kPlotGetMovementCost         = 0x05F300; // int32_t (const Map::Plot::Instance*)
inline constexpr std::uintptr_t kClimateGetChangeRealism     = 0x1BDB60; // int32_t (const ClimateData*)
inline constexpr std::uintptr_t kClimateGetChangeTemp        = 0x1BDBB0; // int32_t (const ClimateData*)
inline constexpr std::uintptr_t kClimateGetChangeLevel       = 0x1BDBE0; // int32_t (const ClimateData*)
inline constexpr std::uintptr_t kClimateGetAvgTemp           = 0x1BDC60; // [SRET] int32_t* (const ClimateData*, int32_t* outFp) [FixedPointT<8> / 256.0f]
inline constexpr std::uintptr_t kClimateGetTempChange        = 0x1BF700; // float (const ClimateData*) [IEEE-754 float in XMM0]
inline constexpr std::uintptr_t kClimateGetTotalCo2          = 0x1BF7C0; // int32_t (const ClimateData*)
inline constexpr std::uintptr_t kClimateGetPlayerCo2         = 0x1BE990; // int32_t (const ClimateData*, int32_t pid, bool bLastTurn)
inline constexpr std::uintptr_t kClimateGetPlayerResCo2      = 0x1BEB80; // int32_t (const ClimateData*, int32_t pid, int32_t resIdx, bool bLastTurn)
inline constexpr std::uintptr_t kClimateGetPlayerResCons     = 0x1BECD0; // int32_t (const ClimateData*, int32_t pid, int32_t resIdx, bool bLastTurn)
inline constexpr std::uintptr_t kClimateGetPlayerRawCons     = 0x1BEB40; // int32_t (const ClimateData*, int32_t pid, int32_t resIdx, bool bLastTurn)
inline constexpr std::uintptr_t kClimateGetNumActDrought     = 0x1BE790; // int32_t (const ClimateData*) [0-arg total active droughts]
inline constexpr std::uintptr_t kClimateGetNumActStorms      = 0x1BE850; // int32_t (const ClimateData*) [0-arg total active storms]
inline constexpr std::uintptr_t kClimateGetNumStorms         = 0x1BE900; // int32_t (const ClimateData*) [0-arg total storms]
inline constexpr std::uintptr_t kClimateGetDroughtAtPlot     = 0x1BD630; // int32_t (const ClimateData*, int32_t plotIdx) -> RandomEventTypes (-1 if none)
inline constexpr std::uintptr_t kClimateGetStormAtPlot       = 0x1BDA40; // int32_t (const ClimateData*, int32_t plotIdx) -> RandomEventTypes (-1 if none)
inline constexpr std::uintptr_t kClimateHasSufferedStorm     = 0x1BF9C0; // bool (const ClimateData*, int32_t plotIdx)
inline constexpr std::uintptr_t kMapTerrainMgrGet            = 0x738450; // const Map::Terrain::Manager* ()
inline constexpr std::uintptr_t kLowlandGetAtPlot            = 0x738E70; // const CoastalLowland* (const void* model, int32_t plotIdx)
inline constexpr std::uintptr_t kLowlandGetType              = 0x738EA0; // int32_t (const void* model, int32_t plotIdx) -> -1 if not lowland
inline constexpr std::uintptr_t kLowlandIsFlooded            = 0x7392E0; // bool (const void* model, int32_t plotIdx)
inline constexpr std::uintptr_t kLowlandIsSubmerged          = 0x739400; // bool (const void* model, int32_t plotIdx)
inline constexpr std::uintptr_t kLowlandIsProtected          = 0x7393D0; // bool (const void* model, int32_t plotIdx)
inline constexpr std::uintptr_t kLowlandHasFloodProt         = 0x738FC0; // bool (const void* model, const ComponentID* cityId, int32_t* optBldgType, int32_t* optPct)
inline constexpr std::uintptr_t kLowlandHasFloodProtAt       = 0x739130; // bool (const void* model, const ComponentID* cityId, const PlotCoord*, int32_t* optBldgType, int32_t* optPct)

// --- Player, Techs, Culture, Religion, Eras, Governors, Great People & Victory ---
inline constexpr std::uintptr_t kPlayerIsHuman               = 0x2F9830; // bool (Player::Instance*)
inline constexpr std::uintptr_t kPlayerGetScore              = 0x2F8130; // int32_t (Player::Instance*)
inline constexpr std::uintptr_t kPlayerGetEra                = 0x2F7EE0; // int32_t (Player::Instance*)
inline constexpr std::uintptr_t kPlayerIsMajor               = 0x2F9870; // bool (Player::Instance*)
inline constexpr std::uintptr_t kPlayerIsMinor               = 0x2F98A0; // bool (Player::Instance*)
inline constexpr std::uintptr_t kPlayerGetYieldRate          = 0x2F8250; // FixedPoint* (Player::Instance*, FixedPoint* out, int32_t yieldType)
inline constexpr std::uintptr_t kPlayerResIsVisible          = 0x320810; // bool (Player::Resources*, int32_t resourceIdx)
inline constexpr std::uintptr_t kTechsGetResearching         = 0x3330D0; // int32_t (Player::Techs*)
inline constexpr std::uintptr_t kTechsCanResearch            = 0x3325F0; // bool (Player::Techs*, int32_t techIdx)
inline constexpr std::uintptr_t kTechsHasTech                = 0x333EA0; // bool (Player::Techs*, int32_t techIdx)
inline constexpr std::uintptr_t kTechsSetResearching         = 0x335410; // void (Player::Techs*, int32_t techIdxOrHash, int32_t mode)
inline constexpr std::uintptr_t kTechsGetNumResearched       = 0x332EB0; // int32_t (const Player::Techs*, bool bIncludeRepeatables)
inline constexpr std::uintptr_t kTechsGetResearchCost        = 0x333010; // int32_t (Player::Techs*, int32_t techIdx)
inline constexpr std::uintptr_t kTechsGetResearchProg        = 0x333040; // FixedPoint* (Player::Techs*, int32_t* outFixed, int32_t techIdx)
inline constexpr std::uintptr_t kCultureGetProgressing       = 0x27EFD0; // int32_t (Player::Culture*)
inline constexpr std::uintptr_t kCultureCanProgress          = 0x27C320; // bool (Player::Culture*, int32_t civicIdx)
inline constexpr std::uintptr_t kCultureHasCivic             = 0x281950; // bool (Player::Culture*, int32_t civicIdx)
inline constexpr std::uintptr_t kCultureSetProgressing       = 0x285CA0; // void (Player::Culture*, int32_t civicIdxOrHash, int32_t mode)
inline constexpr std::uintptr_t kCultureGetCivicProg         = 0x27E790; // FixedPoint* (Player::Culture*, int32_t* outFixed, int32_t civicIdx)
inline constexpr std::uintptr_t kCultureGetCivicCost         = 0x27E830; // int32_t (Player::Culture*, int32_t civicIdx)
inline constexpr std::uintptr_t kCultureGetCurrentGovt       = 0x6D3D10; // int32_t (Player::Culture*) -> [rcx+0xC0] [ICF-folded trivial +0xC0 int32 getter]
inline constexpr std::uintptr_t kCultureCanChangeGovt        = 0x27BD40; // bool (Player::Culture*, int32_t govIdx)
inline constexpr std::uintptr_t kCultureGovtChangeMade       = 0x280F10; // bool (Player::Culture*)
inline constexpr std::uintptr_t kCultureSetCurrentGovt       = 0x2850C0; // bool (Player::Culture*, int32_t govIdx)
inline constexpr std::uintptr_t kCultureGetNumSlots          = 0x27EC40; // int32_t (Player::Culture*)
inline constexpr std::uintptr_t kCultureGetNumSlotsOpen      = 0x27EC60; // int32_t (Player::Culture*)
inline constexpr std::uintptr_t kCultureGetSlotPolicy        = 0x27EFF0; // int32_t (Player::Culture*, int32_t slotIdx)
inline constexpr std::uintptr_t kCultureCanSlotPolicy        = 0x27C410; // bool (Player::Culture*, int32_t policyIdx, int32_t slotIdx)
inline constexpr std::uintptr_t kCultureSlotPolicy           = 0x286090; // bool (Player::Culture*, int32_t policyIdx, int32_t slotIdx)
inline constexpr std::uintptr_t kCultureClearPolicySlot      = 0x27D070; // bool (Player::Culture*, int32_t slotIdx)
inline constexpr std::uintptr_t kCultureIsPolicyUnlocked     = 0x2827E0; // bool (Player::Culture*, int32_t policyIdx)
inline constexpr std::uintptr_t kCultureIsPolicyActive       = 0x2826C0; // bool (Player::Culture*, int32_t policyIdx)
inline constexpr std::uintptr_t kCultureIsPolicyObsolete     = 0x282700; // bool (Player::Culture*, int32_t policyIdx)
inline constexpr std::uintptr_t kCulturePolicyChangeMade     = 0x283280; // bool (Player::Culture*)
inline constexpr std::uintptr_t kCultureSetPolicyChanged     = 0x2859D0; // void (Player::Culture*, bool)
inline constexpr std::uintptr_t kCultureSetCivicCompleted    = 0x284B60; // void (Player::Culture*, bool)
inline constexpr std::uintptr_t kCultureUnlockCost           = 0x27E540; // int32_t (Player::Culture*)
inline constexpr std::uintptr_t kGreatPeopleEdit             = 0x20B020; // Game::GreatPeople* ()
inline constexpr std::uintptr_t kGreatPeopleCanRecruit       = 0x20A1F0; // bool (GreatPeople*, int32_t playerId, int32_t indivIdx)
inline constexpr std::uintptr_t kGreatPeopleRecruit          = 0x20E050; // void (GreatPeople*, int32_t playerId, int32_t indivIdx)
inline constexpr std::uintptr_t kInfluenceCanGiveToken       = 0x2E9020; // bool (Player::Influence*, int32_t minorPlayerId)
inline constexpr std::uintptr_t kInfluenceGiveToken          = 0x2EADA0; // bool (Player::Influence*, int32_t minorPlayerId)
inline constexpr std::uintptr_t kInfluenceGetTokensRecv      = 0x2EA700; // int32_t (Player::Influence* minorInfl, int32_t majorPid)
inline constexpr std::uintptr_t kInfluenceGetSuzerain        = 0x2EA6F0; // int32_t (Player::Influence* minorInfl) -> *(i32*)(+0x418)
inline constexpr std::uintptr_t kPlayerGppGetPointsTotal     = 0x2E3400; // int32_t* (Player::GreatPeoplePoints*, int32_t* outFixed, int32_t gpClassIdx)
inline constexpr std::uintptr_t kGreatPeopleGetClass         = 0x20C980; // int32_t (Game::GreatPeople*, int32_t indivIdx)
inline constexpr std::uintptr_t kGreatPeopleRecruitCost      = 0x20D1E0; // int32_t (Game::GreatPeople*, int32_t playerId, int32_t indivIdx)
inline constexpr std::uintptr_t kGreatPeopleMaxTimeline      = 0x20CA50; // int32_t (Game::GreatPeople*, int32_t gpClassIdx, bool bIgnoreCap)
inline constexpr std::uintptr_t kCultureIsPolicyBanned       = 0x2826E0; // bool (Player::Culture*, int32_t policyIdx)
inline constexpr std::uintptr_t kCultureGetAnarchyTurns      = 0x27E510; // int32_t (Player::Culture*, int32_t govIdx) -> anarchy penalty if reverting to govIdx
inline constexpr std::uintptr_t kPlayerResGetAmount          = 0x31F410; // int32_t (Player::Resources*, int32_t resIdx, int32_t ownership, bool)
inline constexpr std::uintptr_t kPlayerRelCanPantheon        = 0x313070; // bool (Player::Religion*, bool bCheckFaith = true)
inline constexpr std::uintptr_t kPlayerRelGetPantheon        = 0x314680; // int32_t (Player::Religion*)
inline constexpr std::uintptr_t kPlayerRelGetCreated         = 0x314810; // int32_t (Player::Religion*)
inline constexpr std::uintptr_t kPlayerGetFavor              = 0x2F7F10; // int32_t (Player::Instance*)
inline constexpr std::uintptr_t kCachePlayerFavorPerTurn     = 0x0BE0B0; // int32_t* (const int32_t* pid, int32_t* outFixed) -> Favor/turn * 256
inline constexpr std::uintptr_t kPlayerGovGet                = 0x2DE2F0; // Player::Governors* (Player::Instance*)
inline constexpr std::uintptr_t kPlayerGovPointsSpent        = 0x2DE400; // int32_t (Player::Governors*)
inline constexpr std::uintptr_t kPlayerGovHaveIdle           = 0x2DE930; // bool (Player::Governors*)
inline constexpr std::uintptr_t kPlayerGovGetAssigned        = 0x2DE340; // Governor::Instance* (Player::Governors*, City::Instance*)
inline constexpr std::uintptr_t kGovInstGetNumTitles         = 0x2598D0; // int32_t (const Governor::Instance*) -> active promotions count (incl. base)
inline constexpr std::uintptr_t kPlayerTradeCountOut         = 0x33C800; // int32_t (Player::Trade*)
inline constexpr std::uintptr_t kPlayerStatsNumBeliefs       = 0x32AF50; // int32_t (const Player::Stats*) -> count of beliefs in player's religion
inline constexpr std::uintptr_t kPlayerStatsDiploPts         = 0x32ACE0; // const TrackedValue* (Player::Stats*)
inline constexpr std::uintptr_t kPlayerStatsSciPts           = 0x32CD10; // FixedPoint* (Player::Stats*, int32_t* outFixed) -> [rcx+0x338]
inline constexpr std::uintptr_t kPlayerStatsTourism          = 0x32CE20; // FixedPoint* (Player::Stats*, int32_t* outFixed)
inline constexpr std::uintptr_t kGameErasGet                 = 0x1E5B20; // Game::Eras* ()
inline constexpr std::uintptr_t kGameErasHasGolden           = 0x1E6B00; // bool (Game::Eras*, int32_t playerId)
inline constexpr std::uintptr_t kGameErasHasDark             = 0x1E6AD0; // bool (Game::Eras*, int32_t playerId)
inline constexpr std::uintptr_t kGameErasHasHeroic           = 0x1E6B30; // bool (Game::Eras*, int32_t playerId)
inline constexpr std::uintptr_t kGameErasGetScore            = 0x1E6130; // int32_t (Game::Eras*, int32_t playerId)
inline constexpr std::uintptr_t kGameErasGetGoldenThresh     = 0x1E6680; // int32_t (Game::Eras*, int32_t playerId)
inline constexpr std::uintptr_t kGameErasHasActiveCommem     = 0x1E6A60; // bool (Game::Eras*, int32_t playerId, int32_t commemIdx)
inline constexpr std::uintptr_t kPlayerCitiesNextCap         = 0x265840; // int32_t (Player::Cities*) -> captured cityId or -1
inline constexpr std::uintptr_t kPlayerTreasChangeGold       = 0x342BA0; // void (Player::Treasury*, const int32_t* fixedPointDelta)
inline constexpr std::uintptr_t kGreatPeopleCanReject        = 0x20A2B0; // bool (GreatPeople*, int32_t playerId, int32_t indivIdx)
inline constexpr std::uintptr_t kGreatPeopleReject           = 0x20E2F0; // void (GreatPeople*, int32_t playerId, int32_t indivIdx)
inline constexpr std::uintptr_t kGreatPeopleCanPatron        = 0x20A0C0; // bool (GreatPeople*, int32_t playerId, int32_t indivIdx, int32_t yieldIdx)
inline constexpr std::uintptr_t kGreatPeoplePatronize        = 0x20DDA0; // void (GreatPeople*, int32_t playerId, int32_t indivIdx, int32_t yieldIdx)
inline constexpr std::uintptr_t kGreatPeoplePatronCost       = 0x20D030; // int32_t (GreatPeople*, int32_t playerId, int32_t indivIdx, int32_t yieldIdx)
inline constexpr std::uintptr_t kInfluenceCanLevy            = 0x2E9100; // bool (Player::Influence*, int32_t minorId)
inline constexpr std::uintptr_t kInfluenceGetLevyCost        = 0x2EA330; // int32_t (Player::Influence*, int32_t minorId)
inline constexpr std::uintptr_t kInfluenceLevyMilitary       = 0x2EB410; // void (Player::Influence*, int32_t minorId)
inline constexpr std::uintptr_t kGameRelEdit                 = 0x242B00; // Game::Religion* ()
inline constexpr std::uintptr_t kGameRelFoundPantheon        = 0x242CE0; // void (Game::Religion*, int32_t playerId, int32_t beliefIdx)
inline constexpr std::uintptr_t kGameRelFoundReligion        = 0x242EB0; // void (Game::Religion*, int32_t playerId, int32_t relIdx, const char* customName)
inline constexpr std::uintptr_t kGameRelAddBelief            = 0x2422F0; // void (Game::Religion*, int32_t playerId, int32_t beliefIdx)
inline constexpr std::uintptr_t kGameRelHasBeenFounded       = 0x243480; // bool (Game::Religion*, int32_t relIdx)
inline constexpr std::uintptr_t kGameRelIsInSomePantheon     = 0x243690; // bool (Game::Religion*, int32_t beliefIdx)
inline constexpr std::uintptr_t kGameRelIsInSomeReligion     = 0x243710; // bool (Game::Religion*, int32_t beliefIdx)
inline constexpr std::uintptr_t kGameRelIsNewTypeForRel      = 0x243760; // bool (Game::Religion*, int32_t beliefIdx, int32_t relIdx)
inline constexpr std::uintptr_t kGameRelHasBeliefOfClass     = 0x243500; // bool (Game::Religion*, uint32_t beliefClassHash, int32_t relIdx)
inline constexpr std::uintptr_t kPlayerRelHasCreated         = 0x314AF0; // bool (Player::Religion*)
inline constexpr std::uintptr_t kPlayerGovCanAppoint         = 0x2DD190; // bool (Player::Governors*, int32_t govIdx)
inline constexpr std::uintptr_t kPlayerGovAppoint            = 0x2DC920; // bool (Player::Governors*, int32_t govIdx)
inline constexpr std::uintptr_t kPlayerGovEditGov            = 0x2DE2C0; // Governor::Instance* (Player::Governors*, int32_t govType)
inline constexpr std::uintptr_t kPlayerGovCanAssign          = 0x2DD1F0; // bool (Player::Governors*, const Governor*, const City*, void* results)
inline constexpr std::uintptr_t kPlayerGovAssign             = 0x2DCCB0; // void (Player::Governors*, Governor*, City*)
inline constexpr std::uintptr_t kPlayerGovGetAssignCity      = 0x2DE300; // const City* (Player::Governors*, const Governor*)
inline constexpr std::uintptr_t kPlayerGovCanEarnPromo       = 0x2DD520; // bool (Player::Governors*, const Governor*, int32_t promoIdx)
inline constexpr std::uintptr_t kPlayerGovPromote            = 0x2DECB0; // bool (Player::Governors*, int32_t govIdx, int32_t promoIdx)
inline constexpr std::uintptr_t kGameErasNumAllowedComm      = 0x1E66E0; // int32_t (Game::Eras*, int32_t playerId)
inline constexpr std::uintptr_t kGameErasCommemorate         = 0x1E3440; // void (Game::Eras*, int32_t playerId, int32_t commemIdx)
inline constexpr std::uintptr_t kPlayerEspHasEscaping        = 0x2D0360; // bool (Player::Espionage*)
inline constexpr std::uintptr_t kPlayerEspGetNextEsc         = 0x2CFDA0; // void* (Player::Espionage*)
inline constexpr std::uintptr_t kPlayerEspGetSrcRem          = 0x2D0100; // int32_t (Player::Espionage*, const City*)
inline constexpr std::uintptr_t kPlayerEspGetSpyingLvl       = 0x2D0260; // int32_t (Player::Espionage*, int32_t otherPid)
inline constexpr std::uintptr_t kPlayerUnitsNextArch         = 0x34EE60; // int32_t (Player::Units*) -> extracting Archaeologist unitId (-1 if none)
inline constexpr std::uintptr_t kPlayerUnitsDestroy          = 0x34CCA0; // void (Player::Units*, Unit::Instance*)
inline constexpr std::uintptr_t kGameArtifactsEdit           = 0x1B4E80; // const GameCore::Game::Archaeology& () [Game::Archaeology::Get]
inline constexpr std::uintptr_t kGameCultureEdit             = 0x1C8910; // Game::Culture* ()
inline constexpr std::uintptr_t kGameCultureSetArtOwner      = 0x1C9340; // void (Game::Culture*, int32_t gwIdx, int32_t chosenPid) [Game::Culture::SetGreatWorkPlayer]
inline constexpr std::uintptr_t kGameCultureAwardArt         = 0x1C6EE0; // void (Game::Culture*, Unit*) [Game::Culture::AddArtifactToBuilding]
inline constexpr std::uintptr_t kGreatPeopleClaimPerson      = 0x20A740; // void (Game::GreatPeople*, int32_t pid, int32_t indiv)
inline constexpr std::uintptr_t kPlayerGetTeam               = 0x2F81D0; // int32_t (const Player::Instance*)
inline constexpr std::uintptr_t kPlayerStatsSciPtsNeed       = 0x32CD30; // FixedPoint* (const Player::Stats*, int32_t* outFixed)
inline constexpr std::uintptr_t kPlayerCitiesNextReb         = 0x265870; // int32_t (Player::Cities*) -> rebelled Free City cityId or -1
inline constexpr std::uintptr_t kPlayerCitiesRemoveOver      = 0x266100; // void (Player::Cities*) -> RemoveUnassignedProductionOverflow()
inline constexpr std::uintptr_t kCultureComputeTourismOn     = 0x27D150; // [SRET] FixedPoint* (const Player::Culture*, int32_t* outFp, int32_t otherPid)
inline constexpr std::uintptr_t kCultureComputeTourFrom      = 0x27D4E0; // int32_t (const Player::Culture*, const Player::Instance* otherPlayer)
inline constexpr std::uintptr_t kCultureGetTheorTourFrom     = 0x27F030; // int32_t (const Player::Culture*, const Player::Instance* otherPlayer)
inline constexpr std::uintptr_t kCultureGetTourismMod        = 0x280540; // int32_t (const Player::Culture*)
inline constexpr std::uintptr_t kCultureGetTouristsTo        = 0x280C80; // int32_t (const Player::Culture*) -> total visiting tourists attracted
inline constexpr std::uintptr_t kCultureGetTurnsUntilVic     = 0x280E60; // int32_t (const Player::Culture*)
inline constexpr std::uintptr_t kCultureIsEverAutoTheme      = 0x282580; // bool (const Player::Culture*, int32_t bldgIdx)
inline constexpr std::uintptr_t kPlayerResGetAccumVec        = 0x31E960; // void (const Player::Resources*, CivVector<int32_t>* outPerRes)
inline constexpr std::uintptr_t kPlayerResGetBonusVec        = 0x31EC60; // void (const Player::Resources*, CivVector<int32_t>* outPerRes)
inline constexpr std::uintptr_t kPlayerResGetCsVec           = 0x31EDC0; // void (const Player::Resources*, CivVector<int32_t>* outPerRes)
inline constexpr std::uintptr_t kPlayerResGetExportVec       = 0x31EF90; // void (const Player::Resources*, CivVector<int32_t>* outPerRes)
inline constexpr std::uintptr_t kPlayerResGetFreeExtr        = 0x31F0A0; // int32_t (const Player::Resources*, int32_t resIdx)
inline constexpr std::uintptr_t kPlayerResGetNumLux          = 0x31F150; // int32_t (const Player::Resources*)
inline constexpr std::uintptr_t kPlayerResGetPowerDemVec     = 0x31F230; // void (const Player::Resources*, CivVector<int32_t>* outPerRes)
inline constexpr std::uintptr_t kPlayerResGetImportExtr      = 0x31F730; // int32_t (const Player::Resources*, int32_t resIdx)
inline constexpr std::uintptr_t kPlayerResGetStockCap        = 0x31F7A0; // int32_t (const Player::Resources*, int32_t resIdx)
inline constexpr std::uintptr_t kPlayerResGetUnitDem         = 0x31FDE0; // [SRET] FixedPoint* (const Player::Resources*, int32_t* outFp, int32_t resIdx)
inline constexpr std::uintptr_t kPlayerResIsBanned           = 0x320790; // bool (const Player::Resources*, int32_t resIdx)
inline constexpr std::uintptr_t kPlayerResIsNoCap            = 0x3207C0; // bool (const Player::Resources*, int32_t resIdx)
inline constexpr std::uintptr_t kGpGetAvailByClass           = 0x20C5C0; // int32_t (const Game::GreatPeople*, int32_t gpClassIdx)
inline constexpr std::uintptr_t kGpGetAvailEraByClass        = 0x20C630; // int32_t (const Game::GreatPeople*, int32_t gpClassIdx)
inline constexpr std::uintptr_t kGpIsClassAvailable          = 0x20DA20; // bool (const Game::GreatPeople*, int32_t gpClassIdx)
inline constexpr std::uintptr_t kPlayerGppCalcPerTurn        = 0x2E20B0; // [SRET] FixedPoint* (Player::GreatPeoplePoints*, int32_t* outFp, int32_t gpClassIdx)
inline constexpr std::uintptr_t kPlayerStatsMilitaryStr      = 0x32ADB0; // int32_t (const Player::Stats*, int32_t domainType, bool bIncludeTreasury)
inline constexpr std::uintptr_t kPlayerStatsNumWmdsType      = 0x32CA90; // int32_t (const Player::Stats*, int32_t wmdType)
inline constexpr std::uintptr_t kPlayerGetCivType            = 0x2F7E60; // int32_t (const Player::Instance*)
inline constexpr std::uintptr_t kPlayerGetMinorCivBonus      = 0x2F7F60; // int32_t (const Player::Instance*)
inline constexpr std::uintptr_t kInfluenceGetLevyCounter     = 0x2EA4A0; // int32_t (const Player::Influence*)
inline constexpr std::uintptr_t kInfluenceGetLevyLimit       = 0x2EA4B0; // int32_t (const Player::Influence*)
inline constexpr std::uintptr_t kInfluenceGetPtsPerTurn      = 0x2EA610; // [SRET] FixedPoint* (const Player::Influence*, int32_t* outFp)
inline constexpr std::uintptr_t kTechsHasBoostTriggered      = 0x333E40; // bool (const Player::Techs*, int32_t techIdx)
inline constexpr std::uintptr_t kCultureHasBoostTrig         = 0x2818F0; // bool (const Player::Culture*, int32_t civicIdx)
inline constexpr std::uintptr_t kCultureIsGovtUnlocked       = 0x282630; // bool (const Player::Culture*, int32_t govIdx)
inline constexpr std::uintptr_t kPlayerRelHasInquisition     = 0x314B30; // bool (const Player::Religion*)
inline constexpr std::uintptr_t kGovInstGetNeutTurns         = 0x259890; // int32_t (const Governor::Instance*)
inline constexpr std::uintptr_t kGovInstHasPromotion         = 0x259960; // bool (const Governor::Instance*, int32_t promoIdx)
inline constexpr std::uintptr_t kPlayerGovBaseEstabTurns     = 0x2DE3C0; // int32_t (const Player::Governors*)
inline constexpr std::uintptr_t kVictoryGetProgress          = 0x254320; // bool (const VictoryManager*, int32_t teamId, int32_t vicType, int32_t* outCur, int32_t* outNeed)
inline constexpr std::uintptr_t kCultureTotalTourFromMe      = 0x27F120; // int32_t (const Player::Culture*)
inline constexpr std::uintptr_t kPlayerStatsNumGreatWorks    = 0x32BDF0; // int32_t (const Player::Stats*)
inline constexpr std::uintptr_t kPlayerStatsNumThemedBldg    = 0x32C500; // int32_t (const Player::Stats*)
inline constexpr std::uintptr_t kCultureCanTriggerBoost      = 0x27C520; // bool (const Player::Culture*, int32_t civicIdx)
inline constexpr std::uintptr_t kCultureCivicTurnsLeft       = 0x280D20; // int32_t (const Player::Culture*, int32_t civicIdx)
inline constexpr std::uintptr_t kPlayerRelMajorityCities     = 0x3146B0; // int32_t (const Player::Religion*)
inline constexpr std::uintptr_t kPlayerRelWorshipBldg        = 0x314930; // int32_t (const Player::Religion*)
inline constexpr std::uintptr_t kPlayerRelHasProphet         = 0x314B40; // bool (const Player::Religion*)
inline constexpr std::uintptr_t kPlayerGovCanAppointAny      = 0x2DD0D0; // bool (const Player::Governors*)
inline constexpr std::uintptr_t kPlayerGovCanPromote         = 0x2DDA70; // bool (const Player::Governors*)
inline constexpr std::uintptr_t kPlayerGovSecretSociety      = 0x2DE680; // int32_t (const Player::Governors*)
inline constexpr std::uintptr_t kPlayerTradeGetRange         = 0x33D710; // int32_t (const Player::Trade*) [20B GetRouteRange overload; 0x33C3C0 is the 143B GetRouteRange overload]
inline constexpr std::uintptr_t kGameCultureIsValidObjSlot   = 0x1C9090; // bool (const Game::Culture*, int32_t slotTypeIdx, int32_t objTypeIdx)
inline constexpr std::uintptr_t kGwGetType                   = 0x06E2C0; // int32_t (const void* unused, int32_t gwIdx) -> m_eType (-1 if invalid) [Cache::Game::Instance::GetGreatWorkTypeFromIndex]
inline constexpr std::uintptr_t kGwGetPlayer                 = 0x06E350; // int32_t (const void* unused, int32_t gwIdx) -> m_ePlayer [Cache::City::Buildings::GetPlayerFromIndex]
inline constexpr std::uintptr_t kGwGetTurnCreated            = 0x06E380; // int32_t (const void* unused, int32_t gwIdx) -> m_iTurnCreated [Cache::City::Buildings::GetTurnFromIndex]
inline constexpr std::uintptr_t kGwGetCreatorName            = 0x06E110; // const char* (const void* unused, int32_t gwIdx) -> creator name [Cache::City::Buildings::GetCreatorNameFromIndex]
inline constexpr std::uintptr_t kQuestsMgrEdit               = 0x64BC20; // GameCore::Quests::Manager* ()
inline constexpr std::uintptr_t kQuestsHasActiveFrom         = 0x64BF80; // bool (const Quests::Manager*, int32_t targetMajorPid, int32_t sourceMinorPid, int32_t questTypeIdx)
inline constexpr std::uintptr_t kGameRelGetReligion          = 0x243360; // const Game::ReligionData* (const Game::Religion*, int32_t religionType)
inline constexpr std::uintptr_t kGameRelGetCreatedByPlayer   = 0x2433F0; // const Game::ReligionData* (const Game::Religion*, int32_t playerId)
inline constexpr std::uintptr_t kPlayerRelGetHolyCity        = 0x3144A0; // City::Instance* (const Player::Religion*) [direct RAX return, NO SRET]
inline constexpr std::uintptr_t kGovInstGetTurnsOnSite       = 0x259900; // int32_t (const Governor::Instance*, const ComponentID* pCityId) [componentType == 2]
inline constexpr std::uintptr_t kPlayerGovGetTurnsToEstab    = 0x2DE6B0; // int32_t (const Player::Governors*, uint32_t govHashOrIdx) [direct EAX return, NO SRET]
inline constexpr std::uintptr_t kTechsCanTriggerBoost        = 0x332710; // GameCore::Player::Techs::CanTriggerBoost: bool (const Player::Techs*, int32_t techIdx)
inline constexpr std::uintptr_t kTechsGetTurnsLeft           = 0x333140; // GameCore::Player::Techs::GetTurnsLeft: int32_t (const Player::Techs*, int32_t techIdx)
inline constexpr std::uintptr_t kGameErasGetMinEndTurn       = 0x1E5C30; // GameCore::Game::Eras::GetCurrentEraMinimumEndTurn: int32_t (const Game::Eras*)
inline constexpr std::uintptr_t kGameErasGetMaxEndTurn       = 0x1E5B80; // GameCore::Game::Eras::GetCurrentEraMaximumEndTurn: int32_t (const Game::Eras*)
inline constexpr std::uintptr_t kPlayerTreasGetGoldYield     = 0x343270; // GameCore::Player::Treasury::GetGoldYield: [SRET] FixedPoint* (const Player::Treasury*, int32_t* outFp)
inline constexpr std::uintptr_t kPlayerTreasGetTotalMaint    = 0x3432C0; // GameCore::Player::Treasury::GetTotalMaintenance: [SRET] FixedPoint* (const Player::Treasury*, int32_t* outFp)
inline constexpr std::uintptr_t kPlayerTreasGetUnitMaint     = 0x343310; // GameCore::Player::Treasury::GetUnitMaintenance: int32_t (const Player::Treasury*)
inline constexpr std::uintptr_t kPlayerTreasGetBldgMaint     = 0x3431D0; // GameCore::Player::Treasury::GetBuildingMaintenance: int32_t (const Player::Treasury*)
inline constexpr std::uintptr_t kPlayerTreasGetDistMaint     = 0x343220; // GameCore::Player::Treasury::GetDistrictMaintenance: int32_t (const Player::Treasury*)
inline constexpr std::uintptr_t kPlayerTreasGetWmdMaint      = 0x343360; // GameCore::Player::Treasury::GetWMDMaintenance: int32_t (const Player::Treasury*)
inline constexpr std::uintptr_t kVictoryIsEnabled            = 0x256B00; // GameCore::Game::VictoryManager::IsVictoryEnabled: bool (const VictoryManager*, int32_t vicType)
inline constexpr std::uintptr_t kDefeatIsEnabled             = 0x256AA0; // GameCore::Game::VictoryManager::IsDefeatEnabled: bool (const VictoryManager*, int32_t defeatType)
inline constexpr std::uintptr_t kGameErasGetDarkThresh       = 0x1E5DE0; // GameCore::Game::Eras::PlayerThresholds::GetDarkAgeThreshold: int32_t (const PlayerThresholds*)
inline constexpr std::uintptr_t kTechsSetResearchingQueue    = 0x335150; // void (Player::Techs*, const Queue<TechTypes,4>*, int32_t insertMode)
inline constexpr std::uintptr_t kCultureSetProgressingQueue  = 0x285A30; // void (Player::Culture*, const Queue<CivicTypes,4>*, int32_t insertMode)

// --- Diplomacy, Deals & Trade ---
inline constexpr std::uintptr_t kDiploHasMet                 = 0x2A64D0; // bool (Player::Diplomacy*, int32_t otherId)
inline constexpr std::uintptr_t kDiploIsAtWarWith            = 0x2A7FB0; // bool (Player::Diplomacy*, int32_t otherId)
inline constexpr std::uintptr_t kDiploIsAtWarAnyMajor        = 0x2A8030; // bool (Player::Diplomacy*)
inline constexpr std::uintptr_t kDiploCanDeclareWar          = 0x29FA70; // bool (Player::Diplomacy*, int32_t otherId, uint32_t warHash, bool, bool, int32_t extraTarget, void* outResults)
inline constexpr std::uintptr_t kDiploDeclareWar             = 0x2A1880; // void (Player::Diplomacy*, int32_t otherId, uint32_t warHash, bool bForce, bool bIgnoreValid, bool bNoNotify)
inline constexpr std::uintptr_t kDiploCanMakePeace           = 0x2A05C0; // bool (Player::Diplomacy*, int32_t otherId, bool bForce, void* outResults)
inline constexpr std::uintptr_t kDiploMakePeace              = 0x2AA460; // void (Player::Diplomacy*, int32_t otherId, bool bForce)
inline constexpr std::uintptr_t kDiploIsActionValid          = 0x2A8920; // bool (Player::Diplomacy*, uint32_t actionHash, int32_t otherId, bool, bool, bool, void*, bool)
inline constexpr std::uintptr_t kDiploSetHasDenounced        = 0x2AF930; // void (Player::Diplomacy*, int32_t otherId, bool bDenounced)
inline constexpr std::uintptr_t kTradeMgrGet                 = 0x38EF80; // const Trade::Manager* ()
inline constexpr std::uintptr_t kTradeMgrCalcOrigYield       = 0x38AF70; // FixedPoint* (const Trade::Manager*, int32_t* outFp, const PlayerCityId*, const PlayerCityId*, int32_t yieldIdx)
inline constexpr std::uintptr_t kTradeMgrCalcPathYield       = 0x38ABD0; // [SRET] FixedPoint* (const Trade::Manager*, int32_t* outFp, const PlayerCityId*, const PlayerCityId*, int32_t yieldIdx)
inline constexpr std::uintptr_t kTradeMgrCalcModYield        = 0x38AA90; // [SRET] FixedPoint* (Trade::Manager*, int32_t* outFp, const PlayerCityId*, const PlayerCityId*, int32_t yieldIdx, int32_t res=-1, bool bIgnore=false)
inline constexpr std::uintptr_t kDiploHasDenounced           = 0x2A6390; // bool (Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploHasDeclaredFriend      = 0x2A6300; // bool (Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploHasDelegation          = 0x2A6380; // bool (Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploHasEmbassy             = 0x2A63A0; // bool (Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploHasOpenBorders         = 0x2A6540; // bool (Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploGetAllianceType        = 0x2A4900; // int32_t (Player::Diplomacy*, int32_t otherPid) -> -1 or 0..4
inline constexpr std::uintptr_t kDiploGetAllianceLevel       = 0x2A47A0; // int32_t (Player::Diplomacy*, int32_t otherPid) -> 0..3
inline constexpr std::uintptr_t kDiploGetGrievances          = 0x2A5240; // int32_t (Player::Diplomacy*, int32_t otherPid) (signed)
inline constexpr std::uintptr_t kDiploMgrSendAction0         = 0x187D30; // bool (Diplomacy::Action::Instance* act) [takes ownership]
inline constexpr std::uintptr_t kDiploActCreateRenewAlli     = 0x181750; // Action* (int32_t from, int32_t to, bool bSet)
inline constexpr std::uintptr_t kDiploActCreateDeleg         = 0x181C70; // Action* (int32_t from, int32_t to, bool bSet)
inline constexpr std::uintptr_t kDiploActCreateEmbassy       = 0x182410; // Action* (int32_t from, int32_t to, bool bSet)
inline constexpr std::uintptr_t kDiploActCreateFriend        = 0x1826F0; // Action* (int32_t from, int32_t to, bool bSet, bool bRejPerm)
inline constexpr std::uintptr_t kDealMgrGetWorkingDeal       = 0x58AA50; // Deal::Instance* (int32_t dir /*0=out,1=in*/, int32_t p1, int32_t p2)
inline constexpr std::uintptr_t kDealMgrGetPossibleItems     = 0x58A690; // void (const Deal::Instance*, int32_t p1, int32_t p2, uint32_t itemType, GameCoreEastlVec* out)
inline constexpr std::uintptr_t kDealMgrCreateDealItem       = 0x589830; // sret unique_ptr<Item> (void* sretOut, uint32_t itemType)
inline constexpr std::uintptr_t kDealMgrProcessDeal          = 0x58B960; // ProposalAction (int32_t action, int32_t from, int32_t to, const Deal::Instance*, bool)
inline constexpr std::uintptr_t kDealMgrEnactWorkingDeal     = 0x58A320; // ValidationResult (int32_t p1, int32_t p2, TypedVariantMap* outResults)
inline constexpr std::uintptr_t kDealInstClearItems          = 0x57E690; // void (Deal::Instance*)
inline constexpr std::uintptr_t kDealInstAddItem1            = 0x57E550; // Deal::Item* (Deal::Instance*, Deal::Item* item)
inline constexpr std::uintptr_t kDealInstIsValid             = 0x57F310; // ValidationResult (1 == VALID) (const Deal::Instance*, TypedVariantMap* outResults)
inline constexpr std::uintptr_t kDealItemSetDuration         = 0x587540; // void (Deal::Item::Instance*, int32_t duration)
inline constexpr std::uintptr_t kDiploCanLiberateCityTo      = 0x2A04E0; // bool (Player::Diplomacy*, int32_t targetPid)
inline constexpr std::uintptr_t kDiploStmtWarningCreate      = 0x18C480; // Action* (uint32_t stmtTypeHash, int32_t fromPid, int32_t toPid, const void* aiState)
inline constexpr std::uintptr_t kDealMgrGetPossibleItems1    = 0x58A860; // void (const Deal::Instance*, int32_t p1, int32_t p2, uint32_t itemType, uint32_t subType, GameCoreEastlVec* out)
inline constexpr std::uintptr_t kTradeMgrHasRouteTo          = 0x38F4F0; // bool (const Trade::Manager*, int32_t fromPid, int32_t toPid)
inline constexpr std::uintptr_t kTradeMgrHasAnyRoute         = 0x38F2C0; // bool (const Trade::Manager*, int32_t pidA, int32_t pidB)
inline constexpr std::uintptr_t kDiploGetAlliTurnsLeft       = 0x2A4880; // int32_t (const Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploGetAtWarChangeTurn     = 0x2A4940; // int32_t (const Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploGetFriendTurn          = 0x2A4F60; // int32_t (const Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploGetDenouncedTurn       = 0x2A4FA0; // int32_t (const Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploGetMetTurn             = 0x2A5920; // int32_t (const Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploTurnsSinceObEnded      = 0x2A6080; // int32_t (const Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploTourismAlliances       = 0x2A5F80; // [SRET] FixedPoint* (const Player::Diplomacy*, int32_t* outFp)
inline constexpr std::uintptr_t kDiploIsPromiseMade          = 0x2A9BF0; // bool (const Player::Diplomacy* promisor, int32_t promiseePid, uint32_t promiseHash, int32_t* outTurn, bool* pbBroken, bool* pbRefused)
inline constexpr std::uintptr_t kDiploRelGet                 = 0x1D08E0; // const Game::DiplomaticRelations* ()
inline constexpr std::uintptr_t kDiploRelAlliPtsPerTurn      = 0x1D0990; // int32_t (const DiplomaticRelations*, int32_t p1, int32_t p2, void* optTooltipStr)
inline constexpr std::uintptr_t kDiploHasDefensivePact       = 0x2A6340; // bool (const Player::Diplomacy*, int32_t otherPid)
inline constexpr std::uintptr_t kDiploJointWarAgainst        = 0x2A9480; // int32_t (const Player::Diplomacy*, int32_t allyPid)
inline constexpr std::uintptr_t kDiploFavorFromAlliances     = 0x29F670; // int32_t (const Player::Diplomacy*)
inline constexpr std::uintptr_t kTradeMgrCountOutCity        = 0x38D330; // int32_t (const Trade::Manager*, const PlayerCityId*)
inline constexpr std::uintptr_t kTradeMgrCountInCity         = 0x38D020; // int32_t (const Trade::Manager*, const PlayerCityId*)
inline constexpr std::uintptr_t kTradeMgrHasOutCityRoute     = 0x38F410; // bool (const Trade::Manager*, const PlayerCityId* orig, const PlayerCityId* dest)
inline constexpr std::uintptr_t kTradeMgrGetRoute            = 0x172F00; // const Trade::Route* (const Trade::Manager*, const PlayerCityId* orig, const PlayerCityId* dest)
inline constexpr std::uintptr_t kTradeMgrGetEarliestEnd      = 0x38EFE0; // GameCore::Trade::Manager::GetEarliestEndTurnForRoute: int32_t (const Trade::Manager*, int32_t iStartTurn)
inline constexpr std::uintptr_t kTradeRouteOrigYield         = 0x393D00; // [SRET] FixedPoint* (const Trade::Route*, int32_t* outFp, int32_t yieldIdx)
inline constexpr std::uintptr_t kTradeRouteDestYield         = 0x393C70; // [SRET] FixedPoint* (const Trade::Route*, int32_t* outFp, int32_t yieldIdx)
inline constexpr std::uintptr_t kDealMgrGetPlayerDeals       = 0x58A660; // const EastlPtrVec* (int32_t playerId) [static, non-owning]
inline constexpr std::uintptr_t kDealInstGetOtherPlayer      = 0x57F0E0; // int32_t (const Deal::Instance*, int32_t playerId)
inline constexpr std::uintptr_t kDealInstIsExpired           = 0x57F2B0; // bool (const Deal::Instance*)
inline constexpr std::uintptr_t kDiploHasFavorFor            = 0x2A63B0; // GameCore::Player::Diplomacy::HasFavorFor: bool (const Player::Diplomacy*, uint32_t warningTypeHash)
inline constexpr std::uintptr_t kDiploSendWarningTo          = 0x2AEF60; // GameCore::Player::Diplomacy::SendWarningTo: void (Player::Diplomacy*, int32_t targetPid, uint32_t warningTypeHash, bool bRequestPromise)
inline constexpr std::uintptr_t kDealInstHasUnacceptable     = 0x57F0F0; // GameCore::Diplomacy::Deal::Instance::HasUnacceptableItems: bool (const Deal::Instance*)
inline constexpr std::uintptr_t kDealMgrCopyInToOutDeal      = 0x589750; // GameCore::Diplomacy::Deal::Manager::CopyIncomingToOutgoingWorkingDeal: void (int32_t p1, int32_t p2)
inline constexpr std::uintptr_t kDealMgrCreateDeal           = 0x5897B0; // GameCore::Diplomacy::Deal::Manager::CreateDeal: [SRET] unique_ptr<Deal::Instance>* (void** sret, int32_t p1, int32_t p2)
inline constexpr std::uintptr_t kDealMgrSendWorkingDeal      = 0x58BFF0; // GameCore::Diplomacy::Deal::Manager::SendWorkingDeal: ValidationResult (int32_t action, int32_t p1, int32_t p2, int32_t prevAction, void* outResults)
inline constexpr std::uintptr_t kDealMgrSetWorkingDeal       = 0x58C3A0; // GameCore::Diplomacy::Deal::Manager::SetWorkingDeal: Deal::Instance* (int32_t dir, int32_t p1, int32_t p2, const Deal::Instance*)

// --- World Congress & Emergencies ---
inline constexpr std::uintptr_t kCongressCalcWinningPlayer   = 0x3C5810; // int32_t (Congress::Resolution*)
inline constexpr std::uintptr_t kCongressApplyResolution     = 0x3BB380; // void (Congress::Manager*, Congress::Resolution*)
inline constexpr std::uintptr_t kCongressGovSetDefault       = 0x3D02E0; // void (ResolutionGovernmentTarget*, int32_t playerId)
inline constexpr std::uintptr_t kCongressMgrGet              = 0x3BC8C0; // Congress::Manager* ()
inline constexpr std::uintptr_t kCongressIsInSession         = 0x3BDAE0; // bool (Congress::Manager*)
inline constexpr std::uintptr_t kCongressGetResToVote        = 0x3BD5F0; // bool (Congress::Manager*, CivVector<int32_t>*, int32_t playerId)
inline constexpr std::uintptr_t kCongressGetDiscToVote       = 0x3BCEF0; // bool (Congress::Manager*, CivVector<const void*>*, CivVector<uint32_t>*, int32_t playerId)
inline constexpr std::uintptr_t kCongressGetDiscToDecide     = 0x3BCBE0; // bool (Congress::Manager*, CivVector<int32_t>*, CivVector<int32_t>*, CivVector<uint32_t>*, int32_t playerId)
inline constexpr std::uintptr_t kCongressFindResolution      = 0x3BC870; // const Resolution* (Congress::Manager*, int32_t resType)
inline constexpr std::uintptr_t kCongressSubmitResBldg       = 0x405B30; // SubmitResolutionDecision<BuildingTypes>
inline constexpr std::uintptr_t kCongressSubmitResDist       = 0x405C20; // SubmitResolutionDecision<DistrictTypes>
inline constexpr std::uintptr_t kCongressSubmitResFeat       = 0x405D10; // SubmitResolutionDecision<FeatureTypes>
inline constexpr std::uintptr_t kCongressSubmitResGovt       = 0x405E00; // SubmitResolutionDecision<GovernmentTypes>
inline constexpr std::uintptr_t kCongressSubmitResGpCls      = 0x405FE0; // SubmitResolutionDecision<GreatPersonClassTypes>
inline constexpr std::uintptr_t kCongressSubmitResGwObj      = 0x4060D0; // SubmitResolutionDecision<GreatWorkObjectTypes>
inline constexpr std::uintptr_t kCongressSubmitResMinor      = 0x4061C0; // SubmitResolutionDecision<MinorCivBonusTypes>
inline constexpr std::uintptr_t kCongressSubmitResPlayer     = 0x4062B0; // SubmitResolutionDecision<PlayerTypes>
inline constexpr std::uintptr_t kCongressSubmitResProj       = 0x406490; // SubmitResolutionDecision<ProjectTypes>
inline constexpr std::uintptr_t kCongressSubmitResRelig      = 0x406580; // SubmitResolutionDecision<ReligionTypes>
inline constexpr std::uintptr_t kCongressSubmitResRes        = 0x406670; // SubmitResolutionDecision<ResourceTypes>
inline constexpr std::uintptr_t kCongressSubmitResUnitOp     = 0x406760; // SubmitResolutionDecision<UnitOperationTypes>
inline constexpr std::uintptr_t kCongressSubmitResPromoC     = 0x406850; // SubmitResolutionDecision<UnitPromotionClassTypes>
inline constexpr std::uintptr_t kCongressSubmitResYield      = 0x406930; // SubmitResolutionDecision<YieldTypes>
inline constexpr std::uintptr_t kCongressSubmitResVotes      = 0x3C0460; // bool (Congress::Manager*, int32_t playerId, int32_t resType, int32_t votes)
inline constexpr std::uintptr_t kCongressSubmitDiscDec       = 0x3C02C0; // bool (Congress::Manager*, int32_t voter, int32_t target, int32_t discType)
inline constexpr std::uintptr_t kCongressSubmitVotes         = 0x3C0600; // bool (Congress::Manager*, int32_t playerId, const void* discPolicyPtr, int32_t signedVotes)
inline constexpr std::uintptr_t kCongressTurnsUntilNext      = 0x3BD6A0; // int32_t (const Congress::Manager*)
inline constexpr std::uintptr_t kCongressGetActiveRes        = 0x3BCA10; // bool (const Congress::Manager*, CivVector<int32_t>* outResTypes)
inline constexpr std::uintptr_t kCongressFindOldRes          = 0x3BC810; // const Resolution* (const Congress::Manager*, int32_t resType)
inline constexpr std::uintptr_t kCongressCanCallSpecial      = 0x3BBC80; // bool (const Congress::Manager*)
inline constexpr std::uintptr_t kCongressResGetSelOpt        = 0x172F60; // int32_t (const Congress::Resolution*)
inline constexpr std::uintptr_t kCongressHasDiscussions      = 0x3BD730; // bool (const Congress::Manager*)
inline constexpr std::uintptr_t kCongressCalcCo2Favor        = 0x3BB940; // int32_t (const Congress::Manager*, int32_t pid)
inline constexpr std::uintptr_t kCongressCalcGrievFavor      = 0x3BBA10; // int32_t (const Congress::Manager*, int32_t pid)
inline constexpr std::uintptr_t kCongressCalcOrigCapFavor    = 0x3BBAE0; // int32_t (const Congress::Manager*, int32_t pid)
inline constexpr std::uintptr_t kCongressCalcSuzFavor        = 0x3BBB90; // int32_t (const Congress::Manager*, int32_t pid)
inline constexpr std::uintptr_t kCongressResDidWinTarget     = 0x3C75E0; // bool (const Congress::Resolution*, int32_t pid)
inline constexpr std::uintptr_t kEmergencyMgrEdit            = 0x19AE70; // Emergency::Manager* ()
inline constexpr std::uintptr_t kEmergencyGetCurrent         = 0x19B810; // void (const Emergency::Manager*, CivVector<const Emergency::Instance*>* out)
inline constexpr std::uintptr_t kEmergencyGetPending         = 0x19B9B0; // void (const Emergency::Manager*, CivVector<const Emergency::Instance*>* out)
inline constexpr std::uintptr_t kEmergencyInstPlayerTier     = 0x19BA60; // int32_t (const Emergency::Instance*, int32_t pid)
inline constexpr std::uintptr_t kEmergencyInstFirstPlace     = 0x19CC90; // bool (const Emergency::Instance*, int32_t pid)
inline constexpr std::uintptr_t kEmergencyInstTopBracket     = 0x19CD00; // bool (const Emergency::Instance*, int32_t pid)
inline constexpr std::uintptr_t kEmergencyInstBotBracket     = 0x19CA50; // bool (const Emergency::Instance*, int32_t pid)
inline constexpr std::uintptr_t kResTargetGetFinalTarget     = 0x84CDE0; // int32_t (const ResolutionTarget*) -> [rcx + 0x08] [ICF-folded trivial +0x08 int32 getter]
inline constexpr std::uintptr_t kEmergencyInstTurnsRem       = 0x19BD00; // int32_t (const Emergency::Instance*) GetTurnsRemaining
inline constexpr std::uintptr_t kEmergencyInstIsActive       = 0x19CA00; // bool (const Emergency::Instance*) IsActive
inline constexpr std::uintptr_t kEmergencyInstGoalComp       = 0x19CA20; // bool (const Emergency::Instance*) IsGoalCompleted
inline constexpr std::uintptr_t kEmergencyInstContainsPid    = 0x199FD0; // bool (const Emergency::Instance*, int32_t playerId) ContainsPlayerID

// --- City, BuildQueue, District & Power ---
inline constexpr std::uintptr_t kCityGrowthGetHousing        = 0x124190; // int32_t (City::Growth*)
inline constexpr std::uintptr_t kCityGrowthGetAmenities      = 0x123860; // int32_t (City::Growth*)
inline constexpr std::uintptr_t kCityGoldBldgFaithOk         = 0x121B20; // bool (City::Gold*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityGoldUnitFaithOk         = 0x121BD0; // bool (City::Gold*, int32_t unitIdx)
inline constexpr std::uintptr_t kCityOpsMgrEdit              = 0x0141E0; // City::Operations::Manager* ()
inline constexpr std::uintptr_t kCityOpsMakeRequest          = 0x014410; // bool (Mgr*, uint32_t hash, const TypedVariantVectorMap*, CityOpReq*)
inline constexpr std::uintptr_t kCityOpsCanStart             = 0x014070; // bool (Mgr*, City*, const CityOpReq*, bool bIgnoreTurn, void* results)
inline constexpr std::uintptr_t kCityOpsAdd                  = 0x014010; // void (Mgr*, City*, const CityOpReq*, int32_t insertMode)
inline constexpr std::uintptr_t kCityCmdsMgrGet              = 0x013A10; // City::Commands::Manager* ()
inline constexpr std::uintptr_t kCityCmdsMakeRequest         = 0x013C10; // bool (Mgr*, uint32_t hash, const TypedVariantVectorMap*, CityCmdReq*)
inline constexpr std::uintptr_t kCityCmdsCanStart            = 0x013560; // bool (Mgr*, City*, void* plot, const CityCmdReq*, bool bIgnoreTurn, void* results)
inline constexpr std::uintptr_t kCityCmdsStart               = 0x013E60; // void (Mgr*, City*, void* plot, const CityCmdReq*)
inline constexpr std::uintptr_t kCityCmdPurchaseBldgMake     = 0x6808F0; // bool (int32_t bldgIdx, const PlotCoord*, int32_t yieldIdx, CityCmdReq*)
inline constexpr std::uintptr_t kCityCmdPurchaseUnitMake     = 0x6809D0; // bool (int32_t unitIdx, int32_t formation, const PlotCoord*, int32_t yieldIdx, CityCmdReq*)
inline constexpr std::uintptr_t kCityCmdRangeAtkMake         = 0x681E00; // bool (const PlotCoord*, CityCmdReq*)
inline constexpr std::uintptr_t kCityOpBuildUnitFormMake     = 0x683860; // bool (int32_t unitIdx, int32_t formation, CityOpReq*)
inline constexpr std::uintptr_t kCityDistEditByIndex         = 0x11E6C0; // District::Instance* (City::Districts*, uint32_t idx)
inline constexpr std::uintptr_t kDistrictGetDamage           = 0x191640; // int32_t (District*, uint32_t defenseHash)
inline constexpr std::uintptr_t kDistrictGetMaxDamage        = 0x1919A0; // int32_t (District*, uint32_t defenseHash)
inline constexpr std::uintptr_t kDistrictGetDefenseStr       = 0x191670; // FixedPoint* (District*, int32_t* outFixed, bool)
inline constexpr std::uintptr_t kDistrictIsPillaged          = 0x192900; // bool (District*)
inline constexpr std::uintptr_t kCityCultCalcLoyaltyPt       = 0x114C80; // FixedPoint* (const City::CulturalIdentity*, int32_t* outFixed)
inline constexpr std::uintptr_t kCityBqGetUnitCost           = 0x0FEB80; // int32_t (City::BuildQueue*, int32_t unitIdx, int32_t formation)
inline constexpr std::uintptr_t kCityBqGetBldgCost           = 0x0FCA00; // int32_t (City::BuildQueue*, int32_t bldgIdx, int32_t feat, int32_t res)
inline constexpr std::uintptr_t kCityBqGetDistCost           = 0x0FD470; // int32_t (City::BuildQueue*, int32_t distIdx, int32_t feat, int32_t res)
inline constexpr std::uintptr_t kCityBqGetProjCost           = 0x0FDCA0; // int32_t (City::BuildQueue*, int32_t projIdx)
inline constexpr std::uintptr_t kCityBldgsIsPillaged         = 0x10CCB0; // bool (City::Buildings*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityGoldGetUnitCost         = 0x1216A0; // int32_t (City::Gold*, int32_t yieldIdx, int32_t unitIdx, int32_t formation)
inline constexpr std::uintptr_t kCityGoldGetBldgCost         = 0x120ED0; // int32_t (City::Gold*, int32_t yieldIdx, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityGoldGetDistCost         = 0x121030; // int32_t (City::Gold*, int32_t yieldIdx, int32_t distIdx)
inline constexpr std::uintptr_t kCityGoldGetPlotCost         = 0x121170; // int32_t (City::Gold*, const PlotCoord*, bool)
inline constexpr std::uintptr_t kCityCitGetPlotCap           = 0x10FFF0; // uint32_t (City::Citizens*, const Plot*)
inline constexpr std::uintptr_t kCityCitGetPlotWorkers       = 0x110340; // int32_t (City::Citizens*, const Plot*)
inline constexpr std::uintptr_t kCityCitGetPlotForced        = 0x10FFB0; // int32_t (City::Citizens*, const Plot*)
inline constexpr std::uintptr_t kCityCultCanSwapPlot         = 0x11B590; // bool (City::Culture*, const PlotCoord*)
inline constexpr std::uintptr_t kCityCmdPurchasePlotMake     = 0x680810; // bool (const PlotCoord*, CityCmdReq*)
inline constexpr std::uintptr_t kCityCmdDestroyMake          = 0x67F3E0; // bool (int32_t directive, CityCmdReq*)
inline constexpr std::uintptr_t kCityDistHasDistrict         = 0x11EE20; // bool (City::Districts*, int32_t distIdx, bool bComplete, bool bIncludeReplacements)
inline constexpr std::uintptr_t kCityGwGetFirstEmptySlot     = 0x10B7A0; // int32_t (City::Buildings*, int32_t buildingIdx) -> -1 if full [City::Buildings::GetFreeSlot]
inline constexpr std::uintptr_t kDistrictGetAttackRange      = 0x190AA0; // int32_t (const District::Instance*)
inline constexpr std::uintptr_t kCityBqHasBeenPlacedBldg     = 0x0FF540; // bool (const City::BuildQueue*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBqHasBeenPlacedDist     = 0x0FF570; // bool (const City::BuildQueue*, int32_t distIdx)
inline constexpr std::uintptr_t kCityCmdSetFocusMake         = 0x67EDB0; // bool (int32_t yieldIdx, bool bIsFavor, City::Commands::Request* outReq)
inline constexpr std::uintptr_t kCityCitIsYieldDisfav        = 0x110630; // bool (const City::Citizens*, int32_t yieldIdx)
inline constexpr std::uintptr_t kCityCitIsYieldFav           = 0x110640; // bool (const City::Citizens*, int32_t yieldIdx)
inline constexpr std::uintptr_t kCityCitSetDisfavYield       = 0x110AC0; // void (City::Citizens*, int32_t yieldIdx, bool bSet)
inline constexpr std::uintptr_t kCityCitSetFavYield          = 0x110B30; // void (City::Citizens*, int32_t yieldIdx, bool bSet)
inline constexpr std::uintptr_t kCityCitReallocate           = 0x110650; // void (City::Citizens*)
inline constexpr std::uintptr_t kCityBldgsHasBuilding        = 0x10C450; // bool (const City::Buildings*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBldgsGetNumGwSlots      = 0x10BC10; // int32_t (const City::Buildings*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBldgsGetGwSlotType      = 0x10B8E0; // int32_t (const City::Buildings*, int32_t bldgIdx, int32_t slotIdx)
inline constexpr std::uintptr_t kCityBldgsGetGwInSlot        = 0x10B890; // int32_t (const City::Buildings*, int32_t bldgIdx, int32_t slotIdx)
inline constexpr std::uintptr_t kCityBldgsGetNumFreeSlot     = 0x10BBB0; // int32_t (const City::Buildings*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBldgsIsThemed           = 0x10C5E0; // bool (const City::Buildings*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBldgsGetGwTourism       = 0x10ADC0; // int32_t (const City::Buildings*, bool bIncludeReligious, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBldgsGetGwYield         = 0x10B1B0; // int32_t (const City::Buildings*, int32_t yieldIdx, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBldgsGetWonderAt        = 0x10C050; // int32_t (const City::Buildings*, int32_t plotIdx)
inline constexpr std::uintptr_t kDistrictIsBesieged          = 0x1924D0; // bool (const District::Instance*)
inline constexpr std::uintptr_t kDistrictGetAirSlots         = 0x190700; // int32_t (const District::Instance*)
inline constexpr std::uintptr_t kCityGetYield                = 0x1332F0; // [SRET] FixedPoint* (const City::Instance*, int32_t* outFp, int32_t yieldIdx)
inline constexpr std::uintptr_t kCityIsOccupied              = 0x1346B0; // bool (const City::Instance*, bool bIgnoreCeded)
inline constexpr std::uintptr_t kCityGrowthGetFoodSurpl      = 0x124060; // [SRET] FixedPoint* (const City::Growth*, int32_t* outFp)
inline constexpr std::uintptr_t kCityGrowthGetTurnsGrow      = 0x1249B0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthGetTurnsStarv     = 0x124A80; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthGetAmenNeeded     = 0x123FE0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthGetAmenEnt        = 0x1239A0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthGetAmenLux        = 0x123D90; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthGetAmenRel        = 0x123EE0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityBqGetCurProgReq         = 0x0FD020; // int32_t (const City::BuildQueue*)
inline constexpr std::uintptr_t kCityBqGetTurnsLeft          = 0x0FE9B0; // int32_t (const City::BuildQueue*)
inline constexpr std::uintptr_t kCityBqGetProdYield          = 0x0FDB10; // [SRET] FixedPoint* (const City::BuildQueue*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultGetPotTransfer      = 0x1176F0; // int32_t (const City::CulturalIdentity*)
inline constexpr std::uintptr_t kCityCultGetLoyaltyLvl       = 0x117410; // int32_t (const City::CulturalIdentity*)
inline constexpr std::uintptr_t kCityCultIsAlwaysLoyal       = 0x118320; // bool (const City::CulturalIdentity*)
inline constexpr std::uintptr_t kCityCultIdFromGov           = 0x116570; // [SRET] FixedPoint* (const City::CulturalIdentity*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultIdFromHappy         = 0x1165E0; // [SRET] FixedPoint* (const City::CulturalIdentity*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultIdFromOccup         = 0x116B40; // [SRET] FixedPoint* (const City::CulturalIdentity*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultIdFromRel           = 0x116D90; // [SRET] FixedPoint* (const City::CulturalIdentity*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultIdFromStarv         = 0x116E20; // [SRET] FixedPoint* (const City::CulturalIdentity*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultIdFromTrade         = 0x116EA0; // [SRET] FixedPoint* (const City::CulturalIdentity*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultureNextPlotCost     = 0x11C570; // int32_t (const City::Culture*)
inline constexpr std::uintptr_t kCityCultureNextPlot         = 0x11C6E0; // const Map::Plot::Instance* (const City::Culture*)
inline constexpr std::uintptr_t kCityCultureTurnsLeft        = 0x11CEF0; // int32_t (const City::Culture*)
inline constexpr std::uintptr_t kCityCultureGetYield         = 0x11C5D0; // [SRET] FixedPoint* (const City::Culture*, int32_t* outFp)
inline constexpr std::uintptr_t kCityCultureGetTourism       = 0x11CA70; // int32_t (const City::Culture*)
inline constexpr std::uintptr_t kCityPowerIsFullyPowered     = 0x147D90; // bool (const City::Power*)
inline constexpr std::uintptr_t kCityPowerIsFullByProj       = 0x147E00; // bool (const City::Power*)
inline constexpr std::uintptr_t kCityRelActivePantheon       = 0x149CE0; // int32_t (const City::Religion*)
inline constexpr std::uintptr_t kCityRelHasHolySite          = 0x14A4F0; // bool (const City::Religion*)
inline constexpr std::uintptr_t kCityGrowthAmenWarWear       = 0x123FB0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthGetHappiness      = 0x1240C0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthHousingBldgs      = 0x1241E0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthHousingDists      = 0x124290; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthHousingImpr       = 0x1243C0; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthHousingWater      = 0x124500; // int32_t (const City::Growth*)
inline constexpr std::uintptr_t kCityGrowthOverallMod        = 0x1247C0; // [SRET] FixedPoint* (const City::Growth*, int32_t* outFp)
inline constexpr std::uintptr_t kCityGrowthHasAqueduct       = 0x124B30; // bool (const City::Growth*)
inline constexpr std::uintptr_t kCityBqGetPctBldg            = 0x0FD8C0; // int32_t (const City::BuildQueue*, int32_t bldgIdx)
inline constexpr std::uintptr_t kCityBqGetPctDist            = 0x0FD910; // int32_t (const City::BuildQueue*, int32_t distIdx)
inline constexpr std::uintptr_t kCityBqGetPctProj            = 0x0FD9D0; // int32_t (const City::BuildQueue*, int32_t projIdx)
inline constexpr std::uintptr_t kCityBqGetPctUnit            = 0x0FDA20; // int32_t (const City::BuildQueue*, int32_t unitIdx)
inline constexpr std::uintptr_t kDistrictGetAirUnits         = 0x190750; // bool (const District::Instance*, CivVector<PlayerCityId>* out)
inline constexpr std::uintptr_t kCityPowerGetFreePower       = 0x147C40; // [SRET] int32_t* (const City::Power*, int32_t* outFp) [/ 256.0f]
inline constexpr std::uintptr_t kCityPowerGetRequiredPower   = 0x147D30; // [SRET] int32_t* (const City::Power*, int32_t* outFp) [/ 256.0f]
inline constexpr std::uintptr_t kCityBqGetCurProdHash        = 0x0FD190; // uint32_t (const City::BuildQueue*)
inline constexpr std::uintptr_t kCityBqGetProgress           = 0x0FDB40; // int32_t (const City::BuildQueue*, uint32_t hashId)
inline constexpr std::uintptr_t kCityBqAdd                   = 0x0F4D70; // bool (City::BuildQueue*, const Operation*, int32_t insertMode, int32_t loc, int32_t destLoc)
inline constexpr std::uintptr_t kCityBqRemove                = 0x1032D0; // void (City::BuildQueue*, int32_t insertMode, int32_t loc)
inline constexpr std::uintptr_t kCityBqRemoveAll             = 0x103450; // void (City::BuildQueue*)
inline constexpr std::uintptr_t kCityBqPopFront              = 0x1014C0; // void (City::BuildQueue*)
inline constexpr std::uintptr_t kCityBqClear                 = 0x0FB9B0; // void (City::BuildQueue*)
inline constexpr std::uintptr_t kCityBqOnNewFrontEntry       = 0x100E80; // bool (City::BuildQueue*)
inline constexpr std::uintptr_t kCityBqRemoveReservedRes     = 0x103AA0; // void (City::BuildQueue*, void* node)
inline constexpr std::uintptr_t kCityBqQueueMove             = 0x1003B0; // bool (void* queue, uint32_t srcIdx, uint32_t dstIdx)
inline constexpr std::uintptr_t kCityBqQueueSwap             = 0x104810; // bool (void* queue, uint32_t idxA, uint32_t idxB)
inline constexpr std::uintptr_t kCityCultSwapPlotFromCity    = 0x11D590; // void (City::Culture*, const PlotCoord*)

// --- Unit, Combat, Formation, Operations & Commands ---
inline constexpr std::uintptr_t kUnitOpAutoExploreCan        = 0x6652C0; // bool (UnitOp*, Unit*, const UnitOpReq*, void* plot, bool bIgnoreTurn, void* results)
inline constexpr std::uintptr_t kUnitGetCombat               = 0x3A2E50; // int32_t (Unit::Instance*, bool)
inline constexpr std::uintptr_t kUnitGetBombardCombat        = 0x3A2D40; // int32_t (Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetMaxDamage            = 0x3A3260; // int32_t (Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetMaxMoves             = 0x3A32C0; // int32_t (Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetRangedCombat         = 0x3A3540; // int32_t (Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetRange                = 0x3A3530; // int32_t (Unit::Instance*)
inline constexpr std::uintptr_t kUnitCanAttack               = 0x0D00F0; // bool (Unit::Instance*)
inline constexpr std::uintptr_t kUnitOpTeleportCanEver       = 0x67D600; // bool (void* unused, const Unit::Instance*) [Unit::Operations::TeleportToCity::CanUnitEverTeleport; this unused]
inline constexpr std::uintptr_t kUnitOpsMgrEdit              = 0x0408F0; // Unit::Operations::Manager* ()
inline constexpr std::uintptr_t kUnitOpsCanStart             = 0x03FDF0; // bool (Mgr*, Unit*, const UnitOpReq*, void* plot, bool bIgnoreTurn, void* results)
inline constexpr std::uintptr_t kUnitOpsAdd                  = 0x03F9C0; // void (Mgr*, Unit*, const UnitOpReq*, int32_t insertMode)
inline constexpr std::uintptr_t kUnitOpsMakeRequest          = 0x041070; // bool (Mgr*, uint32_t hash, const TypedVariantVectorMap*, UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpMoveToMake            = 0x66CF30; // bool (const PlotCoord*, UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpRangeAttackMake       = 0x66F5B0; // bool (const PlotCoord*, UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpBuildImpMake          = 0x665AF0; // bool (int32_t impIdx, UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpFoundCityMake         = 0x669DE0; // bool (ComponentID unitId, Unit::Operations::Request*) [static FoundCity::MakeRequest; 8-byte Player::UnitID in RCX]
inline constexpr std::uintptr_t kUnitOpFortifyMake           = 0x669BC0; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpPillageMake           = 0x66DD70; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpMakeTradeMake         = 0x66C410; // bool (const PlotCoord* origin, const PlotCoord* dest, int32_t resType, UnitOpReq*)
inline constexpr std::uintptr_t kUnitCmdsMgrEdit             = 0x03E6A0; // Unit::Commands::Manager* ()
inline constexpr std::uintptr_t kUnitCmdsMakeRequest         = 0x03EB20; // bool (Mgr*, uint32_t hash, const TypedVariantVectorMap*, UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdsCanStart            = 0x03E580; // bool (Mgr*, Unit*, const UnitCmdReq*, bool bIgnoreTurn, void* results)
inline constexpr std::uintptr_t kUnitCmdsStart               = 0x03ED70; // void (Mgr*, Unit*, const UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdPromoteMake          = 0x6622D0; // bool (int32_t promotionIdx, UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdActivateGPMake       = 0x655460; // UnitCmdReq* (UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdFormCorpsMake        = 0x6593D0; // bool (int32_t playerId, uint32_t targetUnitId, UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdFormArmyMake         = 0x658970; // bool (int32_t playerId, uint32_t targetUnitId, UnitCmdReq*)
inline constexpr std::uintptr_t kUnitOpBuildImpAdjMake       = 0x74A420; // bool (int32_t impIdx, const PlotCoord*, UnitOpReq*)
inline constexpr std::uintptr_t kUnitIsEmbarked              = 0x066A00; // bool (Unit::Instance*)
inline constexpr std::uintptr_t kUnitOpRemoveFeatMake        = 0x670AE0; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpHarvestResMake        = 0x66AB00; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpRepairMake            = 0x671E80; // bool (int32_t impIdx, UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpRemoveImpMake         = 0x671AE0; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpBuildRouteMake        = 0x74B0A0; // bool (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpFoundRelMake          = 0x66A690; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpSpreadRelMake         = 0x673730; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpRemoveHeresyMake      = 0x671890; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpRelHealMake           = 0x670600; // UnitOpReq* (UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpCoastalRaidMake       = 0x666D20; // bool (const PlotCoord*, UnitOpReq*)
inline constexpr std::uintptr_t kUnitOpSwapUnitsMake         = 0x67C6D0; // UnitOpReq* (UnitOpReq*, int32_t x, int32_t y, int32_t targetUid)
inline constexpr std::uintptr_t kUnitCmdDistProdMake         = 0x657760; // UnitCmdReq* (UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdWonderProdMake       = 0x663FC0; // UnitCmdReq* (UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdCondemnMake          = 0x656A40; // UnitCmdReq* (UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdPlunderTradeMake     = 0x661BD0; // UnitCmdReq* (UnitCmdReq*)
inline constexpr std::uintptr_t kUnitCmdDeleteMake           = 0x656EE0; // UnitCmdReq* (UnitCmdReq*)
inline constexpr std::uintptr_t kUnitOpSpyTravelMake         = 0x67AE40; // bool (const PlotCoord*, UnitOpReq*)
inline constexpr std::uintptr_t kUnitGetArchState            = kFAutoVarEdit; // 0x72A960 (COMDAT alias of FAutoVariable::edit) -> Unit::Archaeology state (+0x10/+0x14 idx, +0x19 = isChoosing)
inline constexpr std::uintptr_t kFormMovementTestMoveTo2     = 0x1AAEA0; // int32_t (const Formation*, const PlotCoord*, uint32_t flags) -> 1 = reachable this turn
inline constexpr std::uintptr_t kCombatTestAttackInto        = 0x161B40; // bool (const Unit::Instance*, const PlotCoord*)
inline constexpr std::uintptr_t kUnitCmdEnterFormMake        = 0x659EB0; // bool (int32_t playerId, uint32_t targetUnitId, Unit::Commands::Request*)
inline constexpr std::uintptr_t kUnitCmdExitFormMake         = 0x659F40; // bool (Unit::Commands::Request*)
inline constexpr std::uintptr_t kCombatTestPriorityTgt       = 0x161D10; // bool (const Unit*, const PlotCoord*) [static]
inline constexpr std::uintptr_t kUnitOpWmdStrikeMake         = 0x67E640; // bool (int32_t wmdType, const PlotCoord*, Unit::Operations::Request*) [static]
inline constexpr std::uintptr_t kUnitExpHasPromotion         = 0x396A30; // bool (const Unit::Experience*, int32_t promoIdx)
inline constexpr std::uintptr_t kUnitExpGetForNextLevel      = 0x3967E0; // int32_t (const Unit::Experience*)
inline constexpr std::uintptr_t kUnitGetAirSlots             = 0x3A2BE0; // int32_t (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetFormationId          = 0x3A3170; // int32_t (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetFormationCount       = 0x3A31E0; // int32_t (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetMaxNumAttacks        = 0x3A33E0; // int32_t (const Unit::Instance*)
inline constexpr std::uintptr_t kFormationGetUnitId          = 0x1A4730; // uint32_t (const Formation::Instance*, uint32_t idx)
inline constexpr std::uintptr_t kUnitGetAntiAirCombat        = 0x3A2C00; // int32_t (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitCanAttackAfterMove      = 0x3A2E00; // bool (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitGetEra                  = 0x3A2FE0; // int32_t (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitHasMoved                = 0x3A38C0; // bool (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitCanMove                 = 0x3A1EB0; // bool (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitIsBarbarian             = 0x3A3FF0; // bool (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitIsBusy                  = 0x3A4010; // bool (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitIsReadyToAutomate       = 0x3A4170; // bool (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitIsReadyToMove           = 0x3A4190; // bool (const Unit::Instance*)
inline constexpr std::uintptr_t kUnitHasMovedIntoZoc         = 0x3A38E0; // bool (const Unit::Instance*)

// --- Host Entrypoints, Autoplay, Messaging & Serialization ---
inline constexpr std::uintptr_t kDllCreateGameContext        = 0x752D90; // IContext1* () [PE export DllCreateGameContext]
inline constexpr std::uintptr_t kDllDestroyGameContext       = 0x752DA0; // void (IContext1*) [PE export DllDestroyGameContext]
inline constexpr std::uintptr_t kMessagesQueueMessage        = 0x0373E0; // void (int32_t sender, Serialization::MemoryIStream&) [static Messages::Manager::QueueMessage]
inline constexpr std::uintptr_t kGameProcessorUpdate         = 0x04AFD0; // void () [static Game::Processor::Update]
inline constexpr std::uintptr_t kAutoplaySetActive           = 0x042690; // void (bool bActive) [static Game::Autoplay::Manager::SetActive]
inline constexpr std::uintptr_t kAutoplaySetObserveAsPlayer  = 0x042720; // void (int32_t playerId) [static Game::Autoplay::Manager::SetObserveAsPlayer]
inline constexpr std::uintptr_t kAutoplaySetTurns            = 0x042740; // void (int32_t turns) [static Game::Autoplay::Manager::SetTurns]
inline constexpr std::uintptr_t kAutoplayUpdate              = 0x042780; // void () [static Game::Autoplay::Manager::Update]
inline constexpr std::uintptr_t kAutoplayEndTurn             = 0x0424F0; // void () [static Game::Autoplay::Manager::EndTurn]
inline constexpr std::uintptr_t kTypedVariantMapCtor         = 0x99E510; // Data::TypedVariantMap* (Data::TypedVariantMap*) [constructor]
inline constexpr std::uintptr_t kTypedVariantMapDtor         = 0x99E630; // void (Data::TypedVariantMap*) [destructor]
inline constexpr std::uintptr_t kTypedVariantMapRead         = 0x99E7B0; // Serialization::IStream& (Serialization::IStream&, Data::TypedVariantMap&) [Data::operator>>]
inline constexpr std::uintptr_t kTypedVariantMapSerialize    = 0x99FBB0; // void (const Data::TypedVariantMap*, Serialization::OStream&, int32_t opts)
inline constexpr std::uintptr_t kMemoryBufferGrowToFit       = 0x991BA0; // bool (Platform::MemoryBuffer*, std::size_t nSize) [1-arg overload]
inline constexpr std::uintptr_t kMemoryBufferGrowToFitAlign  = 0x991AE0; // bool (Platform::MemoryBuffer*, std::size_t nSize, std::size_t nAlign) [2-arg overload]

// --- Definitions Vectors ---
inline constexpr std::uintptr_t kDefsRoutes                  = 0x7D17A0; // DefsVector* ()
inline constexpr std::uintptr_t kDefsRoutesXp2               = 0x7D1800; // DefsVector* ()
inline constexpr std::uintptr_t kDefsTechnologies            = 0x7D1960; // DefsVector* () GetTechnologyDefinitions
inline constexpr std::uintptr_t kDefsCivics                  = 0x7D0620; // DefsVector* () GetCivicDefinitions
inline constexpr std::uintptr_t kDefsUnits                   = 0x7D1B40; // DefsVector* () GetUnitDefinitions
inline constexpr std::uintptr_t kDefsBuildings               = 0x7D04E0; // DefsVector* () GetBuildingDefinitions
inline constexpr std::uintptr_t kDefsDistricts               = 0x7D0920; // DefsVector* () GetDistrictDefinitions
inline constexpr std::uintptr_t kDefsImprovements            = 0x7D0F20; // DefsVector* () GetImprovementDefinitions
inline constexpr std::uintptr_t kDefsGovernments             = 0x7D0C20; // DefsVector* () GetGovernmentDefinitions
inline constexpr std::uintptr_t kDefsPolicies                = 0x7D1360; // DefsVector* () GetPolicyDefinitions
inline constexpr std::uintptr_t kDefsUnitPromotions          = 0x7D1BC0; // DefsVector* () GetUnitPromotionDefinitions
inline constexpr std::uintptr_t kDefsGreatPeopleIndiv        = 0x7D0DA0; // DefsVector* () GetGreatPersonIndividualDefinitions
inline constexpr std::uintptr_t kDefsResources               = 0x7D1700; // DefsVector* () GetResourceDefinitions
inline constexpr std::uintptr_t kDefsProjects                = 0x7D13E0; // DefsVector* () GetProjectDefinitions
inline constexpr std::uintptr_t kDefsBeliefs                 = 0x7D0440; // DefsVector* () GetBeliefDefinitions
inline constexpr std::uintptr_t kDefsReligions               = 0x7D0EE0; // DefsVector* () GetReligionDefinitions
inline constexpr std::uintptr_t kDefsGovernors               = 0x7D0CC0; // DefsVector* () GetGovernorDefinitions
inline constexpr std::uintptr_t kDefsGovernorPromotions      = 0x7D0540; // DefsVector* () GetGovernorPromotionDefinitions
inline constexpr std::uintptr_t kDefsCommemorations          = 0x7D0700; // DefsVector* () GetCommemorationDefinitions
inline constexpr std::uintptr_t kDefsResolutions             = 0x7D16C0; // DefsVector* () GetResolutionDefinitions
inline constexpr std::uintptr_t kDefsDiscussions             = 0x7D0900; // DefsVector* () GetDiscussionDefinitions
inline constexpr std::uintptr_t kDefsGovernmentSlots         = 0x7D0480; // DefsVector* () GetGovernmentSlotDefinitions
inline constexpr std::uintptr_t kDefsFeatures                = 0x7D0AE0; // DefsVector* () GetFeatureDefinitions
inline constexpr std::uintptr_t kDefsUnitOperations          = 0x7D1B60; // DefsVector* () GetUnitOperationDefinitions
inline constexpr std::uintptr_t kDefsUnitPromoClasses        = 0x7D1BA0; // DefsVector* () GetUnitPromotionClassDefinitions
inline constexpr std::uintptr_t kDefsGreatPersonClasses      = 0x7D0D80; // DefsVector* () GetGreatPersonClassDefinitions
inline constexpr std::uintptr_t kDefsYields                  = 0x7D1560; // DefsVector* () GetYieldDefinitions
inline constexpr std::uintptr_t kDefsGreatWorkObjects        = 0x7D0DE0; // DefsVector* () GetGreatWorkObjectDefinitions
inline constexpr std::uintptr_t kDefsMinorCivBonuses         = 0x7D10C0; // DefsVector* () GetMinorCivBonusDefinitions
inline constexpr std::uintptr_t kDefsVotingRestrict          = 0x7D1CC0; // DefsVector* ()
inline constexpr std::uintptr_t kDefsAlliances               = 0x7D0300; // DefsVector* () (5 XP2 Alliances)
inline constexpr std::uintptr_t kDefsGreatWorks              = 0x7D0DC0; // DefsVector* ()
inline constexpr std::uintptr_t kDefsGreatWorkSlotTypes      = 0x7D0E00; // DefsVector* ()
inline constexpr std::uintptr_t kDefsCivilizations           = 0x7D0680; // DefsVector* ()
inline constexpr std::uintptr_t kDefsLeaders                 = 0x7D1000; // DefsVector* ()
inline constexpr std::uintptr_t kDefsWMDs                    = 0x7D1CE0; // DefsVector* ()
inline constexpr std::uintptr_t kDefsContinents              = 0x7D0720; // DefsVector* ()
inline constexpr std::uintptr_t kDefsVictories               = 0x7D1CA0; // DefsVector* ()
inline constexpr std::uintptr_t kDefsEmergencyAlliances      = 0x7D0A00; // DefsVector* () GetEmergencyAllianceDefinitions
inline constexpr std::uintptr_t kDefsUnitCommands            = 0x7D1B20; // GameCore::Definitions::GetUnitCommandDefinitions
inline constexpr std::uintptr_t kDefsDiplomaticActions       = 0x7D07E0; // GameCore::Definitions::GetDiplomaticActionDefinitions
inline constexpr std::uintptr_t kDefsDealItems               = 0x7D0740; // GameCore::Definitions::GetDealItemDefinitions
inline constexpr std::uintptr_t kDefsQuests                  = 0x7D0D20; // GameCore::Definitions::GetQuestDefinitions
inline constexpr std::uintptr_t kDefsRandomEvents            = 0x7D1580; // GameCore::Definitions::GetRandomEventDefinitions
inline constexpr std::uintptr_t kDefsTerrains                = 0x7D19E0; // GameCore::Definitions::GetTerrainDefinitions
inline constexpr std::uintptr_t kDefsEras                    = 0x7D0A60; // GameCore::Definitions::GetEraDefinitions
inline constexpr std::uintptr_t kDefsCoastalLowlands         = 0x7D06E0; // GameCore::Definitions::GetCoastalLowlandDefinitions
inline constexpr std::uintptr_t kDefsDefeats                 = 0x7D0760; // GameCore::Definitions::GetDefeatDefinitions

// --- Vtables & Static Data / GUIDs ---
inline constexpr std::uintptr_t kGuidPlayerSubject           = 0xA9A628; // 16-byte GUID passed to Subject::GetInterface for Player::Instance*
inline constexpr std::uintptr_t kVtblFAutoVarCityPower       = 0x9CA228; // FAutoVariable<City::Power, City::Instance>::vftable (City::Power* = autoVar + 0x10)
inline constexpr std::uintptr_t kGlobalParamsPtr             = 0xB8AA70; // Game::GlobalParameters** (static pointer slot)
inline constexpr std::uintptr_t kVtblResTargetBase           = 0x9F6A00; // ResolutionPolicyTarget::vftable (index 0 of 16 0x178-stride 47-slot Resolution*Target vtables)
inline constexpr std::uintptr_t kVtblResPlayerTarget         = 0x9F78B0; // ResolutionPlayerTarget::vftable (index 10 = kVtblResTargetBase + 10 * 0x178)
inline constexpr std::uintptr_t kVtblExportsGame             = 0xA10F48; // GameCore::Exports::Game::vftable (IGame1, 41 slots)
inline constexpr std::uintptr_t kVtblMemoryIStream           = 0xABFFA0; // Serialization::MemoryIStream::vftable (IStream, 12 slots)

}  // namespace civ6_xp2_abi::rva
