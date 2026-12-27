// Copyright (c) 2026 The Dash Core developers
// Copyright (c) 2026 The GoByte Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chainparams.h>
#include <coinjoin/coinjoin-server.h>
#include <coinjoin/coinjoin.h>
#include <masternode/activemasternode.h>
#include <masternode/masternode-sync.h>
#include <script/standard.h>
#include <test/test_gobyte.h>
#include <util.h>

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {
// Gives the tests access to the steps of a session. Collaterals aren't checked in dsa messages.
class TestCoinJoinServer : public CCoinJoinServer
{
public:
    using CCoinJoinServer::AddEntry;
    using CCoinJoinServer::AddUserToExistingSession;
    using CCoinJoinServer::CreateFinalTransaction;
    using CCoinJoinServer::CreateNewSession;

    TestCoinJoinServer() { fUnitTest = true; }

    // A live session always has an id
    void EnterState(PoolState state)
    {
        LOCK(cs_coinjoin);
        nSessionID = 1;
        nState = state;
    }
    void SeedSessionCollateral(const CMutableTransaction& collateral)
    {
        LOCK(cs_coinjoin);
        m_session_collaterals.Add(collateral);
    }
    void SeedEntry(const CCoinJoinEntry& entry)
    {
        LOCK(cs_coinjoin);
        vecEntries.push_back(entry);
    }
};

// Runs the node as a synced masternode
struct ServerTestingSetup : public TestingSetup {
    TestCoinJoinServer server;
    const int denom{CCoinJoin::AmountToDenomination(CCoinJoin::GetSmallestDenomination())};

    ServerTestingSetup() : TestingSetup(CBaseChainParams::REGTEST)
    {
        fMasternodeMode = true;
        while (!masternodeSync.IsSynced()) {
            masternodeSync.SwitchToNextAsset(*connman);
        }
        LOCK(activeMasternodeInfoCs);
        activeMasternodeInfo.blsKeyOperator = std::unique_ptr<CBLSSecretKey>(new CBLSSecretKey());
        activeMasternodeInfo.blsKeyOperator->MakeNewKey();
    }

    ~ServerTestingSetup()
    {
        {
            LOCK(activeMasternodeInfoCs);
            activeMasternodeInfo.blsKeyOperator.reset();
        }
        masternodeSync.Reset(true /* fForce */, false /* fNotifyReset */);
        fMasternodeMode = false;
    }

    static CScript P2PKHScript(uint8_t tag)
    {
        return GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, tag))));
    }

    static CMutableTransaction MakeCollateral(uint8_t tag)
    {
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(uint256S("01"), tag));
        tx.vout.emplace_back(COIN / 10, P2PKHScript(tag));
        return tx;
    }

    // Every tag has its own input
    static CCoinJoinEntry MakeEntry(const CMutableTransaction& collateral, uint8_t tag)
    {
        const std::vector<CTxDSIn> inputs{CTxDSIn(CTxIn(COutPoint(uint256S("aa"), tag)), P2PKHScript(tag), 0 /* nRounds */)};
        const std::vector<CTxOut> outputs{CTxOut(CCoinJoin::GetSmallestDenomination(), P2PKHScript(tag))};
        return CCoinJoinEntry(inputs, outputs, CTransaction(collateral));
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(coinjoin_server_tests)

BOOST_FIXTURE_TEST_CASE(server_rejects_collateral_that_is_already_in_the_session, ServerTestingSetup)
{
    PoolMessage msg{MSG_NOERR};
    const CMutableTransaction collateral{MakeCollateral(1)};
    BOOST_REQUIRE(server.CreateNewSession(CCoinJoinAccept(denom, collateral), msg, *connman));

    // The same message again, and another transaction that spends the same input
    BOOST_CHECK(!server.AddUserToExistingSession(CCoinJoinAccept(denom, collateral), msg));
    BOOST_CHECK_EQUAL(msg, ERR_ALREADY_HAVE);
    CMutableTransaction same_input{collateral};
    same_input.vout[0].nValue -= 1;
    BOOST_REQUIRE(same_input.GetHash() != collateral.GetHash());
    msg = MSG_NOERR;
    BOOST_CHECK(!server.AddUserToExistingSession(CCoinJoinAccept(denom, same_input), msg));
    BOOST_CHECK_EQUAL(msg, ERR_ALREADY_HAVE);

    BOOST_CHECK(server.AddUserToExistingSession(CCoinJoinAccept(denom, MakeCollateral(2)), msg));
}

BOOST_FIXTURE_TEST_CASE(server_addentry_binds_entries_to_accepted_collaterals, ServerTestingSetup)
{
    const CMutableTransaction collateral_a{MakeCollateral(1)};
    const CMutableTransaction collateral_b{MakeCollateral(2)};
    const CMutableTransaction collateral_unadmitted{MakeCollateral(3)};

    server.SeedSessionCollateral(collateral_a);
    server.SeedSessionCollateral(collateral_b);
    server.EnterState(POOL_STATE_ACCEPTING_ENTRIES);

    // A collateral that never went through dsa acceptance cannot submit an entry, even
    // though the session still has free slots.
    PoolMessage msg{MSG_NOERR};
    BOOST_CHECK(!server.AddEntry(*connman, MakeEntry(collateral_unadmitted, 0x10), msg));
    BOOST_CHECK_EQUAL(msg, ERR_SESSION);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 0);

    // An accepted collateral covers exactly one entry: a second entry reusing the
    // collateral of an existing entry is rejected.
    server.SeedEntry(MakeEntry(collateral_a, 0x11));
    msg = MSG_NOERR;
    BOOST_CHECK(!server.AddEntry(*connman, MakeEntry(collateral_a, 0x12), msg));
    BOOST_CHECK_EQUAL(msg, ERR_ALREADY_HAVE);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);

    // An accepted, unused collateral passes both checks and proceeds to collateral
    // validation (which fails here because the fake collateral has no UTXO backing).
    msg = MSG_NOERR;
    BOOST_CHECK(!server.AddEntry(*connman, MakeEntry(collateral_b, 0x13), msg));
    BOOST_CHECK_EQUAL(msg, ERR_INVALID_COLLATERAL);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);
}

BOOST_FIXTURE_TEST_CASE(server_addentry_rejects_entries_once_the_session_finalized, ServerTestingSetup)
{
    const CMutableTransaction collateral{MakeCollateral(1)};
    server.SeedSessionCollateral(collateral);

    // The scheduler thread can finalize a timed-out session while a straggler's entry is still
    // being validated. Its collateral is still committed and it still has no entry, so the
    // membership and duplicate checks alone would let it in - after the final transaction was
    // already built without it, leaving inputs nobody can sign.
    server.EnterState(POOL_STATE_SIGNING);

    PoolMessage msg{MSG_NOERR};
    BOOST_CHECK(!server.AddEntry(*connman, MakeEntry(collateral, 1), msg));
    BOOST_CHECK_EQUAL(msg, ERR_SESSION);
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 0);
}

BOOST_FIXTURE_TEST_CASE(server_finalization_rechecks_the_live_session, ServerTestingSetup)
{
    // One entry is not enough, whatever the caller saw before
    BOOST_REQUIRE_EQUAL(CCoinJoin::GetMinPoolParticipants(), 2);
    server.SeedSessionCollateral(MakeCollateral(1));
    server.SeedSessionCollateral(MakeCollateral(2));
    server.SeedEntry(MakeEntry(MakeCollateral(1), 1));
    server.EnterState(POOL_STATE_ACCEPTING_ENTRIES);
    server.CreateFinalTransaction(*connman, 1 /* session_id */, true /* charge_fees */);
    BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_ACCEPTING_ENTRIES});
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 1);

    // Enough entries, but the caller decided about another session
    server.SeedEntry(MakeEntry(MakeCollateral(2), 2));
    server.CreateFinalTransaction(*connman, 2 /* session_id */, false /* charge_fees */);
    BOOST_CHECK_EQUAL(server.GetState(), int{POOL_STATE_ACCEPTING_ENTRIES});
    BOOST_CHECK_EQUAL(server.GetEntriesCount(), 2);
}

BOOST_FIXTURE_TEST_CASE(server_timeout_resets_only_sessions_that_cannot_advance, ServerTestingSetup)
{
    // The final collateral, entry or signature can arrive after the scheduler's own CheckPool()
    // snapshot. A timed-out session that can still advance must be left for the next tick
    // instead of being discarded, and one that cannot must still be reset.
    const size_t min{static_cast<size_t>(CCoinJoin::GetMinPoolParticipants())};
    struct Case {
        std::string name;
        CoinJoinSessionProgress session; // state, timed_out, queue_ready, entries, signatures_complete
        bool reset;
    };
    const std::vector<Case> cases{
        {"not timed out", {POOL_STATE_SIGNING, false, false, min, false}, false},
        {"ready queue", {POOL_STATE_QUEUE, true, true, 0, false}, false},
        {"queue not ready", {POOL_STATE_QUEUE, true, false, 0, false}, true},
        {"enough entries", {POOL_STATE_ACCEPTING_ENTRIES, true, true, min, false}, false},
        {"too few entries", {POOL_STATE_ACCEPTING_ENTRIES, true, true, min - 1, false}, true},
        {"every input signed", {POOL_STATE_SIGNING, true, true, min, true}, false},
        {"a signature missing", {POOL_STATE_SIGNING, true, true, min, false}, true},
    };
    for (const auto& c : cases) {
        BOOST_TEST_CONTEXT(c.name)
        {
            BOOST_CHECK_EQUAL(ShouldResetTimedOutSession(c.session), c.reset);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
