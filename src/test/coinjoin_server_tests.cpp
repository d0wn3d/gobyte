// Copyright (c) 2026 The Dash Core developers
// Copyright (c) 2026 The GoByte Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls/bls.h>
#include <chainparams.h>
#include <coinjoin/coinjoin-server.h>
#include <coinjoin/coinjoin.h>
#include <coins.h>
#include <keystore.h>
#include <masternode/activemasternode.h>
#include <masternode/masternode-sync.h>
#include <net.h>
#include <script/sign.h>
#include <script/standard.h>
#include <test/test_gobyte.h>
#include <txmempool.h>
#include <util.h>
#include <utiltime.h>
#include <validation.h>
#include <version.h>

#include <univalue.h>

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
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

    // What the scheduler does once per second
    void RunScheduledChecks(CConnman& connman)
    {
        CheckForCompleteQueue(connman);
        CheckPool(connman);
        CheckTimeout(connman);
    }
    CMutableTransaction GetFinalTransaction() const
    {
        LOCK(cs_coinjoin);
        return finalMutableTransaction;
    }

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

// Participants with real coins and connected peers
struct MixingTestingSetup : public ServerTestingSetup {
    struct Participant {
        CNode* peer;
        CMutableTransaction collateral;
        CTxIn input;
        CTxOut output;
    };

    CBasicKeyStore keystore;
    std::vector<CNode*> peers;
    uint32_t coins{0};
    int64_t now{GetTime()};

    MixingTestingSetup()
    {
        SetMockTime(now);
        for (uint32_t i = 0; i < 3; ++i) {
            in_addr ip;
            ip.s_addr = htonl(0x0a000001 + i);
            peers.push_back(new CNode(i, NODE_NETWORK, 0, INVALID_SOCKET, CAddress(CService(ip, 12455), NODE_NONE), 0, 0, CAddress(), "", true /* fInboundIn */));
            peers.back()->nVersion = PROTOCOL_VERSION;
            peers.back()->SetSendVersion(PROTOCOL_VERSION);
            peers.back()->fSuccessfullyConnected = true;
            CConnmanTest::AddNode(*peers.back());
        }
    }

    ~MixingTestingSetup()
    {
        CConnmanTest::ClearNodes();
        mempool.clear();
        SetMockTime(0);
    }

    void AdvanceTime(int64_t seconds)
    {
        now += seconds;
        SetMockTime(now);
    }

    CScript NewScript()
    {
        CKey key;
        key.MakeNewKey(true);
        BOOST_REQUIRE(keystore.AddKey(key));
        return GetScriptForDestination(key.GetPubKey().GetID());
    }

    CTxIn NewCoin(CAmount amount, const CScript& script)
    {
        const COutPoint outpoint(uint256S("c01"), coins++);
        LOCK(cs_main);
        pcoinsTip->AddCoin(outpoint, Coin(CTxOut(amount, script), 0 /* nHeight */, false /* fCoinBase */), false /* potential_overwrite */);
        return CTxIn(outpoint);
    }

    Participant NewParticipant(size_t index)
    {
        Participant p;
        p.peer = peers[index];
        const CAmount amount{COIN};
        const CScript script{NewScript()};
        p.collateral.vin.push_back(NewCoin(amount, script));
        p.collateral.vout.emplace_back(amount - CCoinJoin::GetCollateralAmount(), NewScript());
        BOOST_REQUIRE(SignSignature(keystore, script, p.collateral, 0, amount, SIGHASH_ALL));
        p.input = NewCoin(CCoinJoin::GetSmallestDenomination(), NewScript());
        p.output = CTxOut(CCoinJoin::GetSmallestDenomination(), NewScript());
        return p;
    }

    template <typename T>
    void Send(const Participant& p, const std::string& command, const T& payload)
    {
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << payload;
        server.ProcessMessage(p.peer, command, stream, *connman, true /* enable_bip61 */);
    }

    void SendEntry(const Participant& p)
    {
        Send(p, NetMsgType::DSVIN, CCoinJoinEntry({CTxDSIn(p.input, CScript(), 0 /* nRounds */)}, {p.output}, CTransaction(p.collateral)));
    }

    // Does nothing if the final transaction was made without this participant
    void SendSignature(const Participant& p, CMutableTransaction tx)
    {
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            if (tx.vin[i].prevout != p.input.prevout) continue;
            const CScript script{WITH_LOCK(cs_main, return pcoinsTip->AccessCoin(p.input.prevout).out.scriptPubKey)};
            BOOST_REQUIRE(SignSignature(keystore, script, tx, i, CCoinJoin::GetSmallestDenomination(), SIGHASH_ALL | SIGHASH_ANYONECANPAY));
            Send(p, NetMsgType::DSSIGNFINALTX, std::vector<CTxIn>{tx.vin[i]});
        }
    }

    bool WaitForState(PoolState state) const
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        while (server.GetState() != state) {
            if (std::chrono::steady_clock::now() > deadline) return false;
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
        return true;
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

// The message thread and the scheduler work on the same session. Run this with ThreadSanitizer to find data that
// they share without a lock. Only this thread moves the time, so the result of each round doesn't depend on luck.
BOOST_FIXTURE_TEST_CASE(server_shares_a_session_between_threads, MixingTestingSetup)
{
    BOOST_REQUIRE_EQUAL(CCoinJoin::GetMinPoolParticipants(), 2);

    std::atomic<bool> stop{false};
    std::thread scheduler_thread([&] {
        while (!stop) {
            server.RunScheduledChecks(*connman);
            std::this_thread::yield();
        }
    });
    std::thread rpc_thread([&] {
        while (!stop) {
            UniValue info(UniValue::VOBJ);
            server.GetJsonInfo(info);
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }
    });

    enum Round { COMPLETE, LATE_ENTRY, MISSING_ENTRY, MISSING_SIGNATURE, ROUND_TYPES };
    // Returns an empty string if the round went as expected
    const auto run_round = [&](Round round) -> std::string {
        std::vector<Participant> participants;
        for (size_t i = 0; i < (round == LATE_ENTRY ? 3 : 2); ++i) {
            participants.push_back(NewParticipant(i));
        }

        PoolMessage msg{MSG_NOERR};
        if (!server.CreateNewSession(CCoinJoinAccept(denom, participants[0].collateral), msg, *connman)) return "no session";
        for (size_t i = 1; i < participants.size(); ++i) {
            if (!server.AddUserToExistingSession(CCoinJoinAccept(denom, participants[i].collateral), msg)) return "participant rejected";
        }
        // The queue has enough participants, so its timeout starts the session
        AdvanceTime(COINJOIN_QUEUE_TIMEOUT);
        if (!WaitForState(POOL_STATE_ACCEPTING_ENTRIES)) return "queue didn't complete";

        SendEntry(participants[0]);
        if (round == MISSING_ENTRY) {
            AdvanceTime(COINJOIN_QUEUE_TIMEOUT);
            return WaitForState(POOL_STATE_IDLE) ? "" : "no reset without an entry";
        }
        SendEntry(participants[1]);
        if (round == LATE_ENTRY) {
            // Two entries are enough, so the session goes on with or without the third one
            AdvanceTime(COINJOIN_QUEUE_TIMEOUT);
            SendEntry(participants[2]);
        }
        if (!WaitForState(POOL_STATE_SIGNING)) return "no final transaction";

        const CMutableTransaction tx{server.GetFinalTransaction()};
        SendSignature(participants[0], tx);
        if (round == MISSING_SIGNATURE) {
            AdvanceTime(COINJOIN_SIGNING_TIMEOUT);
            if (!WaitForState(POOL_STATE_IDLE)) return "no reset without a signature";
            return mempool.isSpent(participants[1].input.prevout) ? "incomplete transaction accepted" : "";
        }
        for (size_t i = 1; i < participants.size(); ++i) {
            SendSignature(participants[i], tx);
        }
        if (!WaitForState(POOL_STATE_IDLE)) return "session didn't finish";
        return mempool.isSpent(participants[0].input.prevout) && mempool.isSpent(participants[1].input.prevout) ? "" : "no mixing transaction";
    };

    std::string error;
    for (int i = 0; i < 40 && error.empty(); ++i) {
        error = run_round(Round(i % ROUND_TYPES));
        if (!error.empty()) error += " in round " + std::to_string(i);
    }

    stop = true;
    scheduler_thread.join();
    rpc_thread.join();
    BOOST_CHECK_EQUAL(error, "");
}

BOOST_AUTO_TEST_SUITE_END()
