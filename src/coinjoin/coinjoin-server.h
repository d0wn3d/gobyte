// Copyright (c) 2014-2021 The Dash Core developers
// Copyright (c) 2026-2026 The GoByte Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COINJOIN_COINJOIN_SERVER_H
#define BITCOIN_COINJOIN_COINJOIN_SERVER_H

#include <coinjoin/coinjoin.h>
#include <net.h>

#include <set>

class CCoinJoinServer;
class UniValue;

// The main object for accessing mixing
extern CCoinJoinServer coinJoinServer;

/** What the server's timeout check reads from a mixing session to decide whether to reset it */
struct CoinJoinSessionProgress {
    PoolState state;
    bool timed_out;
    //! The queue has enough collaterals to start accepting entries
    bool queue_ready;
    size_t entries;
    bool signatures_complete;
};

/**
 * Should a session be reset for timing out? Not while it can still make the transition that
 * CheckForCompleteQueue() or CheckPool() would make for it: start accepting entries, finalize, or commit.
 */
bool ShouldResetTimedOutSession(const CoinJoinSessionProgress& session);

/** Used to keep track of current status of mixing pool
 */
class CCoinJoinServer : public CCoinJoinBaseSession, public CCoinJoinBaseManager
{
protected:
    // Session state and entry admission live in the protected section so unit tests can seed
    // and drive them through a test subclass.

    /// The collateral transactions of every peer admitted to the current session.
    ///
    /// Mixing uses collateral transactions to trust parties entering the pool to behave
    /// honestly. If they don't it takes their money.
    ///
    /// Session collaterals are only ever test-accepted, never added to the mempool, so nothing
    /// pins their identity: the same UTXO can be re-signed into arbitrarily many distinct txids.
    /// Matching on input prevouts is what makes a resent or replayed dsa recognisable as the
    /// same participant.
    class SessionCollaterals
    {
    public:
        void Add(const CMutableTransaction& txCollateral)
        {
            m_txs.push_back(MakeTransactionRef(txCollateral));
            for (const auto& txin : txCollateral.vin) {
                m_prevouts.insert(txin.prevout);
            }
        }
        void Clear()
        {
            m_txs.clear();
            m_prevouts.clear();
        }
        //! The first input of txCollateral that an already admitted collateral also spends, or nullptr.
        const COutPoint* FindCommittedPrevout(const CMutableTransaction& txCollateral) const
        {
            for (const auto& txin : txCollateral.vin) {
                const auto it = m_prevouts.find(txin.prevout);
                if (it != m_prevouts.end()) return &*it;
            }
            return nullptr;
        }
        const std::vector<CTransactionRef>& txs() const { return m_txs; }
        size_t size() const { return m_txs.size(); }
        bool empty() const { return m_txs.empty(); }

    private:
        std::vector<CTransactionRef> m_txs;
        // Not a hash set: this class has a global instance, and SaltedOutpointHasher needs random
        // numbers, which aren't ready that early.
        std::set<COutPoint> m_prevouts;
    };
    SessionCollaterals m_session_collaterals GUARDED_BY(cs_coinjoin);

    /// Add a clients entry to the pool
    bool AddEntry(CConnman& connman, const CCoinJoinEntry& entry, PoolMessage& nMessageIDRet);

    /// Check for process
    void CheckPool(CConnman& connman);
    /// Build and relay the final transaction if the live session is still eligible, charging one
    /// missing participant first if charge_fees is set
    void CreateFinalTransaction(CConnman& connman, int session_id, bool charge_fees);

    bool CreateNewSession(const CCoinJoinAccept& dsa, PoolMessage& nMessageIDRet, CConnman& connman);
    bool AddUserToExistingSession(const CCoinJoinAccept& dsa, PoolMessage& nMessageIDRet);

    bool fUnitTest;

private:
    /// Serializes CheckPool() against itself and against CheckTimeout(). CheckPool() runs both on
    /// the scheduler thread and on the message-handling thread, and its finalize and commit steps
    /// have to be single-shot: relaying DSFINALTX twice makes every client sign twice, and the
    /// duplicate signatures then abort the session for all of them. CheckTimeout() uses the same
    /// guard so it cannot reset a session during finalization or commit. Always acquired with
    /// TRY_LOCK, so a contended caller skips the round rather than blocking the message thread.
    CCriticalSection cs_check_pool;

    /// Add signature to a txin
    bool AddScriptSig(const CTxIn& txin) EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    /// Collaterals chosen to be charged whose consumption has not finished yet. They are chosen
    /// under cs_coinjoin, but ConsumeCollateral() takes cs_main and runs after cs_coinjoin is
    /// released, by which time the session may have been reset. Until then admission refuses any
    /// collateral that spends one of their inputs, so a charged participant cannot be readmitted
    /// into the next session with a collateral that is about to be spent. Survives SetNull().
    std::vector<CTransactionRef> m_collaterals_being_charged GUARDED_BY(cs_coinjoin);
    /// Does txCollateral spend an input of a collateral that is being charged?
    bool SpendsCollateralBeingCharged(const CMutableTransaction& txCollateral) const EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    /// Choose one bad actor whose collateral should be consumed, if any, and reserve it. The
    /// result must be passed to ConsumeReservedCollateral().
    CTransactionRef SelectCollateralToCharge() EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);
    /// Rarely charge fees to pay miners
    void ChargeRandomFees(CConnman& connman, const std::vector<CTransactionRef>& collaterals) const;
    /// Consume collateral in cases when peer misbehaved. Takes cs_main, which this class never
    /// takes under cs_coinjoin.
    void ConsumeCollateral(CConnman& connman, const CTransactionRef& txref) const;
    /// Consume a collateral reserved in m_collaterals_being_charged, then release the reservation
    void ConsumeReservedCollateral(CConnman& connman, const CTransactionRef& txref);
    /// Consume collateral, but only while session_id is still the live session holding it
    void ConsumeCollateralIfCurrentSession(CConnman& connman, int session_id, const CTransactionRef& txref);

    /// Is session_id still the session we are accepting entries for?
    bool IsCurrentSession(int session_id) const EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    //! One consistent view of the session, for decisions that read several pieces of its state.
    //! Sampling them one at a time lets the message-handling thread commit an entry in between,
    //! producing a mix of old and new values that describes no state the session was ever in.
    struct PoolSnapshot {
        int session_id;
        PoolState state;
        size_t entries;
        size_t collaterals;
        bool signatures_complete;
    };
    PoolSnapshot GetPoolSnapshot() const;
    /// Is txref one of the collaterals accepted into the current session?
    bool HasSessionCollateral(const CTransactionRef& txref) const EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    void CommitFinalTransaction(CConnman& connman, int session_id);
    /// Reset the pool, but only while session_id is still the signing session being completed
    void ResetSigningSessionIfCurrent(int session_id);

    /// Is this nDenom and txCollateral acceptable?
    bool IsAcceptableDSA(const CCoinJoinAccept& dsa, PoolMessage& nMessageIDRet);
    /// Do we have enough users to take entries?
    bool IsSessionReady() const EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    /// Check that all inputs are signed. (Are all inputs signed?)
    bool IsSignaturesComplete() const EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);
    /// Check to make sure a given input matches an input in the pool and its scriptSig is valid
    bool IsInputScriptSigValid(const CTxIn& txin) const EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    // Set the 'state' value, with some logging and capturing when the state changed.
    // Requires cs_coinjoin so that a transition and the session data it describes are always
    // observed together: code that revalidates nState under the lock must not have it changed
    // out from under it by a concurrent transition.
    void SetState(PoolState nStateNew) EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    /// Relay mixing Messages
    void RelayFinalTransaction(const CTransaction& txFinal, CConnman& connman) EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);
    void PushStatus(CNode* pnode, PoolStatusUpdate nStatusUpdate, PoolMessage nMessageID, CConnman& connman);
    void RelayStatus(PoolStatusUpdate nStatusUpdate, CConnman& connman, PoolMessage nMessageID = MSG_NOERR) EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);
    /// Tell the given participants of session_id how it ended. Side-effect free: the participant
    /// list is captured by the caller, so a reset or replacement session cannot be notified.
    void RelayCompletedTransaction(int session_id, const std::vector<CService>& participants, PoolMessage nMessageID, CConnman& connman);
    /// Addresses of the participants that submitted an entry to the current session
    std::vector<CService> GetParticipantAddrs() const EXCLUSIVE_LOCKS_REQUIRED(cs_coinjoin);

    void SetNull();

public:
    CCoinJoinServer() :
        fUnitTest(false) {}

    void ProcessMessage(CNode* pfrom, const std::string& strCommand, CDataStream& vRecv, CConnman& connman, bool enable_bip61);

    bool HasTimedOut() const;
    void CheckTimeout(CConnman& connman);
    void CheckForCompleteQueue(CConnman& connman);

    void DoMaintenance(CConnman& connman);

    void GetJsonInfo(UniValue& obj) const;
};

#endif // BITCOIN_COINJOIN_COINJOIN_SERVER_H
