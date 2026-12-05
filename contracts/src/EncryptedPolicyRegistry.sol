// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// @title EncryptedPolicyRegistry
/// @notice Stores salted/HMAC ciphertext commitments and auditable lifecycle state.
/// @dev The salt/HMAC key and all DEK material remain off-chain. This contract
///      records a commitment, not ciphertext, plaintext, or a key.
contract EncryptedPolicyRegistry {
    enum State {
        NONE,
        ACTIVE,
        MIGRATED,
        SHEDDED
    }

    struct PolicyRecord {
        bytes32 ciphertextCommitment;
        bytes32 wrappedDekHash;
        uint64 expiresAt;
        uint16 retentionClass;
        uint8 kemSuite;
        bool legalHold;
        State state;
    }

    error AlreadyRegistered();
    error InvalidPolicyId();
    error NotFound();
    error NotAdmin();
    error NotExpired();
    error LegalHold();
    error InvalidState();

    address public immutable admin;
    mapping(bytes32 => PolicyRecord) private records;

    event Registered(
        bytes32 indexed policyId, bytes32 ciphertextCommitment, uint64 expiresAt, uint16 retentionClass, uint8 kemSuite
    );
    event Migrated(bytes32 indexed policyId, bytes32 wrappedDekHash, uint8 kemSuite);
    event LegalHoldUpdated(bytes32 indexed policyId, bool enabled);
    event Shredded(bytes32 indexed policyId, uint64 at, bytes32 ciphertextCommitment);

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    /// @param ciphertextCommitment HMAC-SHA256(salt, ciphertext), computed off-chain.
    function register(
        bytes32 policyId,
        bytes32 ciphertextCommitment,
        uint64 expiresAt,
        uint16 retentionClass,
        uint8 kemSuite,
        bool legalHold
    ) external onlyAdmin {
        if (policyId == bytes32(0)) revert InvalidPolicyId();
        if (records[policyId].state != State.NONE) revert AlreadyRegistered();
        records[policyId] = PolicyRecord({
            ciphertextCommitment: ciphertextCommitment,
            wrappedDekHash: bytes32(0),
            expiresAt: expiresAt,
            retentionClass: retentionClass,
            kemSuite: kemSuite,
            legalHold: legalHold,
            state: State.ACTIVE
        });
        emit Registered(policyId, ciphertextCommitment, expiresAt, retentionClass, kemSuite);
    }

    /// @notice Record a completed DEK re-wrapping operation.
    function recordMigration(bytes32 policyId, bytes32 wrappedDekHash, uint8 kemSuite) external onlyAdmin {
        PolicyRecord storage record = records[policyId];
        if (record.state == State.NONE) revert NotFound();
        if (record.state == State.SHEDDED) revert InvalidState();
        record.wrappedDekHash = wrappedDekHash;
        record.kemSuite = kemSuite;
        record.state = State.MIGRATED;
        emit Migrated(policyId, wrappedDekHash, kemSuite);
    }

    function setLegalHold(bytes32 policyId, bool enabled) external onlyAdmin {
        PolicyRecord storage record = records[policyId];
        if (record.state == State.NONE) revert NotFound();
        if (record.state == State.SHEDDED) revert InvalidState();
        record.legalHold = enabled;
        emit LegalHoldUpdated(policyId, enabled);
    }

    /// @notice Remove the on-chain wrapped-DEK commitment after policy expiry.
    /// @dev This is an auditable state transition, not a mathematical proof that
    ///      every off-chain DEK copy has been destroyed.
    function shredPolicy(bytes32 policyId) external onlyAdmin {
        PolicyRecord storage record = records[policyId];
        if (record.state == State.NONE) revert NotFound();
        if (record.state == State.SHEDDED) revert InvalidState();
        if (block.timestamp < record.expiresAt) revert NotExpired();
        if (record.legalHold) revert LegalHold();
        record.wrappedDekHash = bytes32(0);
        record.state = State.SHEDDED;
        emit Shredded(policyId, uint64(block.timestamp), record.ciphertextCommitment);
    }

    function stateOf(bytes32 policyId) external view returns (State) {
        return records[policyId].state;
    }

    function verifyCiphertext(bytes32 policyId, bytes32 ciphertextCommitment) external view returns (bool) {
        return records[policyId].state != State.NONE && records[policyId].ciphertextCommitment == ciphertextCommitment;
    }

    function wrappedDekHashOf(bytes32 policyId) external view returns (bytes32) {
        return records[policyId].wrappedDekHash;
    }

    function getRecord(bytes32 policyId) external view returns (PolicyRecord memory) {
        return records[policyId];
    }
}

