// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import "../src/EncryptedPolicyRegistry.sol";

interface Vm {
    function warp(uint256 timestamp) external;

    function expectRevert(bytes4 revertData) external;
}

contract EncryptedPolicyRegistryTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    EncryptedPolicyRegistry private registry;

    function setUp() public {
        registry = new EncryptedPolicyRegistry();
    }

    function testRegisterAndMigration() public {
        bytes32 policyId = keccak256("synthetic-policy-1");
        bytes32 commitment = keccak256("salted-hmac-commitment");
        registry.register(policyId, commitment, 100, 10, 1, false);
        _assert(uint8(registry.stateOf(policyId)) == uint8(EncryptedPolicyRegistry.State.ACTIVE));
        registry.recordMigration(policyId, keccak256("wrapped-dek"), 2);
        _assert(uint8(registry.stateOf(policyId)) == uint8(EncryptedPolicyRegistry.State.MIGRATED));
        _assert(registry.verifyCiphertext(policyId, commitment));
    }

    function testShredRequiresExpiryAndClearsWrappedCommitment() public {
        bytes32 policyId = keccak256("synthetic-policy-2");
        registry.register(policyId, keccak256("ciphertext"), 100, 30, 1, false);
        registry.recordMigration(policyId, keccak256("wrapped-dek"), 1);
        vm.expectRevert(EncryptedPolicyRegistry.NotExpired.selector);
        registry.shredPolicy(policyId);

        vm.warp(101);
        registry.shredPolicy(policyId);
        _assert(uint8(registry.stateOf(policyId)) == uint8(EncryptedPolicyRegistry.State.SHEDDED));
        _assert(registry.wrappedDekHashOf(policyId) == bytes32(0));
    }

    function testLegalHoldBlocksShredding() public {
        bytes32 policyId = keccak256("synthetic-policy-3");
        registry.register(policyId, keccak256("ciphertext"), 1, 5, 0, true);
        vm.expectRevert(EncryptedPolicyRegistry.LegalHold.selector);
        registry.shredPolicy(policyId);
    }

    function testUnknownAndDuplicatePoliciesAreRejected() public {
        bytes32 policyId = keccak256("synthetic-policy-4");
        vm.expectRevert(EncryptedPolicyRegistry.NotFound.selector);
        registry.recordMigration(policyId, keccak256("wrapped-dek"), 1);
        registry.register(policyId, keccak256("ciphertext"), 1, 5, 0, false);
        vm.expectRevert(EncryptedPolicyRegistry.AlreadyRegistered.selector);
        registry.register(policyId, keccak256("ciphertext"), 1, 5, 0, false);
    }

    function _assert(bool condition) private pure {
        require(condition, "assertion failed");
    }
}

