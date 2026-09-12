// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title AppRegistry — which workload code a measured device may run
///
/// The boot-hash allowlist on AndroidKeyAttestationVerifier answers "is this the
/// OS image we agreed on". This answers the next question: "is this the workload
/// we agreed on". Together they are the two halves of the trust split — the
/// platform is measured once by hardware at boot, the workload is measured at
/// every use by a supervisor that lives inside that measured platform.
///
/// Deliberately tiny. A light client on the phone (Helios) verifies Ethereum
/// consensus on-device and reads this state directly, so the phone never has to
/// believe a server — or us — about what it is allowed to run. Keeping the layout
/// to one mapping plus one counter keeps that read cheap.
contract AppRegistry {
    /// SHA-256 over an app's code artifacts (base.apk plus every split, keyed by
    /// basename and sorted, so a reinstall into a fresh randomized /data path does
    /// not change identity). Exactly the value a supervisor computes before signing.
    mapping(bytes32 => bool) public allowedAppHash;

    /// sha256 of the policy module the device must run. The supervisor refuses to run
    /// any other module, so this is the group changing the rules without a reflash.
    bytes32 public moduleId;

    /// Monotonic. Bumps on EVERY mutation, so a device can refuse an older
    /// snapshot outright rather than having to diff contents. Without this an
    /// attacker who can replay a stale-but-validly-signed view of the allowlist
    /// could resurrect a revoked build.
    uint64 public epoch;

    address public owner;

    error NotOwner();
    error AlreadySet();
    error NotSet();

    event AppHashAllowed(bytes32 indexed appHash, uint64 epoch);
    event AppHashRemoved(bytes32 indexed appHash, uint64 epoch);
    event ModuleSet(bytes32 indexed moduleId, uint64 epoch);
    event OwnerSet(address indexed owner);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor() {
        owner = msg.sender;
        emit OwnerSet(msg.sender);
    }

    function addAllowedAppHash(bytes32 appHash) external onlyOwner {
        if (allowedAppHash[appHash]) revert AlreadySet();
        allowedAppHash[appHash] = true;
        emit AppHashAllowed(appHash, ++epoch);
    }

    function removeAllowedAppHash(bytes32 appHash) external onlyOwner {
        if (!allowedAppHash[appHash]) revert NotSet();
        allowedAppHash[appHash] = false;
        emit AppHashRemoved(appHash, ++epoch);
    }

    function setModule(bytes32 id) external onlyOwner {
        moduleId = id;
        emit ModuleSet(id, ++epoch);
    }

    function setOwner(address newOwner) external onlyOwner {
        owner = newOwner;
        emit OwnerSet(newOwner);
    }

    /// Convenience for a verifier or an operator console: the pair a device
    /// signature must be checked against.
    /// One call for everything a device needs to decide: may this app run, under which
    /// policy module, at which epoch. One round trip keeps the on-device read cheap.
    function policy(bytes32 appHash)
        external view returns (bool allowed, bytes32 module, uint64 atEpoch)
    {
        return (allowedAppHash[appHash], moduleId, epoch);
    }
}
