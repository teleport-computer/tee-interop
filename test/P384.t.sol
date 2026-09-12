// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test} from "forge-std/Test.sol";
import {P384} from "../contracts/lib/P384.sol";

/// @dev Sanity tests for the ported P-384 verifier. Vector lifted from
/// LogvinovLeon/estid-sig's `test_verify`, which the original author had
/// validated against the Estonian e-ID PKI.
contract P384Test is Test {
    // Public key (from estid-sig test_verify).
    uint256 constant PUB_XHI = 0xc84a6e6ec1e7f30f5c812eeba420f769;
    uint256 constant PUB_XLO =
        0xb78d377301367565d6c4579d1bd222dbf64ea76464731482fd32a61ebde26432;
    uint256 constant PUB_YHI = 0xd0d9d4f899b00456516b647c5e9b7ed;
    uint256 constant PUB_YLO =
        0x02c538d7878e63e8da0603396b4cbd9494d42f691141f9e2e5927cf88aac0c63;

    uint256 constant M =
        0x413140d54372f9baf481d4c54e2d5c7bcf28fd6087000280e07976121dd54af2;
    uint256 constant RHI = 0xeeb9131427fd0f0b7195733c60dd8a99;
    uint256 constant RLO =
        0x822e6250b731e570244afe1053226cc83bcfb2a4280b6f2a81f2a723f62a457e;
    uint256 constant SHI = 0xee281a7e5d0ea6a14e00c1759f79fddb;
    uint256 constant SLO =
        0xd91f3994cae97f886b1f2615c6a51839f13e1b21becd3d21accaccaceed2725f;

    function test_VerifiesKnownGoodSignature() public view {
        bool ok = P384.verify(PUB_XHI, PUB_XLO, PUB_YHI, PUB_YLO, M, RHI, RLO, SHI, SLO);
        assertTrue(ok, "known-good P-384 signature must verify");
    }

    function test_RejectsSwappedRS() public view {
        // Swap r and s — should not verify.
        bool ok = P384.verify(PUB_XHI, PUB_XLO, PUB_YHI, PUB_YLO, M, SHI, SLO, RHI, RLO);
        assertFalse(ok, "swapped r/s must NOT verify");
    }

    function test_RejectsTamperedHash() public view {
        bool ok = P384.verify(PUB_XHI, PUB_XLO, PUB_YHI, PUB_YLO, M ^ 1, RHI, RLO, SHI, SLO);
        assertFalse(ok, "tampered hash must NOT verify");
    }
}
