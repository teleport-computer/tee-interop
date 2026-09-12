// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Test, console2} from "forge-std/Test.sol";
import {Sha384} from "../contracts/lib/Sha384.sol";

/// @dev Vectors from Python hashlib.sha384; lengths chosen to cross the
/// 111/112-byte single-block padding boundary and a multi-block message.
contract Sha384Test is Test {
    function _check(bytes memory m, bytes memory expected) internal pure {
        (uint256 hi, uint256 lo) = Sha384.hash(m);
        assertEq(abi.encodePacked(uint128(hi), lo), expected);
    }

    function test_Empty() public pure {
        _check("", hex"38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
    }

    function test_Abc() public pure {
        _check("abc", hex"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    }

    function test_PaddingBoundary() public pure {
        bytes memory m = new bytes(111);
        for (uint256 i = 0; i < 111; i++) m[i] = "a";
        _check(m, hex"3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a");
        m = new bytes(112);
        for (uint256 i = 0; i < 112; i++) m[i] = "a";
        _check(m, hex"187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd");
    }

    function test_MultiBlock() public view {
        bytes memory m = new bytes(500);
        for (uint256 i = 0; i < 500; i++) m[i] = "b";
        uint256 g0 = gasleft();
        (uint256 hi, uint256 lo) = Sha384.hash(m);
        console2.log("sha384(500 bytes) gas:", g0 - gasleft());
        assertEq(abi.encodePacked(uint128(hi), lo), hex"0144fb8354cef0d8ffc6fd006549df9a26d1de1170b4c7b0255e4fd0020593e710794f3772d48ae68484589090e08cfc");
    }
}
