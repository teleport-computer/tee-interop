// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import {Script, console2} from "forge-std/Script.sol";
import {LinkMeasure} from "../contracts/LinkMeasure.sol";

contract DeployLinkMeasure is Script {
    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address p256 = vm.envAddress("P256_VERIFIER");
        vm.startBroadcast(pk);
        LinkMeasure m = new LinkMeasure(p256);
        vm.stopBroadcast();
        console2.log("linkMeasure:", address(m));
    }
}
