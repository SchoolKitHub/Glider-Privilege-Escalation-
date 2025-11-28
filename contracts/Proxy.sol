// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";

// Simple Proxy wrapper for TransparentUpgradeableProxy
contract ProxyUpgradeable is TransparentUpgradeableProxy {
    /** Constructs the proxy with the implementation, admin, and initialization data. */
    constructor(
        address logic,
        address initialOwner,
        bytes memory data
    ) TransparentUpgradeableProxy(logic, initialOwner, data) {}
}
