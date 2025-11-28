// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

// Fixed Contract - properly initializes role variables with keccak256 hashes
contract FixedContract is Initializable, AccessControlUpgradeable {
    // FIXED: Declare role as constant to prevent uninitialization
    // This ensures every instance has the same unique role identifier
    bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");

    // Event to log upgrade attempts
    event UpgradeAttempted(address indexed caller, address indexed newImplementation);
    event SensitiveOperationPerformed(address indexed caller);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @notice Initializes the contract and grants DEFAULT_ADMIN_ROLE to deployer
    function initialize(address admin) public initializer {
        __AccessControl_init();
        // Properly grant roles with unique identifiers
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(UPGRADER_ROLE, admin); // Explicitly grant UPGRADER_ROLE
    }

    // Function to simulate an upgrade - only UPGRADER_ROLE should call this
    function upgrade(address newImplementation) external onlyRole(UPGRADER_ROLE) {
        emit UpgradeAttempted(msg.sender, newImplementation);
    }

    // Another sensitive function protected by UPGRADER_ROLE
    function performSensitiveOperation() external onlyRole(UPGRADER_ROLE) {
        emit SensitiveOperationPerformed(msg.sender);
    }

    // Helper function to check if an account has a specific role
    function checkRole(bytes32 role, address account) external view returns (bool) {
        return hasRole(role, account);
    }

    // Returns the value of UPGRADER_ROLE for inspection
    function getUpgraderRole() external pure returns (bytes32) {
        return UPGRADER_ROLE;
    }

    // Returns the value of DEFAULT_ADMIN_ROLE for comparison
    function getDefaultAdminRole() external pure returns (bytes32) {
        return DEFAULT_ADMIN_ROLE;
    }
}
