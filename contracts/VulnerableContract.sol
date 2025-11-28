// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";

// VulnerableContract demonstrates a role collision vulnerability where
// an uninitialized role variable (UPGRADER_ROLE) may collide with
// DEFAULT_ADMIN_ROLE (0x0).
contract VulnerableContract is Initializable, AccessControlUpgradeable {
    // VULNERABILITY: This role variable is NOT initialized and defaults to 0x0
    // This collides with DEFAULT_ADMIN_ROLE which is also 0x0
    bytes32 public UPGRADER_ROLE; // Uninitialized role variable (VULNERABLE)

    // Event to log upgrade attempts
    event UpgradeAttempted(address indexed caller, address indexed newImplementation);
    
    // Event to log sensitive operations
    event SensitiveOperationPerformed(address indexed caller);

    constructor() {
        _disableInitializers();
    }

    /**
     * @notice Initializes the contract and grants DEFAULT_ADMIN_ROLE to deployer
     */
    function initialize() public initializer {
        __AccessControl_init();
        // Only granting DEFAULT_ADMIN_ROLE - UPGRADER_ROLE remains uninitialized (0x0)
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    // Function to simulate an upgrade - only UPGRADER_ROLE should call this
    function upgrade(address newImplementation) external {
        require(hasRole(UPGRADER_ROLE, msg.sender), "VulnerableContract: caller is not upgrader");
        emit UpgradeAttempted(msg.sender, newImplementation);
        // In a real scenario, this would perform the upgrade logic
    }

    /**
     * @notice Another sensitive function protected by UPGRADER_ROLE
     * @dev Also vulnerable to the same role collision attack
     */
    function performSensitiveOperation() external {
        require(hasRole(UPGRADER_ROLE, msg.sender), "VulnerableContract: caller is not upgrader");
        emit SensitiveOperationPerformed(msg.sender);
    }

    /**
     * @notice Helper function to check if an account has a specific role
     * @param role The role to check
     * @param account The account to check
     * @return bool True if the account has the role
     */
    function checkRole(bytes32 role, address account) external view returns (bool) {
        return hasRole(role, account);
    }

    /**
     * @notice Returns the value of UPGRADER_ROLE for inspection
     * @return The bytes32 value of UPGRADER_ROLE
     */
    function getUpgraderRole() external view returns (bytes32) {
        return UPGRADER_ROLE;
    }

    /**
     * @notice Returns the value of DEFAULT_ADMIN_ROLE for comparison
     * @return The bytes32 value of DEFAULT_ADMIN_ROLE
     */
    function getDefaultAdminRole() external view returns (bytes32) {
        return DEFAULT_ADMIN_ROLE;
    }
}
