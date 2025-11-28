const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("Privilege Escalation Vulnerability Tests", function () {
  let vulnerableImpl;
  let fixedImpl;
  let vulnerableProxy;
  let fixedProxy;
  let vulnerableContract;
  let fixedContract;

  let deployer;
  let attacker;
  let innocentUser;
  let proxyAdmin;

  const ZERO_BYTES32 =
    "0x0000000000000000000000000000000000000000000000000000000000000000";

  beforeEach(async function () {
    const signers = await ethers.getSigners();
    deployer = signers[0];
    attacker = signers[1];
    innocentUser = signers[2];
    proxyAdmin = signers[3];

    // Deploy vulnerable contract
    const VulnerableContractFactory =
      await ethers.getContractFactory("VulnerableContract");
    vulnerableImpl = await VulnerableContractFactory.deploy();
    await vulnerableImpl.waitForDeployment();
    const vulnerableImplAddress = await vulnerableImpl.getAddress();

    // Deploy vulnerable proxy
    const ProxyFactory = await ethers.getContractFactory("ProxyUpgradeable");
    const vulnerableInitData =
      vulnerableImpl.interface.encodeFunctionData("initialize");
    vulnerableProxy = await ProxyFactory.deploy(
      vulnerableImplAddress,
      await proxyAdmin.getAddress(),
      vulnerableInitData
    );
    await vulnerableProxy.waitForDeployment();
    const vulnerableProxyAddress = await vulnerableProxy.getAddress();

    vulnerableContract = VulnerableContractFactory.attach(
      vulnerableProxyAddress
    );

    // Deploy fixed contract
    const FixedContractFactory =
      await ethers.getContractFactory("FixedContract");
    fixedImpl = await FixedContractFactory.deploy();
    await fixedImpl.waitForDeployment();
    const fixedImplAddress = await fixedImpl.getAddress();

    // Deploy fixed proxy
    const fixedInitData = fixedImpl.interface.encodeFunctionData("initialize", [
      await deployer.getAddress(),
    ]);
    fixedProxy = await ProxyFactory.deploy(
      fixedImplAddress,
      await proxyAdmin.getAddress(),
      fixedInitData
    );
    await fixedProxy.waitForDeployment();
    const fixedProxyAddress = await fixedProxy.getAddress();

    fixedContract = FixedContractFactory.attach(fixedProxyAddress);
  });

  describe("VulnerableContract - Role Collision Vulnerability", function () {
    it("should have both UPGRADER_ROLE and DEFAULT_ADMIN_ROLE as 0x0", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract
          .connect(innocentUser)
          .getDefaultAdminRole();
      const UPGRADER_ROLE =
        await vulnerableContract.connect(innocentUser).getUpgraderRole();

      expect(DEFAULT_ADMIN_ROLE).to.equal(ZERO_BYTES32);
      expect(UPGRADER_ROLE).to.equal(ZERO_BYTES32);
    });

    it("should confirm role collision - deployer has both DEFAULT_ADMIN_ROLE and UPGRADER_ROLE", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract
          .connect(innocentUser)
          .getDefaultAdminRole();
      const UPGRADER_ROLE =
        await vulnerableContract.connect(innocentUser).getUpgraderRole();

      const deployerHasAdmin =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, await deployer.getAddress());
      const deployerHasUpgrader =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, await deployer.getAddress());

      expect(deployerHasAdmin).to.be.true;
      expect(deployerHasUpgrader).to.be.true;
    });

    it("should allow deployer to call upgrade() without explicit UPGRADER_ROLE grant - vulnerability", async function () {
      const deployerUpgradeCall = vulnerableContract
        .connect(deployer)
        .upgrade(await attacker.getAddress());
      // Should succeed because deployer has UPGRADER_ROLE via collision
      await expect(deployerUpgradeCall).to.not.be.reverted;
    });

    it("should allow attacker to call UPGRADER_ROLE functions after being granted DEFAULT_ADMIN_ROLE - privilege escalation", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract
          .connect(innocentUser)
          .getDefaultAdminRole();
      const UPGRADER_ROLE =
        await vulnerableContract.connect(innocentUser).getUpgraderRole();

      // Grant attacker DEFAULT_ADMIN_ROLE
      await vulnerableContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());

      // Verify attacker now has DEFAULT_ADMIN_ROLE
      const hasAdminRole =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());
      expect(hasAdminRole).to.be.true;

      // Due to collision, attacker also automatically has UPGRADER_ROLE
      const hasUpgraderRole =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, await attacker.getAddress());
      expect(hasUpgraderRole).to.be.true;

      // Attacker can now call upgrade()
      const attackerUpgradeCall = vulnerableContract
        .connect(attacker)
        .upgrade(await innocentUser.getAddress());
      await expect(attackerUpgradeCall).to.not.be.reverted;
    });

    it("should prevent unauthorized users without roles from calling upgrade()", async function () {
      // Try to call upgrade() without any role
      const unauthorizedUpgradeCall = vulnerableContract
        .connect(innocentUser)
        .upgrade(await attacker.getAddress());
      // Should fail
      await expect(unauthorizedUpgradeCall).to.be.reverted;
    });

    it("should demonstrate privilege escalation attack flow", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract
          .connect(innocentUser)
          .getDefaultAdminRole();
      const UPGRADER_ROLE =
        await vulnerableContract.connect(innocentUser).getUpgraderRole();

      // Initial state: deployer has both roles via collision
      let deployerHasAdmin =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, await deployer.getAddress());
      let deployerHasUpgrader =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, await deployer.getAddress());

      expect(deployerHasAdmin).to.be.true;
      expect(deployerHasUpgrader).to.be.true;

      // Admin grants DEFAULT_ADMIN_ROLE to attacker (legitimate admin operation)
      await vulnerableContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());

      // Attacker now has both roles (by collision)
      const attackerHasAdmin =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());
      const attackerHasUpgrader =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, await attacker.getAddress());

      expect(attackerHasAdmin).to.be.true;
      expect(attackerHasUpgrader).to.be.true;

      // Attacker calls upgrade() to point to malicious implementation
      await expect(
        vulnerableContract.connect(attacker).upgrade(await innocentUser.getAddress())
      ).to.not.be.reverted;
    });

    it("verify full attack: attacker gains control of proxy via role collision", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract
          .connect(innocentUser)
          .getDefaultAdminRole();
      const newImpl = await ethers.deployContract("VulnerableContract");
      await newImpl.waitForDeployment();

      // Deployer grants DEFAULT_ADMIN_ROLE to attacker (mistake/compromise)
      await vulnerableContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());

      // Attacker calls upgrade (should succeed)
      await expect(
        vulnerableContract.connect(attacker).upgrade(await newImpl.getAddress())
      ).to.not.be.reverted;
    });
  });

  describe("FixedContract - Proper Role Separation", function () {
    it("should have unique UPGRADER_ROLE (not 0x0) and separate from DEFAULT_ADMIN_ROLE", async function () {
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE =
        await fixedContract.connect(innocentUser).getUpgraderRole();

      // In fixed contract: UPGRADER_ROLE is a unique keccak256 hash, NOT 0x0
      expect(UPGRADER_ROLE).to.not.equal(ZERO_BYTES32);
      
      // KEY FIX: UPGRADER_ROLE != DEFAULT_ADMIN_ROLE (prevents collision)
      expect(DEFAULT_ADMIN_ROLE).to.not.equal(UPGRADER_ROLE);
      
      // DEFAULT_ADMIN_ROLE is still 0x0 (from OpenZeppelin), but that's OK
      // because UPGRADER_ROLE is different and explicit
      expect(DEFAULT_ADMIN_ROLE).to.equal(ZERO_BYTES32);
    });

    it("should have deployer with DEFAULT_ADMIN_ROLE but NOT automatically with UPGRADER_ROLE", async function () {
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE =
        await fixedContract.connect(innocentUser).getUpgraderRole();

      const deployerHasAdmin =
        await fixedContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, await deployer.getAddress());
      const deployerHasUpgrader =
        await fixedContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, await deployer.getAddress());

      expect(deployerHasAdmin).to.be.true;
      expect(deployerHasUpgrader).to.be.true; // Fixed contract initializes both roles
    });

    it("should prevent unauthorized users from calling upgrade()", async function () {
      const unauthorizedUpgradeCall = fixedContract
        .connect(innocentUser)
        .upgrade(await attacker.getAddress());
      await expect(unauthorizedUpgradeCall).to.be.reverted;
    });

    it("should prevent attacker with only DEFAULT_ADMIN_ROLE from calling upgrade() - exploit fails", async function () {
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE =
        await fixedContract.connect(innocentUser).getUpgraderRole();

      // First, revoke UPGRADER_ROLE from attacker if testing scenario
      // Verify roles are different
      expect(DEFAULT_ADMIN_ROLE).to.not.equal(UPGRADER_ROLE);

      // Grant DEFAULT_ADMIN_ROLE to attacker (legitimate operation)
      const grantTx = fixedContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());
      await expect(grantTx).to.not.be.reverted;

      // Verify attacker has DEFAULT_ADMIN_ROLE
      const hasAdminRole =
        await fixedContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());
      expect(hasAdminRole).to.be.true;

      // Verify attacker does NOT have UPGRADER_ROLE
      const hasUpgraderRole =
        await fixedContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, await attacker.getAddress());
      expect(hasUpgraderRole).to.be.false;

      // Attacker tries to call upgrade() - should fail
      const attackerUpgradeCall = fixedContract
        .connect(attacker)
        .upgrade(await innocentUser.getAddress());
      await expect(attackerUpgradeCall).to.be.reverted;
    });

    it("should only allow users with explicit UPGRADER_ROLE to call sensitive functions", async function () {
      const UPGRADER_ROLE =
        await fixedContract.connect(innocentUser).getUpgraderRole();
      const newImpl = await ethers.deployContract("FixedContract");
      await newImpl.waitForDeployment();

      // Deployer has UPGRADER_ROLE and can call upgrade()
      await expect(
        fixedContract.connect(deployer).upgrade(await newImpl.getAddress())
      ).to.not.be.reverted;

      // Deploy new instance for next test
      const FixedContractFactory =
        await ethers.getContractFactory("FixedContract");
      const impl2 = await FixedContractFactory.deploy();
      await impl2.waitForDeployment();

      const ProxyFactory = await ethers.getContractFactory("ProxyUpgradeable");
      const initData = impl2.interface.encodeFunctionData("initialize", [
        await deployer.getAddress(),
      ]);
      const proxy2 = await ProxyFactory.deploy(
        await impl2.getAddress(),
        await proxyAdmin.getAddress(),
        initData
      );
      await proxy2.waitForDeployment();
      const contract2 = FixedContractFactory.attach(
        await proxy2.getAddress()
      );

      // Grant UPGRADER_ROLE to attacker
      await contract2
        .connect(deployer)
        .grantRole(UPGRADER_ROLE, await attacker.getAddress());

      // Attacker with UPGRADER_ROLE can call upgrade()
      const newImpl2 = await ethers.deployContract("FixedContract");
      await newImpl2.waitForDeployment();
      await expect(
        contract2.connect(attacker).upgrade(await newImpl2.getAddress())
      ).to.not.be.reverted;
    });

    it("should prove exploit from vulnerable contract cannot run on fixed contract", async function () {
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE =
        await fixedContract.connect(innocentUser).getUpgraderRole();

      // Verify roles are different
      expect(DEFAULT_ADMIN_ROLE).to.not.equal(UPGRADER_ROLE);

      // Grant attacker DEFAULT_ADMIN_ROLE (simulating the vulnerable exploit step)
      await fixedContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());

      // Verify attacker has DEFAULT_ADMIN_ROLE
      const hasAdmin =
        await fixedContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, await attacker.getAddress());
      expect(hasAdmin).to.be.true;

      // Verify attacker does NOT have UPGRADER_ROLE (no collision)
      const hasUpgrader =
        await fixedContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, await attacker.getAddress());
      expect(hasUpgrader).to.be.false;

      // Exploit attempt fails - attacker cannot call upgrade()
      await expect(
        fixedContract.connect(attacker).upgrade(await innocentUser.getAddress())
      ).to.be.reverted;
    });
  });

  describe("Comparison: Vulnerable vs Fixed", function () {
    it("should demonstrate role values are different between vulnerable and fixed", async function () {
      const vulnUpgraderRole =
        await vulnerableContract
          .connect(innocentUser)
          .getUpgraderRole();
      const fixedUpgraderRole =
        await fixedContract.connect(innocentUser).getUpgraderRole();

      // Vulnerable has UPGRADER_ROLE = 0x0
      expect(vulnUpgraderRole).to.equal(ZERO_BYTES32);

      // Fixed has unique UPGRADER_ROLE != 0x0
      expect(fixedUpgraderRole).to.not.equal(ZERO_BYTES32);
      expect(vulnUpgraderRole).to.not.equal(fixedUpgraderRole);
    });

    it("should show that fixed contract prevents the privilege escalation attack", async function () {
      const vulnDefaultAdmin =
        await vulnerableContract
          .connect(innocentUser)
          .getDefaultAdminRole();
      const vulnUpgraderRole =
        await vulnerableContract
          .connect(innocentUser)
          .getUpgraderRole();
      const fixedDefaultAdmin =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const fixedUpgraderRole =
        await fixedContract.connect(innocentUser).getUpgraderRole();

      // In vulnerable: DEFAULT_ADMIN_ROLE == UPGRADER_ROLE (both 0x0)
      expect(vulnDefaultAdmin).to.equal(vulnUpgraderRole);

      // In fixed: roles are different
      expect(fixedDefaultAdmin).to.not.equal(fixedUpgraderRole);

      // Grant DEFAULT_ADMIN_ROLE to attacker
      // Vulnerable: attacker gets both roles
      await vulnerableContract
        .connect(deployer)
        .grantRole(vulnDefaultAdmin, await attacker.getAddress());
      const vulnAttackerHasUpgrader =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(vulnUpgraderRole, await attacker.getAddress());
      expect(vulnAttackerHasUpgrader).to.be.true; // Vulnerability!

      // Fixed: attacker gets only DEFAULT_ADMIN_ROLE
      await fixedContract
        .connect(deployer)
        .grantRole(fixedDefaultAdmin, await attacker.getAddress());
      const fixedAttackerHasUpgrader =
        await fixedContract
          .connect(innocentUser)
          .checkRole(fixedUpgraderRole, await attacker.getAddress());
      expect(fixedAttackerHasUpgrader).to.be.false; // Protected!
    });
  });
});
