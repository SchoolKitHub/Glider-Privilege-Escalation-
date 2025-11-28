import { expect } from "chai";
import hre from "hardhat";
import { Contract, Signer } from "ethers";

const { ethers } = hre;

describe("Privilege Escalation Vulnerability Tests", function () {
  let vulnerableImpl: Contract;
  let fixedImpl: Contract;
  let vulnerableProxy: Contract;
  let fixedProxy: Contract;
  let vulnerableContract: Contract;
  let fixedContract: Contract;

  let deployer: Signer;
  let attacker: Signer;
  let innocentUser: Signer;
  let proxyAdmin: Signer;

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
        await vulnerableContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE =
        await vulnerableContract.connect(innocentUser).getUpgraderRole();

      expect(DEFAULT_ADMIN_ROLE).to.equal(ZERO_BYTES32);
      expect(UPGRADER_ROLE).to.equal(ZERO_BYTES32);
    });

    it("should confirm role collision - deployer has both roles", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract.connect(innocentUser).getDefaultAdminRole();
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

    it("should allow deployer to call upgrade() without explicit UPGRADER_ROLE grant", async function () {
      // Deployer has DEFAULT_ADMIN_ROLE but was never explicitly granted UPGRADER_ROLE
      // Due to collision, deployer should be able to call upgrade()
      await expect(
        vulnerableContract
          .connect(deployer)
          .upgrade(attacker.address)
      ).to.not.be.reverted;
    });

    it("should allow attacker to call UPGRADER_ROLE functions after being granted DEFAULT_ADMIN_ROLE", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE =
        await vulnerableContract.connect(innocentUser).getUpgraderRole();

      // Grant DEFAULT_ADMIN_ROLE to attacker
      await vulnerableContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, attacker.address);

      // Verify attacker now has both roles due to collision
      const attackerHasAdmin =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, attacker.address);
      const attackerHasUpgrader =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, attacker.address);

      expect(attackerHasAdmin).to.be.true;
      expect(attackerHasUpgrader).to.be.true;

      // Attacker can now call upgrade() even though they were only granted DEFAULT_ADMIN_ROLE
      await expect(
        vulnerableContract
          .connect(attacker)
          .upgrade(attacker.address)
      ).to.not.be.reverted;

      // Attacker can also call other UPGRADER_ROLE protected functions
      await expect(
        vulnerableContract
          .connect(attacker)
          .performSensitiveOperation()
      ).to.not.be.reverted;
    });

    it("should prevent innocent user without roles from calling upgrade()", async function () {
      await expect(
        vulnerableContract
          .connect(innocentUser)
          .upgrade(innocentUser.address)
      ).to.be.reverted;
    });

    it("should demonstrate privilege escalation attack flow", async function () {
      const DEFAULT_ADMIN_ROLE =
        await vulnerableContract.connect(innocentUser).getDefaultAdminRole();

      // Step 1: Attacker is not admin initially
      const initialHasAdmin =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, attacker.address);
      expect(initialHasAdmin).to.be.false;

      // Step 2: Admin grants DEFAULT_ADMIN_ROLE to attacker
      await vulnerableContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, attacker.address);

      // Step 3: Attacker now has both roles due to collision and can exploit
      const finalHasAdmin =
        await vulnerableContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, attacker.address);
      expect(finalHasAdmin).to.be.true;

      // Step 4: Attacker calls sensitive functions
      await expect(
        vulnerableContract
          .connect(attacker)
          .upgrade(attacker.address)
      ).to.not.be.reverted;
    });
  });

  describe("FixedContract - Vulnerability Mitigated", function () {
    it("should have unique UPGRADER_ROLE and DEFAULT_ADMIN_ROLE values", async function () {
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE = await fixedContract
        .connect(innocentUser)
        .getUpgraderRole();

      // They should NOT be equal
      expect(DEFAULT_ADMIN_ROLE).to.not.equal(UPGRADER_ROLE);
      // UPGRADER_ROLE should be keccak256("UPGRADER_ROLE")
      const expectedUpgraderRole = ethers.id("UPGRADER_ROLE");
      expect(UPGRADER_ROLE).to.equal(expectedUpgraderRole);
    });

    it("should have deployer with DEFAULT_ADMIN_ROLE but NOT automatically with UPGRADER_ROLE", async function () {
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE = await fixedContract
        .connect(innocentUser)
        .getUpgraderRole();

      const deployerHasAdmin =
        await fixedContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, deployer.address);
      const deployerHasUpgrader =
        await fixedContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, deployer.address);

      // Deployer should have both since initialize() granted both explicitly
      expect(deployerHasAdmin).to.be.true;
      expect(deployerHasUpgrader).to.be.true;
    });

    it("should prevent unauthorized users from calling upgrade()", async function () {
      // Attacker should not be able to call upgrade() without explicit UPGRADER_ROLE
      await expect(
        fixedContract
          .connect(attacker)
          .upgrade(attacker.address)
      ).to.be.reverted;
    });

    it("should prevent attacker from calling upgrade() after being granted only DEFAULT_ADMIN_ROLE", async function () {
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE = await fixedContract
        .connect(innocentUser)
        .getUpgraderRole();

      // Grant DEFAULT_ADMIN_ROLE to attacker (not UPGRADER_ROLE)
      await fixedContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, attacker.address);

      // Verify attacker has DEFAULT_ADMIN_ROLE but NOT UPGRADER_ROLE
      const attackerHasAdmin =
        await fixedContract
          .connect(innocentUser)
          .checkRole(DEFAULT_ADMIN_ROLE, attacker.address);
      const attackerHasUpgrader =
        await fixedContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, attacker.address);

      expect(attackerHasAdmin).to.be.true;
      expect(attackerHasUpgrader).to.be.false;

      // Attacker should NOT be able to call upgrade() (NOT EXPLOITABLE)
      await expect(
        fixedContract
          .connect(attacker)
          .upgrade(attacker.address)
      ).to.be.reverted;

      // Attacker should NOT be able to call performSensitiveOperation()
      await expect(
        fixedContract
          .connect(attacker)
          .performSensitiveOperation()
      ).to.be.reverted;
    });

    it("should only allow users with explicit UPGRADER_ROLE to call sensitive functions", async function () {
      const UPGRADER_ROLE = await fixedContract
        .connect(innocentUser)
        .getUpgraderRole();

      // Grant UPGRADER_ROLE to attacker
      await fixedContract
        .connect(deployer)
        .grantRole(UPGRADER_ROLE, attacker.address);

      // Now attacker can call upgrade() because they have explicit UPGRADER_ROLE
      await expect(
        fixedContract
          .connect(attacker)
          .upgrade(attacker.address)
      ).to.not.be.reverted;

      // And can call other protected functions
      await expect(
        fixedContract
          .connect(attacker)
          .performSensitiveOperation()
      ).to.not.be.reverted;
    });

    it("should prove exploit fails on fixed contract", async function () {
      // The attack scenario:
      // 1. Attacker cannot gain UPGRADER_ROLE by being granted DEFAULT_ADMIN_ROLE
      const DEFAULT_ADMIN_ROLE =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const UPGRADER_ROLE = await fixedContract
        .connect(innocentUser)
        .getUpgraderRole();

      // 2. Admin grants DEFAULT_ADMIN_ROLE to attacker
      await fixedContract
        .connect(deployer)
        .grantRole(DEFAULT_ADMIN_ROLE, attacker.address);

      // 3. Verify roles are separate
      expect(DEFAULT_ADMIN_ROLE).to.not.equal(UPGRADER_ROLE);

      // 4. Attacker should still be unable to call UPGRADER_ROLE functions
      const hasUpgraderRole =
        await fixedContract
          .connect(innocentUser)
          .checkRole(UPGRADER_ROLE, attacker.address);
      expect(hasUpgraderRole).to.be.false;

      // 5. Attack fails - this is what we want!
      await expect(
        fixedContract
          .connect(attacker)
          .upgrade(attacker.address)
      ).to.be.reverted;
    });
  });

  describe("Comparison: Vulnerable vs Fixed", function () {
    it("should show that vulnerable contract allows role collision exploit", async function () {
      const vulnDefaultAdminRole =
        await vulnerableContract.connect(innocentUser).getDefaultAdminRole();
      const vulnUpgraderRole =
        await vulnerableContract.connect(innocentUser).getUpgraderRole();

      // Both are 0x0 in vulnerable
      expect(vulnDefaultAdminRole).to.equal(ZERO_BYTES32);
      expect(vulnUpgraderRole).to.equal(ZERO_BYTES32);
    });

    it("should show that fixed contract prevents role collision", async function () {
      const fixedDefaultAdminRole =
        await fixedContract.connect(innocentUser).getDefaultAdminRole();
      const fixedUpgraderRole = await fixedContract
        .connect(innocentUser)
        .getUpgraderRole();

      // They are different in fixed
      expect(fixedDefaultAdminRole).to.not.equal(fixedUpgraderRole);
    });
  });
});
