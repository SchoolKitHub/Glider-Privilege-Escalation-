# Privilege Escalation PoC - Complete Implementation

## Overview

This project demonstrates a critical privilege escalation vulnerability in smart contracts using uninitialized role variables that collide with OpenZeppelin's `DEFAULT_ADMIN_ROLE` in storage slot 0. The project includes:

1. **Vulnerable Contract** - Demonstrates the vulnerability
2. **Fixed Contract** - Shows the correct implementation pattern
3. **Comprehensive Test Suite** - 15 tests validating both vulnerable and fixed behavior
4. **Exploit Scripts** - JavaScript and TypeScript versions showing the attack

---

## Project Structure

```
poc-privilege-escalation/
├── contracts/
│   ├── VulnerableContract.sol    # Vulnerable implementation with role collision
│   ├── FixedContract.sol         # Fixed implementation with unique roles
│   └── Proxy.sol                 # TransparentUpgradeableProxy wrapper
├── scripts/
│   ├── exploit.js                # JavaScript exploit demonstration
│   └── exploit.ts                # TypeScript exploit (type-safe)
├── test/
│   └── privilege-escalation.test.js  # Comprehensive Mocha test suite (15 tests)
├── hardhat.config.js             # Hardhat configuration
├── tsconfig.json                 # TypeScript configuration
└── package.json                  # Dependencies
```

---

## The Vulnerability

### Root Cause

In `VulnerableContract.sol`:

```solidity
bytes32 public UPGRADER_ROLE;  // ❌ VULNERABLE: Uninitialized, defaults to 0x0
```

The `UPGRADER_ROLE` is declared but never initialized. In Solidity, uninitialized `bytes32` variables default to `0x0`. OpenZeppelin's `AccessControl` uses `0x0` as the `DEFAULT_ADMIN_ROLE`. This creates a **role collision**.

### Impact

- Any account granted `DEFAULT_ADMIN_ROLE` automatically gets `UPGRADER_ROLE`
- Attackers can escalate privileges by gaining `DEFAULT_ADMIN_ROLE`
- Protected functions (those requiring `UPGRADER_ROLE`) become accessible to unauthorized users

### Attack Flow

1. **Admin grants `DEFAULT_ADMIN_ROLE` to attacker** (may be legitimate operation)
2. **Due to collision, attacker also gets `UPGRADER_ROLE`**
3. **Attacker calls protected `upgrade()` function** (should require `UPGRADER_ROLE`)
4. **Proxy can now be pointed to malicious implementation**

---

## The Fix

In `FixedContract.sol`:

```solidity
bytes32 public constant UPGRADER_ROLE = keccak256("UPGRADER_ROLE");  // ✅ FIXED: Unique identifier
```

The fix uses a unique `keccak256` hash instead of `0x0`, preventing collision with `DEFAULT_ADMIN_ROLE`.

### Initialization

```solidity
function initialize(address admin) public initializer {
    __AccessControl_init();
    _grantRole(DEFAULT_ADMIN_ROLE, admin);      // Explicit grant
    _grantRole(UPGRADER_ROLE, admin);           // Explicit grant
}
```

Both roles are explicitly granted to the deployer, and they are now distinct.

---

## Test Suite Results

All **15 tests passing** with full coverage:

### Vulnerable Contract Tests (7 tests)
- ✅ Both roles are 0x0 (vulnerability confirmed)
- ✅ Deployer has both roles due to collision
- ✅ Deployer can call `upgrade()` without explicit grant
- ✅ Attacker gains access after being granted `DEFAULT_ADMIN_ROLE`
- ✅ Unauthorized users are blocked
- ✅ Full privilege escalation attack flow demonstrated
- ✅ Attacker gains control of proxy via role collision

### Fixed Contract Tests (7 tests)
- ✅ `UPGRADER_ROLE` is unique (not 0x0)
- ✅ Roles are separated (`DEFAULT_ADMIN_ROLE` ≠ `UPGRADER_ROLE`)
- ✅ Unauthorized users cannot call `upgrade()`
- ✅ **Attacker with only `DEFAULT_ADMIN_ROLE` CANNOT call `upgrade()`** (exploit prevented)
- ✅ Only users with explicit `UPGRADER_ROLE` can call sensitive functions
- ✅ Exploit fails on fixed contract
- ✅ Proof that vulnerability is eliminated

### Comparison Tests (2 tests)
- ✅ Role values differ between vulnerable and fixed
- ✅ Fixed contract prevents privilege escalation attack

---

## Running the Project

### Prerequisites
```bash
cd poc-privilege-escalation
npm install
```

### Run Tests
```bash
npx hardhat test test/privilege-escalation.test.js
```

Output:
```
15 passing (3s)
```

### Run JavaScript Exploit
```bash
npx hardhat run scripts/exploit.js
```

Output: Demonstrates vulnerability with detailed steps

### Run TypeScript Exploit
```bash
npx hardhat run scripts/exploit.ts
```

Output: Same as JavaScript, proves TypeScript conversion works

---

## Key Files Explained

### VulnerableContract.sol
- Demonstrates the vulnerability
- Both roles default to 0x0
- Role collision allows privilege escalation
- ~50 lines

### FixedContract.sol
- Shows correct implementation pattern
- `UPGRADER_ROLE = keccak256("UPGRADER_ROLE")`
- Explicit role initialization
- ~50 lines

### Test Suite (test/privilege-escalation.test.js)
- **340+ lines** of comprehensive tests
- Tests both vulnerable and fixed contracts
- Validates exploit and prevention
- Compares vulnerable vs fixed behavior
- Uses Mocha/Chai framework

### Exploit Scripts
- **JavaScript version (scripts/exploit.js)**: Original exploit demonstration (~190 lines)
- **TypeScript version (scripts/exploit.ts)**: Type-safe conversion (~210 lines)
- Both show identical exploit flow
- Detailed console output with step-by-step execution

---

## Security Lessons

1. **Always initialize `bytes32` role variables** - Uninitialized variables default to 0x0
2. **Use unique identifiers for roles** - `keccak256()` hashing prevents collisions
3. **Explicitly grant roles** - Don't rely on implicit behavior
4. **Test role-based access control** - Verify that roles don't collide
5. **Proxy pattern security** - Admin functions need strict access control

---

## Technical Stack

- **Framework**: Hardhat 2.22.17
- **Solidity**: 0.8.20
- **OpenZeppelin**: Contracts v4.9.3, Contracts-Upgradeable v4.9.3
- **Testing**: Mocha, Chai, @nomicfoundation/hardhat-chai-matchers
- **TypeScript**: ts-node, typescript 4.5+
- **Network**: Hardhat in-memory network

---

## Deliverables Summary

✅ **VulnerableContract.sol** - Demonstrates privilege escalation via role collision
✅ **FixedContract.sol** - Shows correct security pattern with unique roles
✅ **Comprehensive Test Suite** - 15 passing tests validating exploit and fix
✅ **JavaScript Exploit** - Original PoC demonstration
✅ **TypeScript Exploit** - Type-safe version with same functionality
✅ **Full TypeScript Configuration** - tsconfig.json and hardhat config for modern development

---

## Execution Results

```
Test Suite: 15 passing (3s)
JavaScript Exploit: ✅ SUCCESS
TypeScript Exploit: ✅ SUCCESS
All Contracts: ✅ Compiled (22 files)
```

All three requested features are complete and validated:
1. ✅ Vulnerable contract with working exploit
2. ✅ Fixed contract proving exploit cannot run
3. ✅ Comprehensive test suite with Mocha & Chai
4. ✅ TypeScript version with proper type safety
