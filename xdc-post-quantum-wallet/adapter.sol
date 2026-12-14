// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
interface IZKNoxVerifier { function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4); }
/// Binds the wallet's IMLDSA65 ABI to one ZKNox ML-DSA-65 key. Immutable, no admin.
contract MLDSA65Adapter {
    IZKNoxVerifier public immutable zk;
    bytes32 public immutable pkHash;      // keccak256 of the raw 1,952-byte FIPS 204 public key
    address public immutable half0;       // SSTORE2 pointers returned by ZKNOX setKey
    address public immutable half1;
    bytes4 private constant OK = 0x024ad318; // ISigVerifier.verify.selector
    constructor(IZKNoxVerifier verifier, bytes memory rawPk, address p0, address p1) {
        require(address(verifier) != address(0) && rawPk.length == 1952 && p0 != address(0) && p1 != address(0));
        zk = verifier; pkHash = keccak256(rawPk); half0 = p0; half1 = p1;
    }
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig) external view returns (bool) {
        if (keccak256(pk) != pkHash) return false;
        return zk.verify(abi.encodePacked(half0, half1), digest, sig) == OK;
    }
}
