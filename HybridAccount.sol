// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

// Proposed ABI. Instantiate only with an independently verified, immutable verifier.
interface IMLDSA65 {
    function verify(bytes calldata pk, bytes32 digest, bytes calldata sig)
        external view returns (bool);
}

contract HybridAccount {
    bytes32 private constant DOMAIN = sha256("XDC-HybridAccount-Payment-v1");
    uint256 private constant HALF_ORDER =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    address public immutable classicalOwner;
    IMLDSA65 public immutable verifier;
    bytes private pqKey;
    uint256 public nonce;
    event Executed(uint256 indexed nonceUsed, address indexed recipient, uint256 amount);

    constructor(address owner, IMLDSA65 pqVerifier, bytes memory publicKey) {
        require(owner != address(0) && address(pqVerifier) != address(0));
        require(publicKey.length == 1952);
        classicalOwner = owner;
        verifier = pqVerifier;
        pqKey = publicKey;
    }

    receive() external payable {}

    struct Payment { address recipient; uint256 amount; uint256 deadline; bytes data; }

    function digest(Payment calldata p, uint256 sequence) public view returns (bytes32) {
        return sha256(abi.encode(DOMAIN, block.chainid, address(this), sequence,
            p.recipient, p.amount, p.deadline, sha256(p.data)));
    }

    function execute(Payment calldata p, uint8 v, bytes32 r, bytes32 s, bytes calldata sig)
        external returns (bytes memory result)
    {
        require(block.timestamp <= p.deadline && sig.length == 3309);
        require((v == 27 || v == 28) && uint256(s) <= HALF_ORDER);
        uint256 sequence = nonce;
        bytes32 hash = digest(p, sequence);
        require(ecrecover(hash, v, r, s) == classicalOwner);
        require(verifier.verify(pqKey, hash, sig));
        nonce = sequence + 1;
        (bool ok, bytes memory returned) = p.recipient.call{value: p.amount}(p.data);
        require(ok, "call failed");
        emit Executed(sequence, p.recipient, p.amount);
        return returned;
    }
}
