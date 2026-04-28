from eth_abi import encode
from eth_account import Account
from eth_utils import keccak, to_checksum_address
from web3 import Web3


ZERO_ADDRESS = to_checksum_address("0x0000000000000000000000000000000000000000")
NONCE_SELECTOR = "0xaffed0e0"


class SafeLogic:
    """High-performance EIP-712 logic for multi-chain Safe infrastructure."""

    @staticmethod
    def get_tx_hash(w3, verifying_contract, to, value, data, nonce, operation=0):
        chain_id = w3.eth.chain_id
        verifying_contract = to_checksum_address(verifying_contract)
        to = to_checksum_address(to)

        domain_typehash = keccak(text="EIP712Domain(uint256 chainId,address verifyingContract)")
        domain_separator = keccak(encode(
            ['bytes32', 'uint256', 'address'],
            [domain_typehash, chain_id, verifying_contract],
        ))

        tx_typehash = keccak(text=(
            "SafeTx(address to,uint256 value,bytes data,uint8 operation,"
            "uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,"
            "address gasToken,address refundReceiver,uint256 nonce)"
        ))

        data_hash = keccak(data) if data else keccak(b"")

        encoded_payload = encode(
            [
                'bytes32', 'address', 'uint256', 'bytes32', 'uint8',
                'uint256', 'uint256', 'uint256', 'address', 'address', 'uint256',
            ],
            [
                tx_typehash, to, value, data_hash, operation,
                0, 0, 0,
                ZERO_ADDRESS, ZERO_ADDRESS,
                nonce,
            ],
        )
        payload_hash = keccak(encoded_payload)

        return keccak(b'\x19\x01' + domain_separator + payload_hash)

    @staticmethod
    def generate_signature(private_key, tx_hash):
        """Generate raw 65-byte signature (r, s, v)."""
        account = Account.from_key(private_key)
        signature_obj = account.unsafe_sign_hash(tx_hash)

        r = signature_obj.r.to_bytes(32, 'big')
        s = signature_obj.s.to_bytes(32, 'big')
        v = signature_obj.v.to_bytes(1, 'big')

        return r + s + v

    @staticmethod
    def get_nonce(w3, target_contract):
        """Sync nonce via Safe `nonce()` selector 0xaffed0e0."""
        try:
            response = w3.eth.call({
                "to": to_checksum_address(target_contract),
                "data": NONCE_SELECTOR,
            })
        except Exception:
            return 0
        return int.from_bytes(response, 'big')
