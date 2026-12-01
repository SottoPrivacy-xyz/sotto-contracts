// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title RelayWithdrawal: reads the message behind a Relay "stuck deposit" withdrawal authorisation
/// @notice Relay's withdrawal flow (https://docs.relay.link/references/protocol/guides/withdrawals.md) has the recorded
///         depositor sign `digest = sha256(json-stable-stringify({additionalData?, amount, chainId, currency, nonce,
///         operation: "withdrawal", owner, ownerChainId, recipient}))`; an EOA signs it with personal_sign over the raw
///         32 bytes, a contract answers ERC-1271 (`isValidSignature`).
///         `check` parses that JSON (canonical: no whitespace, one flat top-level object; nested values such as
///         `additionalData` are skipped) and accepts it only when operation is "withdrawal", owner AND recipient are
///         `account` (hex, any case) and chainId is `chainSlug`. Every key must be free of escapes and the four checked
///         keys must appear exactly once, so no encoding trick can make a parser see a different owner / recipient.
/// @dev The bytes come from the caller, but they are bound to Relay's request by sha256 (BridgeBase checks
///      `hash == sha256(message)` or its EIP-191 form before calling this). Relay builds them with JSON.stringify, which
///      escapes quotes inside strings, so the structure cannot be injected through field values.
library RelayWithdrawal {
    uint256 private constant OPERATION = 1;
    uint256 private constant OWNER = 2;
    uint256 private constant RECIPIENT = 4;
    uint256 private constant CHAIN = 8;
    uint256 private constant ALL = 15;

    function check(bytes memory m, address account, string memory chainSlug) internal pure returns (bool) {
        uint256 n = m.length;
        if (n < 2 || m[0] != "{" || m[n - 1] != "}" || bytes(chainSlug).length == 0) return false;
        uint256 i = 1;
        uint256 seen;
        while (true) {
            (bool ok, uint256 bit, uint256 next) = _member(m, i, account, chainSlug);
            if (!ok || seen & bit != 0) return false; // malformed, failed check, or duplicate checked key
            seen |= bit;
            i = next;
            if (i >= n) return false;
            if (m[i] == ",") {
                i++;
                continue;
            }
            if (m[i] == "}" && i == n - 1) break;
            return false;
        }
        return seen == ALL;
    }

    /// @dev one `"key":value` starting at m[i]; `bit` != 0 for a checked key (its value already verified)
    function _member(bytes memory m, uint256 i, address account, string memory chainSlug)
        private
        pure
        returns (bool, uint256 bit, uint256 next)
    {
        (bool ok, uint256 ks, uint256 ke, bool esc) = _string(m, i);
        if (!ok || esc) return (false, 0, 0); // keys never need escapes; an escaped key could alias a checked one
        i = ke + 1;
        if (i >= m.length || m[i] != ":") return (false, 0, 0);
        i++;
        bit = _keyBit(m, ks, ke);
        if (bit == 0) {
            (ok, next) = _skipValue(m, i);
            return (ok, 0, next);
        }
        (ok, ks, ke, esc) = _string(m, i);
        if (!ok || esc || !_valueOk(bit, m, ks, ke, account, chainSlug)) return (false, 0, 0);
        return (true, bit, ke + 1);
    }

    /// @dev JSON string starting at m[i] == '"': returns the content range [s, e) (e = index of the closing quote)
    function _string(bytes memory m, uint256 i) private pure returns (bool ok, uint256 s, uint256 e, bool esc) {
        uint256 n = m.length;
        if (i >= n || m[i] != '"') return (false, 0, 0, false);
        uint256 j = i + 1;
        while (j < n) {
            bytes1 c = m[j];
            if (c == "\\") {
                esc = true;
                j += 2;
                continue;
            }
            if (c == '"') return (true, i + 1, j, esc);
            if (uint8(c) < 0x20) return (false, 0, 0, false);
            j++;
        }
        return (false, 0, 0, false);
    }

    /// @dev skip one value (string, number, literal, object or array) starting at m[i]; returns the index after it
    function _skipValue(bytes memory m, uint256 i) private pure returns (bool, uint256) {
        uint256 n = m.length;
        uint256 depth;
        uint256 j = i;
        while (j < n) {
            bytes1 c = m[j];
            if (c == '"') {
                (bool ok,, uint256 e,) = _string(m, j);
                if (!ok) return (false, 0);
                j = e + 1;
                continue;
            }
            if (c == "{" || c == "[") {
                depth++;
            } else if (c == "}" || c == "]") {
                if (depth == 0) return (j > i, j);
                depth--;
            } else if (c == "," && depth == 0) {
                return (j > i, j);
            }
            j++;
        }
        return (false, 0);
    }

    function _keyBit(bytes memory m, uint256 s, uint256 e) private pure returns (uint256) {
        bytes32 h = _hash(m, s, e);
        if (h == keccak256("operation")) return OPERATION;
        if (h == keccak256("owner")) return OWNER;
        if (h == keccak256("recipient")) return RECIPIENT;
        if (h == keccak256("chainId")) return CHAIN;
        return 0;
    }

    function _valueOk(uint256 bit, bytes memory m, uint256 s, uint256 e, address account, string memory chainSlug)
        private
        pure
        returns (bool)
    {
        if (bit == OPERATION) return _hash(m, s, e) == keccak256("withdrawal");
        if (bit == CHAIN) return _hash(m, s, e) == keccak256(bytes(chainSlug));
        return _isAddress(m, s, e, account);
    }

    /// @dev "0x" + 40 hex digits (any case) equal to `a`
    function _isAddress(bytes memory m, uint256 s, uint256 e, address a) private pure returns (bool) {
        if (e - s != 42 || m[s] != "0" || (m[s + 1] != "x" && m[s + 1] != "X")) return false;
        uint160 v = uint160(a);
        for (uint256 k; k < 40; k++) {
            (bool ok, uint8 nib) = _nibble(m[s + 2 + k]);
            if (!ok || nib != uint8((v >> (4 * (39 - k))) & 0xf)) return false;
        }
        return true;
    }

    function _nibble(bytes1 c) private pure returns (bool, uint8) {
        uint8 x = uint8(c);
        if (x >= 0x30 && x <= 0x39) return (true, x - 0x30);
        if (x >= 0x61 && x <= 0x66) return (true, x - 0x57);
        if (x >= 0x41 && x <= 0x46) return (true, x - 0x37);
        return (false, 0);
    }

    function _hash(bytes memory m, uint256 s, uint256 e) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            h := keccak256(add(add(m, 32), s), sub(e, s))
        }
    }
}
