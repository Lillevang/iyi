# TLS observability and explicit trust: discussion draft

This is a proposal for a few generic TLS primitives useful to certificate
inventory, monitoring and diagnostics tools. It is not a request for scanner
or application-specific behavior in the standard library. The first slice
(exact explicit leaf anchors) has experimental code in this branch; the
other items below are design proposals, not implemented features.

## Implemented experiment: exact explicit leaf anchor

A configured trust store may intentionally contain a particular non-CA
certificate, rather than a CA certificate issuing the peer's certificate.
A typical example is a private TLS endpoint whose public leaf certificate
has been distributed out of band to its clients. Go's X.509 verifier can
build a one-element chain when that exact certificate is in the caller's
root pool; OpenSSL can terminate a path at an explicitly trusted
certificate with partial-chain verification.

The proposed opt-in `X509.verify(..., allow_leaf_anchor: true)` recognizes
the exact DER certificate in the caller's root array as a direct trust anchor.
`TlsConfig.allow_leaf_anchor = true` applies this only when `roots` is
explicitly configured (never to the system trust store). The default is
false, preserving existing behavior. This is not a hostname, signature or
trust verification bypass: the ordinary leaf time, name, EKU, key-strength,
critical-extension and distrust checks remain; the peer must still prove
possession of the private key during TLS. A distinct certificate with the same
subject and public key is not the pinned certificate.

A valid ordinary CA path takes precedence over exact leaf anchoring. Direct
leaf trust is a fallback only after ordinary path search fails without
exceeding the security resource bounds.

An explicitly anchored leaf has no issuer path to authenticate its certificate
signature: trust rests on the exact certificate supplied by the caller. The
verified path has one certificate and no artificial root. With that path,
a stapled OCSP response cannot be checked against an authenticated issuer, so
the experiment fails closed; must-staple and require_staple rules still apply.
The option is copied by `dup` and included in authentication-policy comparison
for pooled connections and tickets.

Security test cases: same subject/key but different DER, expired or future
certificate, wrong hostname, wrong EKU, unhandled critical extension, explicit
distrust, TLS key usage without digitalSignature, malformed CertificateVerify,
missing required staple, presented staple with no authenticated issuer, and
changing the leaf-anchor option after obtaining a cached ticket. Normal CA
paths and default CA-only behavior should remain unchanged; a mixed leaf/CA
trust bundle should return the valid CA path.

## Proposed: expose the exact peer-presented certificate list

Add an observation such as `TlsClient#presented_certificates`. It should be
the actual certificate list in wire order, without local trust anchors being
inserted by path construction. Keep `peer_certificates` meaning the
authenticated, constructed path. Resumption without a Certificate message
must not claim to have newly received a list.

Tests: a server sends only a leaf with a local root, or leaf/intermediate
while the client supplies the root; the presented list has the exact DER
and order, while the verified list can have more certificates. Test both
versions and resumed connections.

## Proposed: retain evidence on a rejected handshake

When a complete Certificate message has been parsed, expose its presented
certificates on the returned `TlsError` even if authentication or a later
handshake step fails. This is explicitly *unauthenticated evidence*, not a
trusted identity or usable TLS connection. No failure should return a usable
connection. Failures before a complete Certificate message have no such
evidence. The peer must still receive the alert where appropriate and the
socket must close as before.

Tests: wrong name, expired/future, untrusted certificate, invalid peer
signature and later handshake failure all remain failures with the received
list; malformed/incomplete pre-certificate handshakes lack a complete list.
Ensure the same invariants for TLS 1.2 and 1.3.

## Proposed: explicit upper TLS version bound

`TlsConfig.max_version` defaulting to TLS 1.3 would allow testing a TLS 1.2-only
offer. The ClientHello and server selection must obey the configured range;
reject an invalid range before sending anything. Keep the existing default
offer and forbid TLS 1.0/1.1. Preserve the setting in `dup`, and ensure session
and connection reuse never ignores a narrowed range.

Tests: pin 1.2 or 1.3 to dual-version and single-version targets, reject
out-of-range versions, maintain downgrade and ECH rules, and verify reuse
under the same configuration versus changed bounds.

## Proposed: explicit ordered named-group offer

An optional ordered list of supported named groups, default nil (existing
offer unchanged), would permit separately observing hybrid and classical
key exchange. Accept only implemented groups. Define interaction with the
existing post_quantum toggle, supported_groups, key shares, HelloRetryRequest,
and ECH; reject a selected or retried group not offered. Account for TLS 1.2
versus 1.3 applicability. Copy the policy and include it in connection/ticket
reuse decisions. Do not equate handshake failure to unsupported peer capability.

Tests: explicit X25519MLKEM768 to a hybrid-capable peer, classical groups
individually, disallowed selection and HRR, version constraints, ECH and
resumption. Preserve default interoperability and existing security tests.

## Running the experiment

The added synthetic regression uses the existing scripted TLS server and
Python cryptography (no external endpoints). From a compatible upstream
checkout:

    IYI_PATH=src iyi build --release bench/std_tls_leaf_anchor_exercise.iyi -o /tmp/leaf-anchors
    python3 bench/std_tls_leaf_anchor_exercise.py /tmp/leaf-anchors -v

These tests complement rather than replace the upstream X.509/TLS gates.
The draft was exercised with the official 0.22.0 release compiler and
released stdlib/prelude, substituting the exact changed X.509 and TLS
modules from the current upstream snapshot. A full checkout of current
master needs a compiler supporting its newer primitive annotations; full
master compiler and cross-platform gates have not been verified. This is
discussion code, not a released change.
