// The Secure Enclave half of burrowkey-se. Compiled by build.rs into a static
// library and called from src/ffi.rs. Keep the surface tiny: plain C
// functions taking pointers and lengths and returning a status code.
//
// What crosses the boundary: Secure Enclave key blobs (`dataRepresentation`,
// not secret by itself: only this Mac's enclave can use it), P-256 public
// keys, and the 32-byte ECDH shared secret. Plaintext never enters Swift; the
// HKDF and the AEAD run in Rust.
//
// Every pointer argument must be valid for the stated length for the
// duration of the call; that contract is the Rust side's (see src/ffi.rs).
// No function keeps a caller pointer after it returns.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Status codes. Keep in sync with `Status` in src/ffi.rs.
private let BK_OK: Int32 = 0
private let BK_NO_SECURE_ENCLAVE: Int32 = 1
private let BK_KEY_INVALID: Int32 = 2
private let BK_AUTH_REQUIRED: Int32 = 3
private let BK_USER_CANCEL: Int32 = 4
private let BK_SYSTEM_CANCEL: Int32 = 5
private let BK_AUTH_FAILED: Int32 = 6
private let BK_NOT_INTERACTIVE: Int32 = 7
private let BK_BIOMETRY_NOT_AVAILABLE: Int32 = 8
private let BK_BIOMETRY_NOT_ENROLLED: Int32 = 9
private let BK_BIOMETRY_LOCKOUT: Int32 = 10
private let BK_PASSCODE_NOT_SET: Int32 = 11
private let BK_USER_FALLBACK: Int32 = 12
private let BK_INVALID_CONTEXT: Int32 = 13
private let BK_BAD_INPUT: Int32 = 14
private let BK_BUFFER_TOO_SMALL: Int32 = 15
private let BK_TIMEOUT: Int32 = 16
private let BK_OTHER: Int32 = 17

// Error domains reported next to a status, for diagnostics only.
private let DOMAIN_NONE: Int32 = 0
private let DOMAIN_LA: Int32 = 1
private let DOMAIN_CTK: Int32 = 2
private let DOMAIN_OSSTATUS: Int32 = 3
private let DOMAIN_CRYPTOKIT: Int32 = 4
private let DOMAIN_OTHER: Int32 = 5

private let PUB_LEN = 65  // X9.63 uncompressed P-256 point
private let SECRET_LEN = 32
private let MAX_REP = 4096
// A probe never prompts, so anything slower than this is a stuck daemon:
// a malformed key blob can crash ctkd and leave the caller waiting forever
// on its XPC reply (observed on macOS 27).
private let PROBE_TIMEOUT: Double = 10

private struct Outcome {
    var status: Int32
    var domain: Int32 = DOMAIN_NONE
    var code: Int64 = 0
}

/// Maps an error from CryptoKit, CryptoTokenKit, LocalAuthentication or
/// Security to a status. A LocalAuthentication error anywhere in the
/// underlying-error chain wins: it says what happened at the prompt.
private func classify(_ error: Error) -> Outcome {
    var chain: [NSError] = []
    var next: NSError? = error as NSError
    while let e = next, chain.count < 4 {
        chain.append(e)
        next = e.userInfo[NSUnderlyingErrorKey] as? NSError
    }
    if let la = chain.first(where: { $0.domain == LAErrorDomain }) {
        let s: Int32
        switch la.code {
        case -1: s = BK_AUTH_FAILED  // authenticationFailed
        case -2: s = BK_USER_CANCEL  // userCancel
        case -3: s = BK_USER_FALLBACK  // userFallback
        case -4, -9: s = BK_SYSTEM_CANCEL  // systemCancel, appCancel
        case -5: s = BK_PASSCODE_NOT_SET  // passcodeNotSet
        case -6, -11, -12: s = BK_BIOMETRY_NOT_AVAILABLE  // notAvailable, notPaired, disconnected
        case -7: s = BK_BIOMETRY_NOT_ENROLLED  // biometryNotEnrolled
        case -8: s = BK_BIOMETRY_LOCKOUT  // biometryLockout
        case -10: s = BK_INVALID_CONTEXT  // invalidContext
        case -1004: s = BK_NOT_INTERACTIVE  // notInteractive
        default: s = BK_OTHER
        }
        return Outcome(status: s, domain: DOMAIN_LA, code: Int64(la.code))
    }
    let top = chain[0]
    if top.domain == "CryptoTokenKit" {
        let s: Int32
        switch top.code {
        // corruptedData: the enclave cannot unwrap the key (another Mac, an
        // erased enclave, a damaged blob); objectNotFound; badParameter: the
        // blob does not parse as a key.
        case -3, -6, -8: s = BK_KEY_INVALID
        case -7: s = BK_NO_SECURE_ENCLAVE  // tokenNotFound
        case -4: s = BK_USER_CANCEL  // canceledByUser
        case -5: s = BK_AUTH_FAILED  // authenticationFailed
        case -9: s = BK_NOT_INTERACTIVE  // authenticationNeeded
        default: s = BK_OTHER
        }
        return Outcome(status: s, domain: DOMAIN_CTK, code: Int64(top.code))
    }
    if top.domain == NSOSStatusErrorDomain {
        let s: Int32
        switch top.code {
        case Int(errSecUserCanceled): s = BK_USER_CANCEL
        case Int(errSecAuthFailed): s = BK_AUTH_FAILED
        case Int(errSecInteractionNotAllowed): s = BK_NOT_INTERACTIVE
        case Int(errSecNotAvailable): s = BK_NO_SECURE_ENCLAVE
        case Int(errSecDecode): s = BK_KEY_INVALID
        default: s = BK_OTHER
        }
        return Outcome(status: s, domain: DOMAIN_OSSTATUS, code: Int64(top.code))
    }
    if error is CryptoKitError {
        return Outcome(status: BK_OTHER, domain: DOMAIN_CRYPTOKIT, code: Int64(top.code))
    }
    return Outcome(status: BK_OTHER, domain: DOMAIN_OTHER, code: Int64(top.code))
}

private func report(_ o: Outcome, _ domain: UnsafeMutablePointer<Int32>?,
                    _ code: UnsafeMutablePointer<Int64>?) -> Int32 {
    domain?.pointee = o.domain
    code?.pointee = o.code
    return o.status
}

/// Copies the shared secret straight from CryptoKit's storage into the
/// caller's buffer, with no intermediate `Data`.
private func copySecret(_ s: SharedSecret, _ out: UnsafeMutablePointer<UInt8>) -> Bool {
    s.withUnsafeBytes { raw in
        guard raw.count == SECRET_LEN, let base = raw.baseAddress else { return false }
        out.update(from: base.assumingMemoryBound(to: UInt8.self), count: SECRET_LEN)
        return true
    }
}

private func copyBytes(_ d: Data, _ out: UnsafeMutablePointer<UInt8>, _ len: Int) -> Bool {
    guard d.count == len else { return false }
    d.copyBytes(to: out, count: len)
    return true
}

private final class Box<T>: @unchecked Sendable {
    var value: T?
}

/// Runs `body` on another thread and gives up waiting after `seconds`. The
/// body works only on values it owns, so an abandoned run touches no caller
/// memory; its thread stays blocked until the daemon answers.
private func withTimeout<T>(_ seconds: Double, _ body: @escaping () -> T) -> T? {
    let box = Box<T>()
    let done = DispatchSemaphore(value: 0)
    DispatchQueue.global(qos: .userInitiated).async {
        box.value = body()
        done.signal()
    }
    if done.wait(timeout: .now() + seconds) == .timedOut { return nil }
    return box.value
}

@_cdecl("bk_se_available")
public func bk_se_available() -> Int32 {
    SecureEnclave.isAvailable ? 1 : 0
}

/// Creates a Secure Enclave key (no prompt), and an ephemeral software key,
/// and returns the ECDH secret between them computed with the enclave key's
/// public half only. `access`: 0 = no access control (tests only),
/// 1 = user presence, 2 = biometry (current set).
@_cdecl("bk_se_seal")
public func bk_se_seal(
    _ access: UInt8,
    _ repOut: UnsafeMutablePointer<UInt8>?, _ repCap: Int, _ repLen: UnsafeMutablePointer<Int>?,
    _ sePubOut: UnsafeMutablePointer<UInt8>?, _ ephPubOut: UnsafeMutablePointer<UInt8>?,
    _ secretOut: UnsafeMutablePointer<UInt8>?,
    _ errDomain: UnsafeMutablePointer<Int32>?, _ errCode: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let repOut, let repLen, let sePubOut, let ephPubOut, let secretOut, repCap >= 0 else {
        return BK_BAD_INPUT
    }
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    switch access {
    case 0: break
    case 1: flags.insert(.userPresence)
    case 2: flags.insert(.biometryCurrentSet)
    default: return BK_BAD_INPUT
    }
    guard SecureEnclave.isAvailable else { return BK_NO_SECURE_ENCLAVE }
    var cfError: Unmanaged<CFError>?
    guard let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfError)
    else {
        guard let e = cfError?.takeRetainedValue() else { return BK_OTHER }
        return report(classify(e), errDomain, errCode)
    }
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: control)
        let rep = key.dataRepresentation
        guard rep.count <= repCap, rep.count <= MAX_REP else { return BK_BUFFER_TOO_SMALL }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: key.publicKey)
        guard copySecret(secret, secretOut),
              copyBytes(key.publicKey.x963Representation, sePubOut, PUB_LEN),
              copyBytes(ephemeral.publicKey.x963Representation, ephPubOut, PUB_LEN)
        else {
            secretOut.update(repeating: 0, count: SECRET_LEN)
            return BK_OTHER
        }
        rep.copyBytes(to: repOut, count: rep.count)
        repLen.pointee = rep.count
        return BK_OK
    } catch {
        return report(classify(error), errDomain, errCode)
    }
}

/// Reconstructs the enclave key from `rep` and computes the ECDH secret with
/// `ephPub` inside the enclave. This is the call that prompts. `ctx` is an
/// `LAContext` from `bk_se_context_new`, or null for a fresh one.
@_cdecl("bk_se_agree")
public func bk_se_agree(
    _ ctx: UnsafeMutableRawPointer?,
    _ rep: UnsafePointer<UInt8>?, _ repLen: Int,
    _ ephPub: UnsafePointer<UInt8>?,
    _ sePubOut: UnsafeMutablePointer<UInt8>?, _ secretOut: UnsafeMutablePointer<UInt8>?,
    _ errDomain: UnsafeMutablePointer<Int32>?, _ errCode: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let rep, let ephPub, let sePubOut, let secretOut, repLen > 0, repLen <= MAX_REP else {
        return BK_BAD_INPUT
    }
    guard SecureEnclave.isAvailable else { return BK_NO_SECURE_ENCLAVE }
    guard let peer = try? P256.KeyAgreement.PublicKey(
        x963Representation: UnsafeBufferPointer(start: ephPub, count: PUB_LEN))
    else { return BK_BAD_INPUT }
    let context = ctx.map { Unmanaged<LAContext>.fromOpaque($0).takeUnretainedValue() } ?? LAContext()
    do {
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(bytes: rep, count: repLen), authenticationContext: context)
        let secret = try key.sharedSecretFromKeyAgreement(with: peer)
        guard copySecret(secret, secretOut),
              copyBytes(key.publicKey.x963Representation, sePubOut, PUB_LEN)
        else {
            secretOut.update(repeating: 0, count: SECRET_LEN)
            return BK_OTHER
        }
        return BK_OK
    } catch {
        return report(classify(error), errDomain, errCode)
    }
}

/// Asks the enclave whether it can use the key in `rep`, without ever
/// prompting: an ECDH with a throwaway peer under a context that forbids
/// interaction. The enclave unwraps (and so verifies) the key before it
/// checks the access control, so a key from another Mac or an erased
/// enclave fails with CryptoTokenKit -3 while a good key that needs the
/// user fails with LocalAuthentication -1004, reported as AUTH_REQUIRED.
@_cdecl("bk_se_probe")
public func bk_se_probe(
    _ rep: UnsafePointer<UInt8>?, _ repLen: Int,
    _ errDomain: UnsafeMutablePointer<Int32>?, _ errCode: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let rep, repLen > 0, repLen <= MAX_REP else { return BK_BAD_INPUT }
    guard SecureEnclave.isAvailable else { return BK_NO_SECURE_ENCLAVE }
    // Copied: an abandoned probe keeps running after this call returns.
    let data = Data(bytes: rep, count: repLen)
    let outcome = withTimeout(PROBE_TIMEOUT) { () -> Outcome in
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        do {
            let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
                dataRepresentation: data, authenticationContext: context)
            _ = try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PrivateKey().publicKey)
            return Outcome(status: BK_OK)
        } catch {
            var o = classify(error)
            if o.status == BK_NOT_INTERACTIVE { o.status = BK_AUTH_REQUIRED }
            return o
        }
    }
    return report(outcome ?? Outcome(status: BK_TIMEOUT), errDomain, errCode)
}

/// The current biometric enrollment state (a hash that changes when
/// fingerprints are added or removed). No prompt.
@_cdecl("bk_se_biometry_state")
public func bk_se_biometry_state(
    _ out: UnsafeMutablePointer<UInt8>?, _ cap: Int, _ outLen: UnsafeMutablePointer<Int>?,
    _ errDomain: UnsafeMutablePointer<Int32>?, _ errCode: UnsafeMutablePointer<Int64>?
) -> Int32 {
    guard let out, let outLen, cap >= 0 else { return BK_BAD_INPUT }
    let context = LAContext()
    defer { context.invalidate() }
    var laError: NSError?
    let usable = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &laError)
    let hash: Data?
    if #available(macOS 15.0, *) {
        hash = context.domainState.biometry.stateHash
    } else {
        hash = context.evaluatedPolicyDomainState
    }
    guard let hash, !hash.isEmpty else {
        if !usable, let laError { return report(classify(laError), errDomain, errCode) }
        return BK_BIOMETRY_NOT_ENROLLED
    }
    guard hash.count <= cap else { return BK_BUFFER_TOO_SMALL }
    hash.copyBytes(to: out, count: hash.count)
    outLen.pointee = hash.count
    return BK_OK
}

/// A retained `LAContext` whose `localizedReason` is `reason` (UTF-8). Reuse
/// it across operations so one successful authentication covers them.
@_cdecl("bk_se_context_new")
public func bk_se_context_new(_ reason: UnsafePointer<UInt8>?, _ reasonLen: Int) -> UnsafeMutableRawPointer? {
    let context = LAContext()
    if let reason, reasonLen > 0,
       let text = String(bytes: UnsafeBufferPointer(start: reason, count: reasonLen), encoding: .utf8) {
        context.localizedReason = text
    }
    return Unmanaged.passRetained(context).toOpaque()
}

private final class WeakContext: @unchecked Sendable {
    weak var value: LAContext?
    init(_ value: LAContext) { self.value = value }
}

/// Invalidates a context from `bk_se_context_new` `seconds` from now, which
/// cancels a prompt still showing then (LocalAuthentication reports
/// `appCancel`). Nothing happens if the context was freed first. A prompt
/// otherwise waits for as long as nobody answers it.
@_cdecl("bk_se_context_expire_after")
public func bk_se_context_expire_after(_ ctx: UnsafeMutableRawPointer?, _ seconds: Double) {
    guard let ctx, seconds > 0, seconds.isFinite else { return }
    let context = WeakContext(Unmanaged<LAContext>.fromOpaque(ctx).takeUnretainedValue())
    DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + seconds) {
        context.value?.invalidate()
    }
}

/// Invalidates and releases a context from `bk_se_context_new`.
@_cdecl("bk_se_context_free")
public func bk_se_context_free(_ ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    let context = Unmanaged<LAContext>.fromOpaque(ctx).takeRetainedValue()
    context.invalidate()
}
