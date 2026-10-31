//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of Swift project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import XCTest

@_spi(Essentials) @_spi(ProtocolProvider) @testable import SwiftNetwork

#if IMPORT_CRYPTO && !NETWORK_NO_SWIFT_QUIC
#if canImport(SwiftTLS)

#if EXPORT_SWIFTTLS
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) import SwiftTLS
#else
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) @_weakLinked internal import SwiftTLS
#endif

#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(Crypto)
import Crypto
#endif

/// The TLS part of `QUICConnectionCore.Configuration`, which takes SwiftTLS's options, and the
/// SwiftNetwork TLS protocol options it can still be built from.
@available(Network 0.1.0, *)
final class QUICConnectionCoreConfigurationTests: XCTestCase {
    /// A client configured with SwiftTLS's options alone, as a driver without SwiftNetwork does,
    /// connects to a server configured with SwiftNetwork's.
    func testAClientConfiguredWithSwiftTLSOptionsConnects() {
        let serverKey = P256.Signing.PrivateKey()
        var serverTLS = SwiftTLSProtocol.Options()
        serverTLS.applicationProtocols = ["qsm-test"]
        serverTLS.rawPrivateKey = [UInt8](serverKey.rawRepresentation)
        var pair = LockstepPair(serverTLSOptions: serverTLS)

        var tls = SwiftTLSOptions()
        tls.applicationProtocols = ["qsm-test"]
        tls.serverName = "quic-test.local"
        tls.trustedRawPublicKeyCertificates = [[UInt8](serverKey.publicKey.derRepresentation)]
        tls.keyExchangeGroup = .x25519
        pair.client = QUICConnectionCore(
            clientWith: QUICConnectionCore.Configuration(tls: tls),
            localConnectionID: QUICConnectionID(8),
            destinationConnectionID: QUICConnectionID(8),
            now: pair.now
        )
        pair.exchange()
        XCTAssertTrue(pair.clientEvents.contains(.connected), "client events: \(pair.clientEvents)")
        XCTAssertTrue(pair.serverEvents.contains(.connected), "server events: \(pair.serverEvents)")
        XCTAssertTrue(pair.client.isHandshakeConfirmed)
    }

    /// The SwiftNetwork TLS protocol options of a configuration carry everything over: the
    /// SwiftTLS options, including the key exchange group `SwiftTLSProtocol.Options()` picks, and
    /// the resumed transport parameters.
    func testATLSProtocolConfigurationKeepsItsOptions() {
        var options = SwiftTLSProtocol.Options()
        options.serverName = "quic-test.local"
        options.enableEarlyData = true
        options.resumedQUICTransportParameters = [1, 2, 3]
        var configuration = QUICConnectionCore.Configuration(tlsOptions: options)
        XCTAssertEqual(configuration.tls.serverName, "quic-test.local")
        XCTAssertTrue(configuration.tls.enableEarlyData)
        XCTAssertTrue(configuration.tls.keyExchangeGroup == .x25519)
        XCTAssertEqual(configuration.resumedTransportParameters, [1, 2, 3])

        configuration.tlsOptions.applicationProtocols = ["qsm-test"]
        XCTAssertEqual(configuration.tls.applicationProtocols, ["qsm-test"])
        XCTAssertEqual(configuration.tls.serverName, "quic-test.local")
        XCTAssertTrue(configuration.tls.keyExchangeGroup == .x25519)
        XCTAssertEqual(configuration.tlsOptions.resumedQUICTransportParameters, [1, 2, 3])

        configuration.resumedTransportParameters = nil
        XCTAssertNil(configuration.tlsOptions.resumedQUICTransportParameters)
    }
}

#endif
#endif
