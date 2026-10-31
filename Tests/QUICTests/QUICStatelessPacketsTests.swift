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

#if IMPORT_CRYPTO && !NETWORK_NO_SWIFT_QUIC && canImport(SwiftTLS)

// Only the SPI a driver outside SwiftNetwork has: no SwiftNetwork, no `@testable`.
@_spi(Essentials) @_spi(ProtocolProvider) import QUICStateMachine

#if EXPORT_SWIFTTLS
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) import SwiftTLS
#else
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) @_weakLinked internal import SwiftTLS
#endif

/// The Version Negotiation and Retry packets a server builds with `QUICStatelessPackets`.
@available(Network 0.1.0, *)
final class QUICStatelessPacketsTests: XCTestCase {
    private static func deliver(_ datagram: [UInt8], to machine: inout QUICConnectionCore, now: NetworkClock.Instant) {
        var datagram = datagram
        var span = datagram.mutableSpan
        machine.receive(&span, now: now)
    }

    private static func version(ofInitial datagram: [UInt8]) -> UInt32 {
        datagram[1..<5].reduce(0) { $0 << 8 | UInt32($1) }
    }

    // MARK: Version Negotiation

    func testAVersionNegotiationListsVersion1AndAReservedVersion() throws {
        let packet = QUICStatelessPackets.versionNegotiation(
            destinationConnectionID: try XCTUnwrap(QUICConnectionID([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])),
            sourceConnectionID: try XCTUnwrap(QUICConnectionID([0xaa, 0xbb, 0xcc, 0xdd]))
        )
        XCTAssertEqual(
            packet,
            [
                0x80,  // Long header, unused bits zero
                0x00, 0x00, 0x00, 0x00,  // Version
                0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,  // DCID
                0x04, 0xaa, 0xbb, 0xcc, 0xdd,  // SCID
                0x00, 0x00, 0x00, 0x01,  // QUIC v1
                0x1a, 0x2a, 0x3a, 0x4a,  // Reserved version
            ]
        )
    }

    func testAVersionNegotiationListsTheGivenVersions() throws {
        let packet = QUICStatelessPackets.versionNegotiation(
            destinationConnectionID: try XCTUnwrap(QUICConnectionID([])),
            sourceConnectionID: try XCTUnwrap(QUICConnectionID([0x01])),
            supportedVersions: [.negotiationPattern, .v1]
        )
        XCTAssertEqual(
            packet,
            [0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x1a, 0x2a, 0x3a, 0x4a, 0x00, 0x00, 0x00, 0x01]
        )
    }

    /// A client that starts with a reserved version moves to version 1, the one version it
    /// supports of those the server lists, and connects.
    func testAClientConnectsAfterAVersionNegotiation() throws {
        var configuration = QUICConnectionCore.Configuration(tls: SwiftTLSOptions())
        configuration.clientInitialVersion = QUICVersion.negotiationPattern.rawValue
        var pair = LockstepPair(clientConfiguration: configuration)
        let first = try XCTUnwrap(LockstepPair.drain(&pair.client, now: pair.now).first)
        XCTAssertEqual(Self.version(ofInitial: first), QUICVersion.negotiationPattern.rawValue)
        let ids = LockstepPair.connectionIDs(ofInitial: first)
        Self.deliver(
            QUICStatelessPackets.versionNegotiation(
                destinationConnectionID: ids.source,
                sourceConnectionID: ids.destination
            ),
            to: &pair.client,
            now: pair.now
        )
        pair.toServer = LockstepPair.drain(&pair.client, now: pair.now)
        XCTAssertEqual(Self.version(ofInitial: try XCTUnwrap(pair.toServer.first)), QUICVersion.v1.rawValue)
        pair.exchange()
        XCTAssertTrue(pair.clientEvents.contains(.connected), "client events: \(pair.clientEvents)")
        XCTAssertTrue(pair.serverEvents.contains(.connected), "server events: \(pair.serverEvents)")
    }
}

#endif
