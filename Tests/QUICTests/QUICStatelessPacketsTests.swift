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

/// The Version Negotiation, Retry and Stateless Reset packets an endpoint builds with
/// `QUICStatelessPackets`.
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

    // MARK: Retry

    /// RFC 9001 Appendix A.4.
    func testARetryIsTheSampleRetryOfRFC9001() throws {
        let packet = QUICStatelessPackets.retry(
            version: .v1,
            destinationConnectionID: try XCTUnwrap(QUICConnectionID([])),
            sourceConnectionID: try XCTUnwrap(QUICConnectionID([0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5])),
            originalDestinationConnectionID: try XCTUnwrap(
                QUICConnectionID([0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08])
            ),
            token: Array("token".utf8),
            unusedBits: 0x0f
        )
        XCTAssertEqual(
            packet,
            [
                0xff,  // First byte
                0x00, 0x00, 0x00, 0x01,  // Version
                0x00,  // DCID
                0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,  // SCID
                0x74, 0x6f, 0x6b, 0x65, 0x6e,  // Token
                0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82,  // Retry Integrity Tag
                0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
            ]
        )
    }

    /// The client follows the Retry: it sends its Initial again, to the Retry's connection ID and
    /// with its token, and connects to a server that knows it sent the Retry.
    func testAClientConnectsAfterARetry() throws {
        var pair = LockstepPair()
        let first = try XCTUnwrap(LockstepPair.drain(&pair.client, now: pair.now).first)
        let ids = LockstepPair.connectionIDs(ofInitial: first)
        let retrySourceConnectionID = QUICConnectionID(8)
        let token = [UInt8](repeating: 0x5a, count: 40)
        let retry = try XCTUnwrap(
            QUICStatelessPackets.retry(
                version: .v1,
                destinationConnectionID: ids.source,
                sourceConnectionID: retrySourceConnectionID,
                originalDestinationConnectionID: ids.destination,
                token: token
            )
        )
        Self.deliver(retry, to: &pair.client, now: pair.now)
        XCTAssertEqual(pair.client.retrySourceConnectionID, retrySourceConnectionID)
        XCTAssertEqual(pair.client.initialToken, token)

        pair.toServer = LockstepPair.drain(&pair.client, now: pair.now)
        let second = try XCTUnwrap(pair.toServer.first)
        let secondIDs = LockstepPair.connectionIDs(ofInitial: second)
        XCTAssertEqual(secondIDs.destination, retrySourceConnectionID)
        XCTAssertEqual(secondIDs.source, ids.source)
        // The token follows the connection IDs, after its one-byte length.
        let tokenOffset = 7 + secondIDs.destination.length + secondIDs.source.length
        XCTAssertEqual(Int(second[tokenOffset]), token.count)
        XCTAssertEqual(Array(second[(tokenOffset + 1)..<(tokenOffset + 1 + token.count)]), token)

        pair.server = QUICConnectionCore(
            serverWith: pair.serverConfiguration,
            localConnectionID: retrySourceConnectionID,
            originalDestinationConnectionID: ids.destination,
            peerConnectionID: ids.source,
            retrySourceConnectionID: retrySourceConnectionID,
            now: pair.now
        )
        pair.exchange()
        XCTAssertTrue(pair.clientEvents.contains(.connected), "client events: \(pair.clientEvents)")
        XCTAssertTrue(pair.serverEvents.contains(.connected), "server events: \(pair.serverEvents)")
        XCTAssertNil(pair.client.closeReason)
    }

    // MARK: Stateless Reset

    private static let resetToken: [UInt8] = Array(0x30..<0x40)

    func testAStatelessResetLooksLikeAShortHeaderAndEndsInTheToken() throws {
        let token = try XCTUnwrap(QUICStatelessResetToken(Self.resetToken))
        var generator = SplitMixGenerator(seed: 1)
        for triggeringPacketLength in [22, 23, 30, 38, 39, 40, 1200, 65527] {
            let packet = try XCTUnwrap(
                QUICStatelessPackets.statelessReset(
                    token: token,
                    triggeringPacketLength: triggeringPacketLength,
                    using: &generator
                ),
                "no reset for \(triggeringPacketLength) bytes"
            )
            // Shorter than the packet it answers, and at most 38 bytes.
            XCTAssertEqual(packet.count, min(38, triggeringPacketLength - 1), "for \(triggeringPacketLength) bytes")
            XCTAssertEqual(packet[0] & 0xc0, 0x40, "short header form and fixed bit")
            XCTAssertEqual(Array(packet.suffix(16)), Self.resetToken)
        }
    }

    func testThereIsNoStatelessResetForAPacketOf21BytesOrLess() throws {
        let token = try XCTUnwrap(QUICStatelessResetToken(Self.resetToken))
        for triggeringPacketLength in [Int.min, -1, 0, 1, 20, 21] {
            XCTAssertNil(
                QUICStatelessPackets.statelessReset(token: token, triggeringPacketLength: triggeringPacketLength),
                "for \(triggeringPacketLength) bytes"
            )
        }
        // The shortest reset a peer looks for.
        let shortest = QUICStatelessPackets.statelessReset(token: token, triggeringPacketLength: 22)
        XCTAssertEqual(shortest?.count, 21)
    }

    func testTheUnpredictableBytesComeFromTheGenerator() throws {
        let token = try XCTUnwrap(QUICStatelessResetToken(Self.resetToken))
        func reset(seed: UInt64) -> [UInt8]? {
            var generator = SplitMixGenerator(seed: seed)
            return QUICStatelessPackets.statelessReset(token: token, triggeringPacketLength: 1200, using: &generator)
        }
        XCTAssertEqual(reset(seed: 7), reset(seed: 7))
        XCTAssertNotEqual(reset(seed: 7), reset(seed: 8))
        // The first byte keeps six unpredictable bits.
        let firstBytes = Set((0..<64).compactMap { reset(seed: $0)?.first })
        XCTAssertGreaterThan(firstBytes.count, 16)
        XCTAssertTrue(firstBytes.allSatisfy { $0 & 0xc0 == 0x40 })
    }

    /// The unpredictable bytes after the first take every value, 0xff included.
    func testTheUnpredictableBytesTakeEveryValue() throws {
        let token = try XCTUnwrap(QUICStatelessResetToken(Self.resetToken))
        var generator = SplitMixGenerator(seed: 42)
        var values = Set<UInt8>()
        for _ in 0..<1000 {
            let packet = try XCTUnwrap(
                QUICStatelessPackets.statelessReset(token: token, triggeringPacketLength: 1200, using: &generator)
            )
            values.formUnion(packet[1..<(packet.count - 16)])
        }
        XCTAssertTrue(values.contains(0xff))
        XCTAssertEqual(values.count, 256)
    }

    /// A client whose server lost its state ends the connection on the server's reset, down to
    /// the shortest one.
    func testAClientRecognisesAStatelessReset() throws {
        let token = try XCTUnwrap(QUICStatelessResetToken(Self.resetToken))
        for triggeringPacketLength in [22, 1200] {
            var serverConfiguration = QUICConnectionCore.Configuration(tls: SwiftTLSOptions())
            serverConfiguration.statelessResetToken = token
            var pair = LockstepPair(serverConfiguration: serverConfiguration)
            pair.exchange()
            XCTAssertTrue(pair.clientEvents.contains(.connected), "client events: \(pair.clientEvents)")
            let reset = try XCTUnwrap(
                QUICStatelessPackets.statelessReset(token: token, triggeringPacketLength: triggeringPacketLength)
            )
            Self.deliver(reset, to: &pair.client, now: pair.now)
            XCTAssertEqual(pair.client.closeReason, .statelessReset, "for \(triggeringPacketLength) bytes")
            XCTAssertTrue(LockstepPair.drain(&pair.client, now: pair.now).isEmpty, "a reset connection sends nothing")
        }
    }
}

/// SplitMix64, for unpredictable bytes that repeat from test run to test run.
private struct SplitMixGenerator: RandomNumberGenerator {
    var state: UInt64

    init(seed: UInt64) {
        self.state = seed
    }

    mutating func next() -> UInt64 {
        self.state &+= 0x9e37_79b9_7f4a_7c15
        var z = self.state
        z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
        z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
        return z ^ (z >> 31)
    }
}

#endif
