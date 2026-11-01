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

    // MARK: Routing header

    private static func routingHeader(
        _ datagram: [UInt8],
        shortHeaderLength: Int = 8
    ) -> QUICStatelessPackets.RoutingHeader? {
        QUICStatelessPackets.routingHeader(
            datagram.span.bytes,
            shortHeaderDestinationConnectionIDLength: shortHeaderLength
        )
    }

    private static let destination: [UInt8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    private static let source: [UInt8] = [0xaa, 0xbb, 0xcc, 0xdd]

    /// A long header packet with `firstByte`, `version`, the connection IDs above and `rest`,
    /// padded to `length` bytes. The header up to `rest` is 19 bytes long.
    private static func longHeaderPacket(
        _ firstByte: UInt8,
        version: UInt32 = QUICVersion.v1.rawValue,
        rest: [UInt8] = [],
        length: Int = 1200
    ) -> [UInt8] {
        var packet = [firstByte]
        packet += withUnsafeBytes(of: version.bigEndian) { Array($0) }
        packet += [UInt8(Self.destination.count)] + Self.destination
        packet += [UInt8(Self.source.count)] + Self.source
        packet += rest
        packet += [UInt8](repeating: 0x5a, count: max(0, length - packet.count))
        return packet
    }

    /// The client's Initial, and the one it sends again after a Retry: the routing header has the
    /// connection IDs, and the token once there is one.
    func testTheRoutingHeaderOfAClientInitialHasItsToken() throws {
        var pair = LockstepPair()
        let first = try XCTUnwrap(LockstepPair.drain(&pair.client, now: pair.now).first)
        let ids = LockstepPair.connectionIDs(ofInitial: first)
        let header = try XCTUnwrap(Self.routingHeader(first))
        XCTAssertEqual(header.packetType, .initial)
        XCTAssertTrue(header.isLongHeader)
        XCTAssertEqual(header.firstByte, first[0])
        XCTAssertEqual(header.version, QUICVersion.v1.rawValue)
        XCTAssertEqual(header.destinationConnectionID, ids.destination)
        XCTAssertEqual(header.sourceConnectionID, ids.source)
        XCTAssertEqual(header.token, [])

        let retrySourceConnectionID = QUICConnectionID(8)
        let token = [UInt8](repeating: 0x5a, count: 100)
        Self.deliver(
            try XCTUnwrap(
                QUICStatelessPackets.retry(
                    version: .v1,
                    destinationConnectionID: ids.source,
                    sourceConnectionID: retrySourceConnectionID,
                    originalDestinationConnectionID: ids.destination,
                    token: token
                )
            ),
            to: &pair.client,
            now: pair.now
        )
        let second = try XCTUnwrap(LockstepPair.drain(&pair.client, now: pair.now).first)
        let secondHeader = try XCTUnwrap(Self.routingHeader(second))
        XCTAssertEqual(secondHeader.packetType, .initial)
        XCTAssertEqual(secondHeader.destinationConnectionID, retrySourceConnectionID)
        XCTAssertEqual(secondHeader.sourceConnectionID, ids.source)
        // After a two-byte length.
        XCTAssertEqual(secondHeader.token, token)

        // Bytes before the datagram, as in a buffer whose reader index isn't zero, aren't read.
        let atAnOffset = ([0xc0, 0x00, 0x00, 0x00, 0x01] + second).withUnsafeBytes { buffer in
            QUICStatelessPackets.routingHeader(
                UnsafeRawBufferPointer(rebasing: buffer[5...]).bytes,
                shortHeaderDestinationConnectionIDLength: 8
            )
        }
        XCTAssertEqual(atAnOffset, secondHeader)
    }

    func testTheRoutingHeaderOfARetryHasItsTokenWithoutTheTag() throws {
        let sourceConnectionID = try XCTUnwrap(QUICConnectionID([0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5]))
        for token in [Array("token".utf8), []] {
            let retry = try XCTUnwrap(
                QUICStatelessPackets.retry(
                    version: .v1,
                    destinationConnectionID: try XCTUnwrap(QUICConnectionID([])),
                    sourceConnectionID: sourceConnectionID,
                    originalDestinationConnectionID: try XCTUnwrap(QUICConnectionID(Self.destination)),
                    token: token,
                    unusedBits: 0x0f
                )
            )
            let header = try XCTUnwrap(Self.routingHeader(retry))
            XCTAssertEqual(header.packetType, .retry)
            XCTAssertEqual(header.firstByte, 0xff)
            XCTAssertEqual(header.destinationConnectionID, try XCTUnwrap(QUICConnectionID([])))
            XCTAssertEqual(header.sourceConnectionID, sourceConnectionID)
            XCTAssertEqual(header.token, token)
        }
    }

    /// Handshake and 0-RTT packets have no token, whatever follows their connection IDs.
    func testTheRoutingHeadersOfHandshakeAnd0RTTPacketsHaveNoToken() throws {
        let packets: [(UInt8, QUICStatelessPackets.RoutingHeader.PacketType)] = [(0xe3, .handshake), (0xd0, .zeroRTT)]
        for (firstByte, packetType) in packets {
            let header = try XCTUnwrap(
                Self.routingHeader(Self.longHeaderPacket(firstByte, rest: [0x05, 1, 2, 3, 4, 5]))
            )
            XCTAssertEqual(header.packetType, packetType)
            XCTAssertEqual(header.version, QUICVersion.v1.rawValue)
            XCTAssertEqual(header.destinationConnectionID, try XCTUnwrap(QUICConnectionID(Self.destination)))
            XCTAssertEqual(header.sourceConnectionID, try XCTUnwrap(QUICConnectionID(Self.source)))
            XCTAssertEqual(header.token, [])
        }
    }

    /// A short header has the destination connection ID of the given length, and no version or
    /// source connection ID.
    func testTheRoutingHeaderOfAShortHeader() throws {
        let packet: [UInt8] = [0x5f] + Self.destination + [UInt8](repeating: 0x5a, count: 30)
        let header = try XCTUnwrap(Self.routingHeader(packet))
        XCTAssertEqual(header.packetType, .oneRTT)
        XCTAssertFalse(header.isLongHeader)
        XCTAssertEqual(header.firstByte, 0x5f)
        XCTAssertNil(header.version)
        XCTAssertEqual(header.destinationConnectionID, try XCTUnwrap(QUICConnectionID(Self.destination)))
        XCTAssertNil(header.sourceConnectionID)
        XCTAssertEqual(header.token, [])

        let empty = try XCTUnwrap(Self.routingHeader(packet, shortHeaderLength: 0))
        XCTAssertEqual(empty.destinationConnectionID, try XCTUnwrap(QUICConnectionID([])))
        let longest = try XCTUnwrap(Self.routingHeader(packet, shortHeaderLength: 20))
        XCTAssertEqual(longest.destinationConnectionID, try XCTUnwrap(QUICConnectionID(Array(packet[1...20]))))

        // A connection ID can't be longer than 20 bytes, and the fixed bit is one.
        XCTAssertNil(Self.routingHeader(packet, shortHeaderLength: 21))
        XCTAssertNil(Self.routingHeader(packet, shortHeaderLength: -1))
        XCTAssertNil(Self.routingHeader([0x1f] + packet.dropFirst()))
    }

    /// A Version Negotiation packet is one whatever its first byte says, and has no token.
    func testTheRoutingHeaderOfAVersionNegotiation() throws {
        var packet = QUICStatelessPackets.versionNegotiation(
            destinationConnectionID: try XCTUnwrap(QUICConnectionID(Self.destination)),
            sourceConnectionID: try XCTUnwrap(QUICConnectionID(Self.source))
        )
        for firstByte: UInt8 in [0x80, 0xff, 0xc0] {
            packet[0] = firstByte
            let header = try XCTUnwrap(Self.routingHeader(packet))
            XCTAssertEqual(header.packetType, .versionNegotiation)
            XCTAssertEqual(header.version, 0)
            XCTAssertEqual(header.destinationConnectionID, try XCTUnwrap(QUICConnectionID(Self.destination)))
            XCTAssertEqual(header.sourceConnectionID, try XCTUnwrap(QUICConnectionID(Self.source)))
            XCTAssertEqual(header.token, [])
        }
    }

    /// Of a version other than 1, only the version and the connection IDs are read: what would be
    /// an Initial whose token length runs past the end in version 1 still has a header, for a
    /// Version Negotiation to answer.
    func testTheRoutingHeaderOfAnUnsupportedVersion() throws {
        let rest: [UInt8] = [0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        let header = try XCTUnwrap(
            Self.routingHeader(
                Self.longHeaderPacket(0xc0, version: QUICVersion.negotiationPattern.rawValue, rest: rest)
            )
        )
        XCTAssertEqual(header.packetType, .unsupportedVersion)
        XCTAssertEqual(header.version, QUICVersion.negotiationPattern.rawValue)
        XCTAssertEqual(header.destinationConnectionID, try XCTUnwrap(QUICConnectionID(Self.destination)))
        XCTAssertEqual(header.sourceConnectionID, try XCTUnwrap(QUICConnectionID(Self.source)))
        XCTAssertEqual(header.token, [])
        XCTAssertNil(Self.routingHeader(Self.longHeaderPacket(0xc0, rest: rest)))
    }

    func testARoutingHeaderNeedsTwentyOneBytesAndAllItsFields() throws {
        // 21 bytes are enough for a Handshake packet's 19-byte header, 20 aren't.
        let handshake = Self.longHeaderPacket(0xe0, length: 21)
        XCTAssertNotNil(Self.routingHeader(handshake))
        XCTAssertNil(Self.routingHeader(Array(handshake.prefix(20))))
        XCTAssertNil(Self.routingHeader([]))
        XCTAssertNotNil(Self.routingHeader([0x40] + [UInt8](repeating: 1, count: 20), shortHeaderLength: 20))

        // The source connection ID runs past the end.
        var truncated: [UInt8] = [0xe0, 0x00, 0x00, 0x00, 0x01, 0x08] + Self.destination + [0x14]
        truncated += [UInt8](repeating: 0x5a, count: 19)
        XCTAssertNil(Self.routingHeader(truncated))
        XCTAssertNotNil(Self.routingHeader(truncated + [0x5a]))
        // The connection IDs of a long header are at most 20 bytes long.
        var tooLong: [UInt8] = [0xe0, 0x00, 0x00, 0x00, 0x01, 0x15] + [UInt8](repeating: 1, count: 21) + [0x00]
        tooLong += [UInt8](repeating: 0x5a, count: 100)
        XCTAssertNil(Self.routingHeader(tooLong))
        // An Initial's token of 15 bytes, after a two-byte length, runs past the end.
        XCTAssertNotNil(Self.routingHeader(Self.longHeaderPacket(0xc0, rest: [0x40, 0x0f], length: 36)))
        XCTAssertNil(Self.routingHeader(Self.longHeaderPacket(0xc0, rest: [0x40, 0x0f], length: 35)))
        // An Initial's four-byte token length runs past the end.
        let lengthAtTheEnd: [UInt8] =
            [0xc0, 0x00, 0x00, 0x00, 0x01, 0x09] + [UInt8](repeating: 1, count: 9) + [0x04] + Self.source + [0x80]
        XCTAssertEqual(lengthAtTheEnd.count, 21)
        XCTAssertNil(Self.routingHeader(lengthAtTheEnd))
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
