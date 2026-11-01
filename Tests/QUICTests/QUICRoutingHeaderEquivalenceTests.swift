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
@testable import QUICStateMachine

#if IMPORT_CRYPTO && !NETWORK_NO_SWIFT_QUIC

/// `QUICConnectionUtilities.parseInboundPacket` reads datagrams with
/// `QUICStatelessPackets.routingHeader`'s parser, and returns what it returned before.
@available(Network 0.1.0, *)
final class QUICRoutingHeaderEquivalenceTests: XCTestCase {
    /// The fields of a `QUICRoutingHeader`.
    struct Fields: Equatable {
        var type: UInt8?
        var version: UInt32?
        var destinationConnectionID: QUICConnectionID?
        var sourceConnectionID: QUICConnectionID?
        var token: [UInt8]
    }

    /// `parseInboundPacket` as it was before it used `QUICStatelessPackets`, without its logs.
    static func legacyParseInboundPacket(
        _ buffer: UnsafeRawBufferPointer,
        shortHeaderDestinationCIDLength: Int?
    ) -> Fields? {
        guard buffer.count >= Constants.minimumPacketSize else {
            return nil
        }

        var dcidLength: Int = 0
        var scidLength: Int = 0
        var firstOctet: UInt8 = 0
        var rawVersion: UInt32 = 0
        var returnVersion: UInt32?
        var parsedDcidLength: UInt8 = 0
        var parsedScidLength: UInt8 = 0
        var retryToken: [UInt8] = []
        var retryPacket = false
        let result = Deserializer.deserialize(buffer.bytes) { read throws(DeserializationError) in
            try read.uint8(&firstOctet)
        }

        guard result.isValid else {
            return nil
        }

        let longHeader = (firstOctet & 0x80) != 0
        var dcidStorage = QUICConnectionIDStorage.empty
        var scidStorage = QUICConnectionIDStorage.empty
        var destinationConnectionID: QUICConnectionID?
        var sourceConnectionID: QUICConnectionID?
        let packetType = PacketParser.LongPacketTypes(value: (firstOctet & 0x30) >> 4)
        if longHeader {
            // Retry packet present
            switch packetType {
            case .retry:
                retryPacket = true
            default:
                break
            }
            let result = Deserializer.deserialize(buffer.bytes) { read throws(DeserializationError) in
                try read.uint8(&firstOctet)
                try read.uint32NetworkByteOrder(&rawVersion)
                try read.uint8(&parsedDcidLength)
                try read.connectionID(&dcidStorage, length: Int(parsedDcidLength))
                try read.uint8(&parsedScidLength)
                try read.connectionID(&scidStorage, length: Int(parsedScidLength))
                if retryPacket {
                    // Calculate the length of the retry token
                    // For firstOctet, version, and DCID length and SCID length for retry packet
                    let staticHeaderBytes =
                        MemoryLayout<UInt8>.size + MemoryLayout<UInt32>.size
                        + (2 * MemoryLayout<UInt8>.size)
                    // Header bytes plus the size of the DCID and SCID
                    let expectedLongHeaderLength =
                        UInt8(staticHeaderBytes) + parsedDcidLength + parsedScidLength
                    // Compute the length minus the header, padding, and integrity tag
                    let retryTokenLength =
                        Int(buffer.count) - Int(expectedLongHeaderLength)
                        - Int(Constants.retryTokenIntegrityTagLength)
                    if retryTokenLength > 0 {
                        try read.buffer(&retryToken, length: retryTokenLength)
                    }
                }
            }
            guard result.isValid else {
                return nil
            }
            returnVersion = rawVersion
            dcidLength = Int(parsedDcidLength)

            scidLength = Int(parsedScidLength)
            destinationConnectionID = QUICConnectionID(storage: dcidStorage, size: Int(dcidLength))
            sourceConnectionID = QUICConnectionID(storage: scidStorage, size: Int(scidLength))

        } else {  // shortheader
            // incoming destination cid must be the currently active source cid for this path
            guard let shortHeaderDestinationCIDLength = shortHeaderDestinationCIDLength else {
                return nil
            }
            let fixed = (firstOctet & 0x40) != 0
            dcidLength = shortHeaderDestinationCIDLength

            if _slowPath(!fixed) {
                return nil
            }

            let result = Deserializer.deserialize(buffer.bytes) { read throws(DeserializationError) in
                try read.uint8(&firstOctet)
                try read.connectionID(&dcidStorage, length: Int(dcidLength))
            }
            guard result.isValid else {
                return nil
            }
            destinationConnectionID = QUICConnectionID(storage: dcidStorage, size: Int(dcidLength))
        }

        return Fields(
            type: packetType?.rawValue,
            version: returnVersion,
            destinationConnectionID: destinationConnectionID,
            sourceConnectionID: sourceConnectionID,
            token: retryToken
        )
    }

    private static func parseInboundPacket(_ datagram: [UInt8], shortHeaderLength: Int?) -> Fields? {
        datagram.withUnsafeBytes { buffer in
            guard
                let header = QUICConnectionUtilities.parseInboundPacket(
                    buffer,
                    shortHeaderDestinationCIDLength: shortHeaderLength
                )
            else {
                return nil
            }
            return Fields(
                type: header.type,
                version: header.version,
                destinationConnectionID: header.destinationConnectionID,
                sourceConnectionID: header.sourceConnectionID,
                token: header.token
            )
        }
    }

    private static func legacyParseInboundPacket(_ datagram: [UInt8], shortHeaderLength: Int?) -> Fields? {
        datagram.withUnsafeBytes { buffer in
            Self.legacyParseInboundPacket(buffer, shortHeaderDestinationCIDLength: shortHeaderLength)
        }
    }

    private static func deliver(_ datagram: [UInt8], to machine: inout QUICConnectionCore, now: NetworkClock.Instant) {
        var datagram = datagram
        var span = datagram.mutableSpan
        machine.receive(&span, now: now)
    }

    /// A long header packet with `firstByte`, `version`, an 8-byte destination and a 4-byte
    /// source connection ID and `rest`, padded to `length` bytes.
    private static func longHeaderPacket(
        _ firstByte: UInt8,
        version: UInt32 = QUICVersion.v1.rawValue,
        rest: [UInt8] = [],
        length: Int = 1200
    ) -> [UInt8] {
        var packet = [firstByte]
        packet += withUnsafeBytes(of: version.bigEndian) { Array($0) }
        packet += [0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
        packet += [0x04, 0xaa, 0xbb, 0xcc, 0xdd]
        packet += rest
        packet += [UInt8](repeating: 0x5a, count: max(0, length - packet.count))
        return packet
    }

    /// Real and handmade packets of every type, whole and cut short.
    private static func corpus() throws -> [[UInt8]] {
        var packets: [[UInt8]] = []
        // A client's Initial without a token, and after a Retry with one.
        var pair = LockstepPair()
        let first = try XCTUnwrap(LockstepPair.drain(&pair.client, now: pair.now).first)
        packets.append(first)
        let ids = LockstepPair.connectionIDs(ofInitial: first)
        let retrySourceConnectionID = QUICConnectionID(8)
        let retry = try XCTUnwrap(
            QUICStatelessPackets.retry(
                version: .v1,
                destinationConnectionID: ids.source,
                sourceConnectionID: retrySourceConnectionID,
                originalDestinationConnectionID: ids.destination,
                token: [UInt8](repeating: 0x7e, count: 40)
            )
        )
        packets.append(retry)
        Self.deliver(retry, to: &pair.client, now: pair.now)
        let toServer = LockstepPair.drain(&pair.client, now: pair.now)
        packets += toServer
        // The server's Initial and Handshake packets, the client's Handshake packets, and its
        // CONNECTION_CLOSE in a 1-RTT packet.
        var server = QUICConnectionCore(
            serverWith: pair.serverConfiguration,
            localConnectionID: retrySourceConnectionID,
            originalDestinationConnectionID: ids.destination,
            peerConnectionID: ids.source,
            retrySourceConnectionID: retrySourceConnectionID,
            now: pair.now
        )
        for datagram in toServer {
            Self.deliver(datagram, to: &server, now: pair.now)
        }
        let toClient = LockstepPair.drain(&server, now: pair.now)
        packets += toClient
        for datagram in toClient {
            Self.deliver(datagram, to: &pair.client, now: pair.now)
        }
        packets += LockstepPair.drain(&pair.client, now: pair.now)
        XCTAssertTrue(pair.client.isHandshakeComplete)
        pair.client.close(errorCode: 0, isApplication: true, now: pair.now)
        packets += LockstepPair.drain(&pair.client, now: pair.now)
        // A Retry without a token, and one shorter than its tag.
        packets.append(
            try XCTUnwrap(
                QUICStatelessPackets.retry(
                    version: .v1,
                    destinationConnectionID: ids.source,
                    sourceConnectionID: QUICConnectionID(8),
                    originalDestinationConnectionID: ids.destination,
                    token: []
                )
            )
        )
        packets.append(Self.longHeaderPacket(0xf0, length: 30))
        // Handshake, 0-RTT and Initial packets with and without a token, of version 1 and others.
        for version in [QUICVersion.v1.rawValue, QUICVersion.negotiationPattern.rawValue, 0x6b33_43cf] {
            for firstByte: UInt8 in [0xc0, 0xd0, 0xe0, 0xf0, 0x80, 0xff] {
                packets.append(Self.longHeaderPacket(firstByte, version: version))
                packets.append(Self.longHeaderPacket(firstByte, version: version, rest: [0x05, 1, 2, 3, 4, 5]))
                packets.append(Self.longHeaderPacket(firstByte, version: version, rest: [0x40, 0xff]))
                packets.append(Self.longHeaderPacket(firstByte, version: version, rest: [0xbf], length: 21))
            }
        }
        // Version Negotiation packets, with every type bits.
        var versionNegotiation = QUICStatelessPackets.versionNegotiation(
            destinationConnectionID: ids.source,
            sourceConnectionID: ids.destination
        )
        for firstByte: UInt8 in [0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xff] {
            versionNegotiation[0] = firstByte
            packets.append(versionNegotiation)
        }
        // Short headers, with and without the fixed bit.
        for firstByte: UInt8 in [0x40, 0x5f, 0x70, 0x00, 0x3f] {
            packets.append([firstByte] + [UInt8](repeating: 0x42, count: 40))
        }
        // Every packet so far cut short, down to nothing.
        for packet in packets {
            for length in [0, 1, 6, 15, 20, 21, 22, 30, 40, 60] where length < packet.count {
                packets.append(Array(packet.prefix(length)))
            }
        }
        // Garbage, and real packets with bytes of their header changed.
        var generator = SplitMixGenerator(seed: 9000)
        let realPackets = packets
        for _ in 0..<2000 {
            let length = Int.random(in: 0...80, using: &generator)
            packets.append((0..<length).map { _ in UInt8.random(in: 0...UInt8.max, using: &generator) })
            var packet = realPackets.randomElement(using: &generator)!
            for _ in 0..<Int.random(in: 1...3, using: &generator) where !packet.isEmpty {
                let index = Int.random(in: 0..<min(packet.count, 40), using: &generator)
                packet[index] = UInt8.random(in: 0...UInt8.max, using: &generator)
            }
            packets.append(packet)
        }
        return packets
    }

    /// `parseInboundPacket` returns what it returned before, for every short header connection
    /// ID length, none included.
    func testParseInboundPacketReturnsWhatItDidBefore() throws {
        var parsed = 0
        for packet in try Self.corpus() {
            for length in [nil, 0, 4, 8, 20, 21] as [Int?] {
                let fields = Self.parseInboundPacket(packet, shortHeaderLength: length)
                XCTAssertEqual(
                    fields,
                    Self.legacyParseInboundPacket(packet, shortHeaderLength: length),
                    "\(packet.prefix(40)), \(packet.count) bytes, length \(String(describing: length))"
                )
                if fields != nil { parsed += 1 }
            }
        }
        XCTAssertGreaterThan(parsed, 1000)
    }

    /// `routingHeader` reads what `parseInboundPacket` reads, but reads the type as version 1
    /// encodes it only for version 1, and the token of Initials but not that of a long header
    /// of another version whose type bits say Retry. It rejects an Initial whose token runs
    /// past the end.
    func testTheRoutingHeaderHasTheFieldsParseInboundPacketHas() throws {
        var types: Set<QUICStatelessPackets.RoutingHeader.PacketType> = []
        var initialTokens = 0
        var retryTokens = 0
        for packet in try Self.corpus() {
            for length in [0, 4, 8, 20] {
                let header = QUICStatelessPackets.routingHeader(
                    packet.span.bytes,
                    shortHeaderDestinationConnectionIDLength: length
                )
                let description = "\(packet.prefix(40)), \(packet.count) bytes, length \(length)"
                guard let fields = Self.legacyParseInboundPacket(packet, shortHeaderLength: length) else {
                    XCTAssertNil(header, description)
                    continue
                }
                guard let header else {
                    // Only a version 1 Initial whose token or its length runs past the end.
                    XCTAssertEqual(fields.version, QUICVersion.v1.rawValue, description)
                    XCTAssertEqual(fields.type, 0, description)
                    continue
                }
                types.insert(header.packetType)
                XCTAssertEqual(header.firstByte, packet[0], description)
                XCTAssertEqual(header.isLongHeader, fields.version != nil, description)
                XCTAssertEqual(header.version, fields.version, description)
                XCTAssertEqual(header.destinationConnectionID, fields.destinationConnectionID, description)
                XCTAssertEqual(header.sourceConnectionID, fields.sourceConnectionID, description)
                XCTAssertEqual(fields.type, (packet[0] & 0x30) >> 4, description)
                switch header.packetType {
                case .initial:
                    XCTAssertEqual(fields.type, 0, description)
                    XCTAssertEqual(fields.token, [], description)
                    if !header.token.isEmpty { initialTokens += 1 }
                case .retry:
                    XCTAssertEqual(header.token, fields.token, description)
                    if !header.token.isEmpty { retryTokens += 1 }
                case .zeroRTT, .handshake, .versionNegotiation, .unsupportedVersion, .oneRTT:
                    XCTAssertEqual(header.token, [], description)
                }
            }
        }
        XCTAssertEqual(types.count, 7, "\(types)")
        XCTAssertGreaterThan(initialTokens, 0)
        XCTAssertGreaterThan(retryTokens, 0)
    }
}

/// SplitMix64, for a corpus that repeats from test run to test run.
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
