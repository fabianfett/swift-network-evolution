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

#if !NETWORK_NO_SWIFT_QUIC

/// The packets an endpoint sends without the state of a connection: a server's Version
/// Negotiation and Retry packets before it creates a ``QUICConnectionCore`` for the client, and
/// the Stateless Reset for a connection it has lost.
@_spi(ProtocolProvider)
@available(Network 0.1.0, *)
public enum QUICStatelessPackets {
    /// The versions a Version Negotiation packet lists unless told otherwise: QUIC version 1 and
    /// a reserved version, so that clients exercise version negotiation (RFC 9000 Section 6.3).
    public static let defaultSupportedVersions: [QUICVersion] = [.v1, .negotiationPattern]

    /// A Version Negotiation packet (RFC 9000 Section 17.2.1), the answer to a long header packet
    /// of a version the server doesn't support (RFC 9000 Section 6.1).
    ///
    /// The packet echoes the connection IDs of the packet it answers, swapped: its destination
    /// connection ID is that packet's source connection ID and the other way around. The first
    /// byte is `0x80`: the long header bit, and zero for the bits the server may choose.
    ///
    /// - Parameters:
    ///   - destinationConnectionID: The source connection ID of the packet this answers.
    ///   - sourceConnectionID: The destination connection ID of the packet this answers.
    ///   - supportedVersions: The versions the packet lists, in this order.
    /// - Returns: The datagram.
    public static func versionNegotiation(
        destinationConnectionID: QUICConnectionID,
        sourceConnectionID: QUICConnectionID,
        supportedVersions: [QUICVersion] = Self.defaultSupportedVersions
    ) -> [UInt8] {
        let dcid = destinationConnectionID.connectionID
        let scid = sourceConnectionID.connectionID
        return Serializer.serialize { write in
            write.uint8(0x80)
            write.uint32NetworkByteOrder(QUICVersion.negotiation.rawValue)
            write.uint8(UInt8(dcid.count))
            write.buffer(dcid)
            write.uint8(UInt8(scid.count))
            write.buffer(scid)
            for version in supportedVersions {
                write.uint32NetworkByteOrder(version.rawValue)
            }
        }
    }

    /// A Retry packet (RFC 9000 Section 17.2.5), the answer to a client's Initial that asks it to
    /// send its Initial again, to `sourceConnectionID` and with `token`, which lets the server
    /// validate the client's address before it keeps any state (RFC 9000 Section 8.1.2).
    ///
    /// The packet ends in the Retry Integrity Tag (RFC 9001 Section 5.8), which also covers
    /// `originalDestinationConnectionID`: the client only accepts the Retry as the answer to its
    /// own Initial. The server that accepts the client's next Initial passes
    /// `sourceConnectionID` as the `retrySourceConnectionID` of
    /// ``QUICConnectionCore/init(serverWith:localConnectionID:originalDestinationConnectionID:peerConnectionID:retrySourceConnectionID:now:)``,
    /// which the client checks (RFC 9000 Section 7.3).
    ///
    /// - Parameters:
    ///   - version: The version of the client's Initial.
    ///   - destinationConnectionID: The source connection ID of the client's Initial.
    ///   - sourceConnectionID: The connection ID the server chose. A client discards a Retry
    ///     whose source connection ID is the destination connection ID of its Initial.
    ///   - originalDestinationConnectionID: The destination connection ID of the client's
    ///     Initial.
    ///   - token: The Retry Token, which the client sends back in its next Initial.
    ///   - unusedBits: The low four bits of the first byte, which RFC 9000 leaves to the server.
    ///     Higher bits are ignored.
    /// - Returns: The datagram, or `nil` if the integrity tag couldn't be computed.
    public static func retry(
        version: QUICVersion,
        destinationConnectionID: QUICConnectionID,
        sourceConnectionID: QUICConnectionID,
        originalDestinationConnectionID: QUICConnectionID,
        token: [UInt8],
        unusedBits: UInt8 = 0
    ) -> [UInt8]? {
        let firstByte: UInt8 = 0xf0 | (unusedBits & 0x0f)
        let pseudoRetry = QUICPseudoRetry.assemble(
            firstByte: firstByte,
            version: version,
            destinationCID: destinationConnectionID,
            sourceCID: sourceConnectionID,
            originalDCID: originalDestinationConnectionID,
            token: token
        )
        guard let tag = try? Protector.sealRetry(pseudoRetry.span.bytes) else {
            return nil
        }
        let dcid = destinationConnectionID.connectionID
        let scid = sourceConnectionID.connectionID
        return Serializer.serialize { write in
            write.uint8(firstByte)
            write.uint32NetworkByteOrder(version.rawValue)
            write.uint8(UInt8(dcid.count))
            write.buffer(dcid)
            write.uint8(UInt8(scid.count))
            write.buffer(scid)
            write.buffer(token)
            write.buffer(tag)
        }
    }

    /// The most unpredictable bytes a Stateless Reset carries before its token: with the token,
    /// the reset is 38 bytes long.
    public static let statelessResetMaximumUnpredictableBytes = 22

    /// The fewest unpredictable bytes a Stateless Reset carries: the first byte and the 38
    /// unpredictable bits RFC 9000 Section 10.3 asks for. With the token, the reset is 21 bytes
    /// long, the shortest datagram a peer checks for a reset.
    public static let statelessResetMinimumUnpredictableBytes = 5

    /// A Stateless Reset (RFC 9000 Section 10.3), the answer to a packet for a connection the
    /// endpoint has no state for. It looks like a short header packet: a first byte `0b01xxxxxx`
    /// and more unpredictable bytes, followed by the stateless reset token the endpoint issued
    /// with the connection ID the packet was sent to.
    ///
    /// The reset is one byte shorter than the packet it answers, and at most 38 bytes long, so
    /// that two endpoints can't answer each other's resets forever (RFC 9000 Section 10.3.3). It
    /// needs at least 21 bytes, so there is none for a packet of 21 bytes or less.
    ///
    /// - Parameters:
    ///   - token: The stateless reset token of the connection ID the packet was sent to.
    ///   - triggeringPacketLength: The length of the packet this answers.
    ///   - generator: The source of the unpredictable bytes.
    /// - Returns: The datagram, or `nil` if the packet it answers is too short.
    public static func statelessReset(
        token: QUICStatelessResetToken,
        triggeringPacketLength: Int,
        using generator: inout some RandomNumberGenerator
    ) -> [UInt8]? {
        let tokenSize = QUICStatelessResetToken.size
        guard triggeringPacketLength > Self.statelessResetMinimumUnpredictableBytes + tokenSize else {
            return nil
        }
        let unpredictableBytes = min(
            Self.statelessResetMaximumUnpredictableBytes,
            triggeringPacketLength - 1 - tokenSize
        )
        var packet = [UInt8]()
        packet.reserveCapacity(unpredictableBytes + tokenSize)
        for _ in 0..<unpredictableBytes {
            packet.append(UInt8.random(in: 0...UInt8.max, using: &generator))
        }
        // The short header form and fixed bits; the rest of the first byte stays unpredictable.
        packet[0] = (packet[0] & 0x3f) | 0x40
        packet.append(contentsOf: token.token)
        return packet
    }

    /// A Stateless Reset with unpredictable bytes from the system's random number generator; see
    /// ``statelessReset(token:triggeringPacketLength:using:)``.
    public static func statelessReset(token: QUICStatelessResetToken, triggeringPacketLength: Int) -> [UInt8]? {
        var generator = SystemRandomNumberGenerator()
        return Self.statelessReset(token: token, triggeringPacketLength: triggeringPacketLength, using: &generator)
    }
}

// MARK: Routing

@_spi(ProtocolProvider)
@available(Network 0.1.0, *)
extension QUICStatelessPackets {
    /// What an endpoint reads of a datagram before it knows the connection the datagram belongs
    /// to: the header of its first packet up to the connection IDs, and the token of an Initial
    /// or a Retry.
    public struct RoutingHeader: Hashable, Sendable {
        /// The type of a packet, as its header form, version and the type bits of its first byte
        /// give it (RFC 9000 Section 17).
        public enum PacketType: Hashable, Sendable {
            /// A QUIC version 1 Initial packet (RFC 9000 Section 17.2.2).
            case initial
            /// A QUIC version 1 0-RTT packet (RFC 9000 Section 17.2.3).
            case zeroRTT
            /// A QUIC version 1 Handshake packet (RFC 9000 Section 17.2.4).
            case handshake
            /// A QUIC version 1 Retry packet (RFC 9000 Section 17.2.5).
            case retry
            /// A Version Negotiation packet, a long header of version 0 (RFC 9000 Section 17.2.1).
            case versionNegotiation
            /// A long header packet of another version. Only its version and connection IDs mean
            /// the same in every version (RFC 8999 Section 5.1); a server answers it with a
            /// Version Negotiation packet (RFC 9000 Section 6.1).
            case unsupportedVersion
            /// A 1-RTT packet, the one packet with a short header (RFC 9000 Section 17.3.1).
            case oneRTT
        }

        /// The first byte of the packet. Header protection hides its low bits (RFC 9001
        /// Section 5.4.1); the high four are the header form, the fixed bit and, in a long
        /// header, the type bits.
        public var firstByte: UInt8
        /// The type of the packet.
        public var packetType: PacketType
        /// The version of a long header packet; `nil` for a short header.
        public var version: UInt32?
        /// The destination connection ID of the packet.
        public var destinationConnectionID: QUICConnectionID
        /// The source connection ID of a long header packet; `nil` for a short header.
        public var sourceConnectionID: QUICConnectionID?
        /// The token of an Initial (RFC 9000 Section 17.2.2), or the Retry Token of a Retry,
        /// without the integrity tag that follows it (RFC 9000 Section 17.2.5). Empty for other
        /// packets.
        public var token: [UInt8]

        /// Whether the packet has a long header (RFC 9000 Section 17.2).
        public var isLongHeader: Bool {
            self.firstByte & 0x80 != 0
        }
    }

    /// Reads the routing header of the first packet in `datagram`: the fields an endpoint needs
    /// to find the connection a datagram belongs to, or to start one, before it decrypts
    /// anything.
    ///
    /// A short header carries no length for its destination connection ID: it has the length of
    /// those this endpoint issued (RFC 9000 Section 17.3.1). A long header carries both connection
    /// IDs after their lengths, at most 20 bytes each; in a version 1 Initial the token follows
    /// them, after its variable-length length. The type bits are read as QUIC version 1 encodes
    /// them, and only for version 1.
    ///
    /// - Parameters:
    ///   - datagram: The UDP payload. Only its first packet is read, and only the token is
    ///     copied.
    ///   - shortHeaderDestinationConnectionIDLength: The length of the connection IDs this
    ///     endpoint issued, from 0 to 20.
    /// - Returns: The header, or `nil` if the datagram is shorter than 21 bytes, the shortest a
    ///   QUIC endpoint reads (that of a Stateless Reset; RFC 9000 Section 10.3), if the packet
    ///   ends before the fields above do, if a connection ID is longer than 20 bytes, or if a
    ///   short header's fixed bit is zero.
    public static func routingHeader(
        _ datagram: RawSpan,
        shortHeaderDestinationConnectionIDLength: Int
    ) -> RoutingHeader? {
        guard (0...QUICConnectionID.maximumSize).contains(shortHeaderDestinationConnectionIDLength),
            let (parsedHeader, headerLength) = Self.routingHeaderWithoutToken(
                datagram,
                shortHeaderDestinationConnectionIDLength: shortHeaderDestinationConnectionIDLength
            )
        else {
            return nil
        }
        var header = parsedHeader
        switch header.packetType {
        case .initial:
            var length: UInt64 = 0
            var token: [UInt8] = []
            let result = Deserializer.deserialize(datagram.extracting(droppingFirst: headerLength)) {
                read throws(DeserializationError) in
                try read.vle(&length)
                guard length <= UInt64(read.remaining) else {
                    try read.invalidate(.bufferTooShort)
                }
                try read.buffer(&token, length: Int(length))
            }
            guard result.isValid else {
                return nil
            }
            header.token = token
        case .retry:
            header.token = Self.retryToken(in: datagram, headerLength: headerLength)
        case .zeroRTT, .handshake, .versionNegotiation, .unsupportedVersion, .oneRTT:
            break
        }
        return header
    }

    /// The routing header of the first packet in `datagram` without its token, and the length of
    /// the header through the connection IDs, where the token of an Initial or a Retry starts.
    /// Without `shortHeaderDestinationConnectionIDLength`, a short header is rejected.
    package static func routingHeaderWithoutToken(
        _ datagram: RawSpan,
        shortHeaderDestinationConnectionIDLength: Int?
    ) -> (header: RoutingHeader, length: Int)? {
        guard datagram.byteCount >= Constants.minimumPacketSize else {
            return nil
        }
        let firstByte = datagram.unsafeLoad(fromByteOffset: 0, as: UInt8.self)
        var destinationStorage = QUICConnectionIDStorage.empty

        guard firstByte & 0x80 != 0 else {
            // A short header, whose fixed bit is one (RFC 9000 Section 17.3.1).
            guard let destinationLength = shortHeaderDestinationConnectionIDLength, firstByte & 0x40 != 0 else {
                return nil
            }
            let result = Deserializer.deserialize(datagram) { read throws(DeserializationError) in
                try read.skip(1)
                try read.connectionID(&destinationStorage, length: destinationLength)
            }
            guard result.isValid else {
                return nil
            }
            let header = RoutingHeader(
                firstByte: firstByte,
                packetType: .oneRTT,
                version: nil,
                destinationConnectionID: QUICConnectionID(storage: destinationStorage, size: destinationLength),
                sourceConnectionID: nil,
                token: []
            )
            return (header, 1 + destinationLength)
        }

        // A long header: the version and both connection IDs, each after its length, the same in
        // every version (RFC 8999 Section 5.1).
        var version: UInt32 = 0
        var destinationLength: UInt8 = 0
        var sourceLength: UInt8 = 0
        var sourceStorage = QUICConnectionIDStorage.empty
        let result = Deserializer.deserialize(datagram) { read throws(DeserializationError) in
            try read.skip(1)
            try read.uint32NetworkByteOrder(&version)
            try read.uint8(&destinationLength)
            try read.connectionID(&destinationStorage, length: Int(destinationLength))
            try read.uint8(&sourceLength)
            try read.connectionID(&sourceStorage, length: Int(sourceLength))
        }
        guard result.isValid else {
            return nil
        }
        let packetType: RoutingHeader.PacketType
        switch version {
        case QUICVersion.negotiation.rawValue:
            packetType = .versionNegotiation
        case QUICVersion.v1.rawValue:
            switch (firstByte & 0x30) >> 4 {
            case 0x0: packetType = .initial
            case 0x1: packetType = .zeroRTT
            case 0x2: packetType = .handshake
            default: packetType = .retry
            }
        default:
            packetType = .unsupportedVersion
        }
        let header = RoutingHeader(
            firstByte: firstByte,
            packetType: packetType,
            version: version,
            destinationConnectionID: QUICConnectionID(storage: destinationStorage, size: Int(destinationLength)),
            sourceConnectionID: QUICConnectionID(storage: sourceStorage, size: Int(sourceLength)),
            token: []
        )
        // The first byte, the version, the two lengths and the connection IDs.
        return (header, 7 + Int(destinationLength) + Int(sourceLength))
    }

    /// The Retry Token of the Retry in `datagram` whose header is `headerLength` bytes long: what
    /// follows the header, up to the 16-byte Retry Integrity Tag at the end (RFC 9000
    /// Section 17.2.5). Empty if nothing comes before the tag.
    package static func retryToken(in datagram: RawSpan, headerLength: Int) -> [UInt8] {
        let length = datagram.byteCount - headerLength - Int(Constants.retryTokenIntegrityTagLength)
        guard length > 0 else {
            return []
        }
        return datagram.extracting(headerLength..<(headerLength + length)).withUnsafeBytes { Array($0) }
    }
}

#endif
