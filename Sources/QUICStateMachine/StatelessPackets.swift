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
            packet.append(UInt8.random(in: 0..<UInt8.max, using: &generator))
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

#endif
