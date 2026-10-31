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

/// The packets a server sends without a connection, before it creates a ``QUICConnectionCore``
/// for the client.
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
}

#endif
