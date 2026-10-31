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
}

#endif
