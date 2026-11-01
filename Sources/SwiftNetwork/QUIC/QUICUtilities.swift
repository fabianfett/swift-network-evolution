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

@_spi(Essentials) @_spi(ProtocolProvider) import QUICStateMachine

#if !NETWORK_NO_SWIFT_QUIC

#if canImport(Glibc)
import Glibc
internal import Logging
#elseif canImport(Android)
import Android
internal import Logging
#elseif canImport(Musl)
import Musl
internal import Logging
#elseif canImport(os)
internal import os
#endif

@available(Network 0.1.0, *)
extension System {
    static func isHighMemory() -> Bool {
        #if NETWORK_EMBEDDED
        return false
        #else
        /*
		 * The hw.memsize sysctl will usually return < 4GB on a 4GB system, so we consider
		 * a high memory system a device that holds more than 3GB of usable memory.
		 */
        var memsize: UInt64 = 0
        #if os(Linux) || os(Android)
        memsize = 0xffff_ffff + 1
        #elseif !NETWORK_STANDALONE
        var len = Int.bitWidth
        if sysctlbyname("hw.memsize", &memsize, &len, nil, 0) < 0 {
            Logger.proto.error("sysctlbyname(hw.memsize) failed, assuming 4GB")
            memsize = 0xffff_ffff + 1
        }
        #endif
        return memsize > Constants.highMemorySystem
        #endif
    }
}

@_spi(ProtocolProvider)
@available(Network 0.1.0, *)
public struct QUICRoutingHeader: ~Copyable {
    public var type: UInt8?
    public var version: UInt32?
    public var destinationConnectionID: QUICConnectionID?
    public var sourceConnectionID: QUICConnectionID?
    public var token: [UInt8]
}

@_spi(ProtocolProvider)
@available(Network 0.1.0, *)
public struct QUICConnectionUtilities {
    /// Reads the header of the first packet in `buffer` for routing, with
    /// ``QUICStatelessPackets/routingHeader(_:shortHeaderDestinationConnectionIDLength:)``'s
    /// parser. Unlike that function, `type` holds the type bits of the first byte, as QUIC
    /// version 1 encodes them, for every packet, and `token` holds the Retry Token of any long
    /// header whose type bits say Retry, and nothing else: not the token of an Initial.
    public static func parseInboundPacket(
        _ buffer: UnsafeRawBufferPointer,
        shortHeaderDestinationCIDLength: Int?
    ) -> QUICRoutingHeader? {
        guard buffer.count >= Constants.minimumPacketSize else {
            Logger.proto.error("Buffer length < minimum packet size, len=\(buffer.count)")
            return nil
        }
        guard
            let (header, headerLength) = QUICStatelessPackets.routingHeaderWithoutToken(
                buffer.bytes,
                shortHeaderDestinationConnectionIDLength: shortHeaderDestinationCIDLength
            )
        else {
            Logger.proto.error("Unable to parse the packet header")
            return nil
        }
        let packetType = PacketParser.LongPacketTypes(value: (header.firstByte & 0x30) >> 4)
        var retryToken: [UInt8] = []
        if header.isLongHeader, packetType == .retry {
            retryToken = QUICStatelessPackets.retryToken(in: buffer.bytes, headerLength: headerLength)
        }
        return QUICRoutingHeader(
            type: packetType?.rawValue,
            version: header.version,
            destinationConnectionID: header.destinationConnectionID,
            sourceConnectionID: header.sourceConnectionID,
            token: retryToken
        )
    }

    /// Creates a stateless reset packet from the given token and length.
    ///
    /// - Parameters:
    ///     - token: The stateless reset token to send.
    ///     - triggeringPacketLength: The size of the packet that caused this stateless reset token to be sent.
    public static func createStatelessResetPacket(
        token: QUICStatelessResetToken,
        triggeringPacketLength: Int
    ) throws(NetworkError) -> [UInt8] {

        guard token.token.count > 0, triggeringPacketLength > 0 else {
            throw NetworkError(
                category: .init(
                    identifier: "QUICUtilities",
                    description: "Failed to provide valid input: \(token), \(triggeringPacketLength)"
                )
            )
        }
        // An endpoint MUST ensure that every Stateless Reset that it sends is smaller than the packet that triggered it
        guard
            let statelessReset = QUICStatelessPackets.statelessReset(
                token: token,
                triggeringPacketLength: triggeringPacketLength
            )
        else {
            throw NetworkError(
                category: .init(
                    identifier: "QUICUtilities",
                    description: "Failed to create QUICStatelessResetPacket"
                )
            )
        }
        guard statelessReset.count >= Constants.minimumPacketSize else {
            throw NetworkError(
                category: .init(
                    identifier: "QUICUtilities",
                    description: "Failed to create QUICStatelessResetPacket greater than the minimum packet size"
                )
            )
        }
        return statelessReset
    }

    /// Creates a version negotiation packet from the given SCID, DCID.
    /// NOTE: Includes the negotiation pattern already and the supported versions of the QUIC stack.
    /// NOTE: The DCID and SCID are swapped when building the packet.
    ///
    /// - Parameters:
    ///     - destinationConnectionID: The cid to include on the packet scid
    ///     - sourceConnectionID: The cid to include on the packet dcid
    public static func createVersionNegotiationPacket(
        destinationConnectionID: QUICConnectionID,
        sourceConnectionID: QUICConnectionID
    ) throws(NetworkError) -> [UInt8]? {
        // Version Negotiation packets are special, they are not a specific frame type and they do not sealed so they can be sent as a one-off.
        // N.B.: The packet scid/dcid are swapped.
        let versionNegotiationPacket = QUICStatelessPackets.versionNegotiation(
            destinationConnectionID: sourceConnectionID,
            sourceConnectionID: destinationConnectionID,
            supportedVersions: [.v1, .negotiationPattern]
        )
        guard versionNegotiationPacket.count >= Constants.minimumPacketSize else {
            throw NetworkError(
                category: .init(
                    identifier: "QUICUtilities",
                    description: "Failed to create QUICVersionNegotiation packet greater than the minimum packet size"
                )
            )

        }
        return versionNegotiationPacket
    }
}
#endif
