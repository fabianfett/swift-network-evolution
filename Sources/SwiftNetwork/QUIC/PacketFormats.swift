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
private struct PacketFormatConstants {
    static let preambleLength = MemoryLayout<UInt8>.size
}

@available(Network 0.1.0, *)
private func validateSerializationResult(_ result: SerializationResult) throws(QUICError) {
    guard result.isValid else {
        throw QUICError.packetFormats(QUICPacketFormatsError.serializationBufferTooSmall)
    }
}

// MARK: - Version Negotiation
@available(Network 0.1.0, *)
struct QUICVersionNegotiation: ~Copyable {
    // 0                   1                   2                   3
    // 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    // +-+-+-+-+-+-+-+-+
    // |1|  Unused (7) |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                          Version (32)                         |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // The `type' is a random number and `version' must be 0x00000000.
    let version: [UInt8] = [0, 0, 0, 0]

    // | DCID Len (8)  |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |               Destination Connection ID (0..2040)            ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // | SCID Len (8)  |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                 Source Connection ID (0..2040)               ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                    Supported Version 1 (32)                 ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                   [Supported Version 2 (32)]                ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                   [Supported Version N (32)]                ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    //

    var header = [UInt8]()

    init(
        destinationConnectionID: QUICConnectionID,
        sourceConnectionID: QUICConnectionID,
        supportedVersions: [QUICVersion]
    ) throws(QUICError) {

        let dcid = destinationConnectionID.connectionID
        let scid = sourceConnectionID.connectionID

        let expectedLength =
            PacketFormatConstants.preambleLength + version.count + QUICConnectionID.headerCIDLength
            + dcid.count + QUICConnectionID.headerCIDLength + scid.count + supportedVersions.count
            * QUICVersion.versionHeaderSize

        header = QUICStatelessPackets.versionNegotiation(
            destinationConnectionID: destinationConnectionID,
            sourceConnectionID: sourceConnectionID,
            supportedVersions: supportedVersions
        )
        if expectedLength != header.count {
            throw QUICError.packetFormats(QUICPacketFormatsError.unexpectedLength)
        }
    }

    func serialize() -> [UInt8] {
        header
    }

    func write(outputFrame: inout Frame, claim: Bool) throws(QUICError) {
        let result = Serializer.serialize(&outputFrame, claim: claim) { write throws(SerializationError) in
            try write.buffer(header)
        }
        try validateSerializationResult(result)
    }
}

// Retry Packet
@available(Network 0.1.0, *)
struct QUICRetryPacket: ~Copyable {
    // 0                   1                   2                   3
    // 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    // +-+-+-+-+-+-+-+-+
    // |1|1| 3 | Unused|
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                         Version (32)                          |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // | DCID Len (8)  |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |               Destination Connection ID (0..160)            ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // | SCID Len (8)  |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                 Source Connection ID (0..160)               ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                        Retry Token (*)                      ...
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    // |                                                               |
    // +                                                               +
    // |                                                               |
    // +                   Retry Integrity Tag (128)                   +
    // |                                                               |
    // +                                                               +
    // |                                                               |
    // +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    var header = [UInt8]()

    init(
        version: QUICVersion,
        destinationConnectionID: QUICConnectionID,
        sourceConnectionID: QUICConnectionID,
        originalDCID: QUICConnectionID,
        token: [UInt8]
    ) throws(QUICError) {
        guard
            let header = QUICStatelessPackets.retry(
                version: version,
                destinationConnectionID: destinationConnectionID,
                sourceConnectionID: sourceConnectionID,
                originalDestinationConnectionID: originalDCID,
                token: token
            )
        else {
            throw QUICError.packetFormats(.sealingFailure)
        }
        self.header = header
    }

    func write(outputFrame: inout Frame, claim: Bool) throws(QUICError) {
        let result = Serializer.serialize(&outputFrame, claim: claim) { write throws(SerializationError) in
            try write.buffer(header)
        }
        try validateSerializationResult(result)
    }
}

#endif
