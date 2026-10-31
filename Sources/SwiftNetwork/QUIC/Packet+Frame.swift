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

// The `Frame` entry points of `Packet`'s header serialization, which lives in `QUICStateMachine`.
@available(Network 0.1.0, *)
extension Packet {
    mutating func writeHeader(
        into frame: inout Frame,
        lastAcked: PacketNumber,
        token: [UInt8]? = nil,
        payloadLengthOffset: inout Int?,
        truncatedPacketNumberLength: inout Int,
        spin: Bool = false,
        headerVersion: UInt32? = nil,
    ) throws(QUICError) {
        let written: Void? = try frame.withPacketBytes { bytes throws(QUICError) in
            try self.writeHeader(
                into: &bytes,
                lastAcked: lastAcked,
                token: token,
                payloadLengthOffset: &payloadLengthOffset,
                truncatedPacketNumberLength: &truncatedPacketNumberLength,
                spin: spin,
                headerVersion: headerVersion
            )
        }
        guard written != nil else {
            throw QUICError.packet(QUICPacketError.serializationBufferTooSmall)
        }
    }

    func updateLongHeaderPayloadLength(
        frame: inout Frame,
        payloadLengthOffset: Int
    ) throws(QUICError) {
        let written: Void? = try frame.withPacketBytes { bytes throws(QUICError) in
            try self.updateLongHeaderPayloadLength(bytes: &bytes, payloadLengthOffset: payloadLengthOffset)
        }
        guard written != nil else {
            throw QUICError.packet(QUICPacketError.serializationBufferTooSmall)
        }
    }
}

#endif
