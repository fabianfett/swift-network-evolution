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

#if canImport(BasicContainers)
import BasicContainers
internal import DequeModule
#endif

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
package struct PacketParser: ~Copyable, PrefixedLoggable {

    package enum LongPacketTypes: UInt8 {
        case initial = 0x0
        case zeroRTT = 0x1
        case handshake = 0x2
        case retry = 0x3

        package init?(value: UInt8) {
            switch value {
            case 0x0:
                self = .initial
            case 0x1:
                self = .zeroRTT
            case 0x2:
                self = .handshake
            case 0x3:
                self = .retry
            default:
                return nil
            }
        }
    }
    package var log: LogPrefixer

    package init(logPrefixer: LogPrefixer) {
        self.log = logPrefixer
    }

    private func parsePacketNumber(
        bytes: inout PacketBytes,
        pnSize: UInt8
    ) throws(QUICError) -> PacketNumber? {
        var packetNumber: PacketNumber = .none
        let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
            try read.packetNumber(&packetNumber, pnSize: pnSize)
        }
        do {
            try validateDeserializationResult(result)
        } catch {
            log.error("Failed to deserialize packet number")
            return nil
        }
        return packetNumber
    }

    @inline(never)
    private func decodePacketNumber(
        bytes: inout PacketBytes,
        packet: inout Packet,
        receivedLargestPacketNumber: PacketNumber
    ) throws(QUICError) -> Int {

        var firstOctet: UInt8 = 0
        let result = Deserializer.deserialize(&bytes, claim: false) { read throws(DeserializationError) in
            try read.uint8(&firstOctet)
        }
        try validateDeserializationResult(result)

        // reclaim deserialized header after protector decryption.
        guard bytes.claim(fromStart: Int(packet.headerLength)) else {
            throw QUICError.packet(QUICPacketError.invalidHeaderType)
        }

        let pnSize = (firstOctet & 0x03) + 1

        // Retrieve the reserved bits _after_ decryption of the header.
        let reservedBits: Int
        if packet.longHeader {
            reservedBits = Int(firstOctet & 0x0c)
        } else {
            reservedBits = Int(firstOctet & 0x18)
            if firstOctet & 0x04 != 0 {
                try packet.updateKeyState(to: .phase1)
            } else {
                try packet.updateKeyState(to: .phase0)
            }
        }
        let number = try parsePacketNumber(bytes: &bytes, pnSize: pnSize)
        guard let number else {
            throw QUICError.packet(QUICPacketError.invalidPacketNumber)
        }

        packet.identifier = PacketIdentifier(space: packet.numberSpace, number: number)
        packet.packetNumberLength = pnSize

        // Decode the packet number.  Slightly improved version from what's in Appendix A.
        let receivedExpectedPacketNumber = receivedLargestPacketNumber + 1
        let packetNumberBits = pnSize * 8
        let packetNumberLength: Int64 = 1 << packetNumberBits
        let packetNumberWindow = packetNumberLength / 2
        let receivedExpectedPacketNumberMasked =
            (receivedLargestPacketNumber.value + packetNumberWindow) & ~(packetNumberLength - 1)

        packet.number = packet.number + Int64(receivedExpectedPacketNumberMasked)

        if packet.number > receivedExpectedPacketNumber + packetNumberWindow,
            packet.number > packetNumberLength
        {
            packet.number = packet.number - Int64(packetNumberLength)
        }
        log.datapath("Received \(packet.number)")
        return reservedBits
    }

    /// What `decodeAndOpen` made of a packet.
    package enum DecodeOutcome: ~Copyable {
        /// Drop the packet.
        case drop
        /// The packet carries no frames to parse (version negotiation, retry, failed decryption,
        /// or an empty payload).
        case packet(Packet)
        /// The payload was decrypted and is left unclaimed; `extraLength` bytes of further
        /// coalesced packets follow the tag.
        case payload(Packet, extraLength: Int, reservedBits: Int)
    }

    /// The parts of the connection state that decoding and opening a packet depends on.
    package struct DecodeContext {
        package var localCIDLength: Int
        package var isVersionSent: Bool
        package var isConnected: Bool
        package var connectionKeyState: PacketKeyState
        /// When set, a 1-RTT packet in the other key phase only starts a key update if its packet
        /// number is at least this one, the first packet received in the current phase. Older packets
        /// were sent before the update and open with the previous keys (RFC 9001 Section 6.5).
        /// `nil` starts an update on every phase change.
        package var keyUpdateThreshold: UInt64? = nil

        package init(
            localCIDLength: Int,
            isVersionSent: Bool,
            isConnected: Bool,
            connectionKeyState: PacketKeyState,
            keyUpdateThreshold: UInt64? = nil
        ) {
            self.localCIDLength = localCIDLength
            self.isVersionSent = isVersionSent
            self.isConnected = isConnected
            self.connectionKeyState = connectionKeyState
            self.keyUpdateThreshold = keyUpdateThreshold
        }
    }

    /// Parses the header of the packet at the start of `bytes`, removes header protection and
    /// decrypts the payload in place.
    package mutating func decodeAndOpen(
        _ bytes: inout PacketBytes,
        context: DecodeContext,
        largestPacketNumberReceived: (PacketNumberSpace) -> PacketNumber,
        protector: inout Protector
    ) -> DecodeOutcome {
        let originalLength = bytes.unclaimedLength
        if _slowPath(originalLength < Constants.minimumPacketSize) {
            log.error("Dropping short packet, len=\(bytes.unclaimedLength)")
            return .drop
        }

        do throws(QUICError) {
            var packet = try parseHeader(bytes: &bytes, dcidLength: context.localCIDLength)
            if packet.versionNegotiation {
                if bytes.unclaimedLength != 0 {
                    log.error("Extra data after VERSION_NEGOTIATION")
                    return .drop
                }
                return .packet(packet)
            }
            if packet.retry {
                if bytes.unclaimedLength != 0 {
                    log.error("Extra data after RETRY integrity tag")
                    return .drop
                }
                return .packet(packet)
            }

            let receivedLargestPacketNumber = largestPacketNumberReceived(packet.numberSpace)

            // unclaim deserialized header for protector decryption
            guard bytes.unclaim(fromStart: Int(packet.headerLength), fromEnd: 0) else {
                return .drop
            }
            let tagSize = protector.getTagSize(for: packet.keyState)
            let payloadAndTagSize = originalLength - Int(packet.headerLength)
            guard payloadAndTagSize >= Int(tagSize) else {
                return .drop
            }
            // Header protection removal reads/writes up to 4 bytes (the
            // maximum possible packet number length) starting at the packet
            // number offset, plus a header-protection sample of `tagLength`
            // bytes immediately after those 4 bytes. The true (possibly
            // shorter) packet number length isn't known until *after*
            // protection is removed, so this bound must be checked
            // conservatively using the maximum length here, before any of
            // that indexing happens, rather than relying on `Constants
            // .minimumPacketSize`, which doesn't scale with the connection's
            // configured local CID length.
            //
            // A long header packet ends where its Length field says, and the sample has to lie
            // inside the packet (RFC 9001 Section 5.4.2), not in the packets coalesced after it.
            let sampleBound =
                packet.longHeader ? min(Int(packet.payloadLength), payloadAndTagSize) : payloadAndTagSize
            guard sampleBound >= 4 + Int(tagSize) else {
                log.error(
                    "Dropping packet: not enough bytes for packet number + sample (have \(sampleBound), need \(4 + Int(tagSize)))"
                )
                return .drop
            }
            packet.tagLength = tagSize
            guard openHeader(context: context, packet: &packet, bytes: &bytes, protector: &protector) else {
                return .drop
            }

            let reservedBits = try decodePacketNumber(
                bytes: &bytes,
                packet: &packet,
                receivedLargestPacketNumber: receivedLargestPacketNumber
            )

            let extraLength: Int
            if packet.longHeader {
                // The Length covers the packet number and the tag; a shorter one would make the
                // payload and tag ranges negative (RFC 9000 Section 17.2).
                guard Int(packet.payloadLength) >= Int(packet.packetNumberLength) + Int(packet.tagLength) else {
                    log.error(
                        "Dropping LH packet: Length \(packet.payloadLength) is shorter than packet number and tag"
                    )
                    return .drop
                }
                // At this point, the packet number is already claimed, so subtract it from the remaining payload length
                let remainingPayloadLength = Int(packet.payloadLength) - Int(packet.packetNumberLength)
                guard bytes.unclaimedLength >= remainingPayloadLength else {
                    log.error(
                        "Short LH packet: \(bytes.unclaimedLength) < \(remainingPayloadLength)"
                    )
                    return .drop
                }

                extraLength = bytes.unclaimedLength - remainingPayloadLength
            } else {
                // Short header packets don't parse out any payload length from the header,
                // and always extend to the end of the outer datagram
                extraLength = 0

                // Payload length includes the packet number length
                packet.payloadLength = UInt16(bytes.unclaimedLength + Int(packet.packetNumberLength))
            }

            // unclaim deserialized header for protector decryption
            guard bytes.unclaim(fromStart: Int(packet.headerLength) + Int(packet.packetNumberLength))
            else {
                return .drop
            }
            do {
                try openPacket(packet: &packet, bytes: &bytes, context: context, protector: &protector)
            } catch {
                // Only parse the tag if we have failed decryption, for performance reasons
                // The tag should contain the stateless reset token and we don't want to parse it unnecessarily
                packet.tag = parseTag(bytes: &bytes)
                packet.failedDecryption = true
                return .packet(packet)
            }

            // Claim off any extra length from the end to ignore it
            let tagLength = Int(packet.tagLength)
            guard
                bytes.claim(
                    fromStart: Int(packet.headerLength) + Int(packet.packetNumberLength),
                    fromEnd: tagLength + extraLength
                )
            else {
                return .drop
            }
            return .payload(packet, extraLength: extraLength, reservedBits: reservedBits)
        } catch {
            return .drop
        }
    }

    private func parseHeader(bytes: inout PacketBytes, dcidLength: Int) throws(QUICError) -> Packet {
        var firstOctet: UInt8 = 0
        let originalLength = bytes.unclaimedLength
        let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
            try read.uint8(&firstOctet)
        }
        try validateDeserializationResult(result)

        // Common short/long header bits
        let longHeader = (firstOctet & 0x80) != 0

        var packet: Packet
        if longHeader {
            packet = try parseLongHeader(
                bytes: &bytes,
                firstOctet: firstOctet,
                originalLength: originalLength
            )
        } else {
            packet = try parseShortHeader(
                bytes: &bytes,
                firstOctet: firstOctet,
                dcidLength: dcidLength,
                originalLength: originalLength
            )
        }
        return packet
    }

    private func parseLongHeader(
        bytes: inout PacketBytes,
        firstOctet: UInt8,
        originalLength: Int,
        isServer: Bool = false
    ) throws(QUICError) -> Packet {
        var rawVersion: UInt32 = 0
        var dcidLength: UInt8 = 0
        var dcidStorage = QUICConnectionIDStorage.empty
        var scidLength: UInt8 = 0
        var scidStorage = QUICConnectionIDStorage.empty
        let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
            try read.uint32NetworkByteOrder(&rawVersion)
            try read.uint8(&dcidLength)
            try read.connectionID(&dcidStorage, length: Int(dcidLength))
            try read.uint8(&scidLength)
            try read.connectionID(&scidStorage, length: Int(scidLength))
        }
        try validateDeserializationResult(result)

        let destinationConnectionID = QUICConnectionID(storage: dcidStorage, size: Int(dcidLength))
        let sourceConnectionID = QUICConnectionID(storage: scidStorage, size: Int(scidLength))

        var version = QUICVersion(rawValue: rawVersion)
        // If the server received an unknown version set the version as the negotiation pattern to negotiate a supported version.
        // If the client received a bad version, throw the error here to close the connection.
        if version == nil && isServer {
            version = QUICVersion.negotiationPattern
        }
        guard let version else {
            log.error("Invalid QUIC version: \(rawVersion)")
            throw QUICError.packet(QUICPacketError.invalidVersionNumber)
        }

        // VN and LH have the same header up to this point.
        if version == .negotiation {
            guard bytes.unclaimedLength % 4 == 0 else {
                log.error("Odd number of versions: \(bytes.unclaimedLength % 4)")
                throw QUICError.packet(QUICPacketError.deserializationError)
            }

            let numberOfVersions = bytes.unclaimedLength / 4
            guard numberOfVersions <= 16 else {
                log.error("Too many versions: \(numberOfVersions)")
                throw QUICError.packet(QUICPacketError.deserializationError)
            }

            var versionsBuffer = [UInt32](repeating: 0, count: numberOfVersions)
            let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
                for i in 0..<numberOfVersions {
                    try read.uint32NetworkByteOrder(&versionsBuffer[i])
                }
            }
            try validateDeserializationResult(result)
            // Only return valid versions that are not the negotiationPattern
            var versions: [QUICVersion] = []
            for rawVersion in versionsBuffer {
                if let version = QUICVersion(rawValue: rawVersion),
                    version != QUICVersion.negotiationPattern
                {
                    versions.append(version)
                }
            }

            return Packet(
                destinationConnectionID: destinationConnectionID,
                sourceConnectionID: sourceConnectionID,
                version: version,
                versions: versions
            )

        } else {
            let fixed = (firstOctet & 0x40) != 0
            guard let packetType = LongPacketTypes(value: (firstOctet & 0x30) >> 4) else {
                log.error("Long header packet type unrecognized")
                throw QUICError.packet(QUICPacketError.deserializationError)
            }

            if _slowPath(!fixed) {
                log.error("Long header fixed bit is zero")
                throw QUICError.packet(QUICPacketError.deserializationError)
            }

            var payloadLength: UInt16 = 0
            var keyState: PacketKeyState
            switch packetType {
            case .initial:
                // Initial Packet
                var rawTokenLength: Int = 0
                var tokenBuffer: [UInt8] = []
                let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
                    try read.vle(&rawTokenLength)
                    try read.buffer(&tokenBuffer, length: Int(rawTokenLength))
                    try read.vle(&payloadLength)
                }
                try validateDeserializationResult(result)
                keyState = .initial
                return Packet(
                    destinationConnectionID: destinationConnectionID,
                    sourceConnectionID: sourceConnectionID,
                    keyState: keyState,
                    space: PacketNumberSpace.fromKeyState(keyState: keyState),
                    version: version,
                    token: tokenBuffer,
                    payloadLength: payloadLength,
                    headerLength: UInt16(originalLength - bytes.unclaimedLength)
                )
            case .zeroRTT:
                // 0-RTT Packet
                keyState = .earlyData
                let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
                    try read.vle(&payloadLength)
                }
                try validateDeserializationResult(result)
            case .handshake:
                // Handshake Packet
                keyState = .handshake
                let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
                    try read.vle(&payloadLength)
                }
                try validateDeserializationResult(result)
            case .retry:
                // Retry Packet
                var retryToken: [UInt8] = []
                var retryIntegrityTag: [UInt8] = []
                let tokenLength =
                    bytes.unclaimedLength - Int(Constants.retryTokenIntegrityTagLength)
                let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
                    try read.buffer(&retryToken, length: tokenLength)
                    try read.buffer(
                        &retryIntegrityTag,
                        length: Int(Constants.retryTokenIntegrityTagLength)
                    )
                }
                try validateDeserializationResult(result)
                keyState = .initial
                return Packet(
                    retryFirstOctet: firstOctet,
                    destinationConnectionID: destinationConnectionID,
                    sourceConnectionID: sourceConnectionID,
                    keyState: keyState,
                    space: PacketNumberSpace.fromKeyState(keyState: keyState),
                    version: version,
                    token: retryToken,
                    tag: retryIntegrityTag,
                    payloadLength: payloadLength,
                    headerLength: UInt16(originalLength - bytes.unclaimedLength)
                )
            }
            let space = PacketNumberSpace.fromKeyState(keyState: keyState)

            // MARK: See comment in parseHeader. Length may be different for each packet type
            return Packet(
                destinationConnectionID: destinationConnectionID,
                sourceConnectionID: sourceConnectionID,
                keyState: keyState,
                space: space,
                payloadLength: payloadLength,
                headerLength: UInt16(originalLength - bytes.unclaimedLength),
                version: version
            )
        }
    }

    private func parseShortHeader(
        bytes: inout PacketBytes,
        firstOctet: UInt8,
        dcidLength: Int,
        originalLength: Int
    ) throws(QUICError) -> Packet {
        let fixed = (firstOctet & 0x40) != 0
        let spinValue = (firstOctet & 0x20) != 0

        if _slowPath(!fixed) {
            log.error("Short header fixed bit is zero")
            throw QUICError.packet(QUICPacketError.deserializationError)
        }

        var dcidStorage = QUICConnectionIDStorage.empty
        let result = Deserializer.deserialize(&bytes, claim: true) { read throws(DeserializationError) in
            try read.connectionID(&dcidStorage, length: dcidLength)
        }
        try validateDeserializationResult(result)

        let destinationConnectionID = QUICConnectionID(storage: dcidStorage, size: Int(dcidLength))
        return Packet(
            destinationConnectionID: destinationConnectionID,
            headerLength: UInt16(originalLength - bytes.unclaimedLength),
            spin: spinValue
        )
    }

    private func openHeader(
        context: DecodeContext,
        packet: inout Packet,
        bytes: inout PacketBytes,
        protector: inout Protector
    ) -> Bool {
        if context.isVersionSent, let dcid = packet.destinationConnectionID {
            protector.deriveInitialSecrets(destinationCID: dcid)
        }

        if let keystate = packet.keyState,
            !protector.openKeyReady(for: keystate)
                || (!context.isConnected && (keystate == .phase0 || keystate == .phase1))
        {
            if keystate == .initial || keystate == .earlyData {
                log.debug("Not queueing INITIAL/0-RTT packets")
                return false
            }
            log.debug(
                "Either encryption level \(keystate) not ready or not yet connected. Currently \(context.isConnected ? "connected" : "not connected"); queueing packet"
            )
            return false
        }

        do {
            var buffer = bytes.mutableSpan
            try protector.openHeader(&packet, buffer: &buffer)
        } catch {
            log.error("Packet number undecryptable")
            return false
        }

        return true
    }

    private func openPacket(
        packet: inout Packet,
        bytes: inout PacketBytes,
        context: DecodeContext,
        protector: inout Protector
    ) throws(QUICError) {
        if _slowPath(
            (context.connectionKeyState == .phase0 || context.connectionKeyState == .phase1)
                && (packet.keyState == .phase0 || packet.keyState == .phase1)
                && context.connectionKeyState != packet.keyState
                && (context.keyUpdateThreshold.map { UInt64(packet.number.value) >= $0 } ?? true)
        ) {
            // The peer's key update, unless the packet is forged: the next keys are only kept
            // once it opens (RFC 9001 Section 6.3).
            var buffer = bytes.mutableSpan
            try protector.openWithNextReadKeys(&packet, buffer: &buffer, currentKeyState: context.connectionKeyState)
            protector.commitKeyUpdate(currentKeyState: context.connectionKeyState)
            return
        }

        var buffer = bytes.mutableSpan
        try protector.open(&packet, buffer: &buffer)
    }

    private func validateDeserializationResult(
        _ result: DeserializationResult
    ) throws(QUICError) {
        guard result.isValid else {
            throw QUICError.packet(QUICPacketError.deserializationError)
        }
    }

    package func parseTag(bytes: inout PacketBytes) -> [UInt8]? {
        // The endpoint identifies a received datagram as a stateless reset by comparing the last 16 bytes
        // of the datagram with all Stateless Reset Tokens associated with the remote address on which the datagram was received.
        //
        // Parse the entire payload and only extract the last 16 bytes to set as the tag
        let length = bytes.unclaimedLength
        if length >= Constants.statelessResetTokenSize {
            var tag: [UInt8] = []
            let cursor = length - Constants.statelessResetTokenSize
            let result = Deserializer.deserialize(&bytes, claim: false) { read throws(DeserializationError) in
                try read.skip(cursor)  // Move the cursor in the frame to where the SRT starts
                try read.buffer(&tag, length: Constants.statelessResetTokenSize)
            }
            do {
                try validateDeserializationResult(result)
            } catch {
                return nil
            }
            // We only need the last 16 bytes specifically for the stateless reset token
            if tag.count >= Constants.statelessResetTokenSize {
                return tag
            }
        }
        return nil
    }
}

#endif
