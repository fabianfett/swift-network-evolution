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

#if QlogOutput && IMPORT_CRYPTO && !NETWORK_NO_SWIFT_QUIC && canImport(SwiftTLS)

import Foundation

// Only the SPI a driver outside SwiftNetwork has: no SwiftNetwork, no `@testable`.
@_spi(Essentials) @_spi(ProtocolProvider) import QUICStateMachine

#if EXPORT_SWIFTTLS
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) import SwiftTLS
#else
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) @_weakLinked internal import SwiftTLS
#endif

/// A driver of `QUICConnectionCore` writes its qlog through `QLog`'s SPI.
@available(Network 0.1.0, *)
final class QLogWriterTests: XCTestCase {
    private static func string(_ value: Any?) -> String? {
        value as? String
    }

    private static func int64(_ value: Any?) -> Int64? {
        (value as? NSNumber)?.int64Value
    }

    func testADriverWritesTheTransportParametersAndPacketsOfAHandshake() throws {
        let directory = NSTemporaryDirectory() + "QLogWriterTests-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: directory) }

        var configuration = QUICConnectionCore.Configuration(tls: SwiftTLSOptions())
        configuration.recordsPacketEvents = true
        var pair = LockstepPair(clientConfiguration: configuration)
        let startTime = pair.now
        let qlog = QLog(
            configuration: QLogConfiguration(logTitle: "Writer", logDescription: "A handshake", logPath: directory),
            startTime: startTime
        )
        qlog.parametersSet(
            owner: .local,
            transportParameters: pair.client.localTransportParameters,
            timestamp: pair.now
        )
        pair.exchange()
        XCTAssertTrue(pair.client.isHandshakeConfirmed)
        qlog.parametersSet(
            owner: .remote,
            transportParameters: try XCTUnwrap(pair.client.peerTransportParameters),
            timestamp: pair.now
        )
        var packetEvents: [QUICConnectionCore.PacketEvent] = []
        while let packetEvent = pair.client.nextPacketEvent() {
            packetEvents.append(packetEvent)
            qlog.packetEvent(packetEvent)
        }
        XCTAssertTrue(packetEvents.contains { $0.kind == .sent })
        XCTAssertTrue(packetEvents.contains { $0.kind == .received })

        let path = try XCTUnwrap(qlog.writeFile(flowType: .client, connectionName: "C7"))
        XCTAssertEqual(path, directory + "/qlog_client_Writer_C7.qlog")
        let data = try XCTUnwrap(FileManager.default.contents(atPath: path))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(Self.string(root["qlog_version"]), "draft-01")
        XCTAssertEqual(Self.string(root["title"]), "Writer")
        let traces = try XCTUnwrap(root["traces"] as? [[String: Any]])
        XCTAssertEqual(traces.count, 1)
        let trace = try XCTUnwrap(traces.first)
        XCTAssertEqual((trace["vantage_point"] as? [String: Any])?["flow"] as? String, "client")
        let events = try XCTUnwrap(trace["events"] as? [[Any]])
        XCTAssertEqual(events.count, 2 + packetEvents.count)
        guard events.count == 2 + packetEvents.count else { return }

        // Each event is [time in ms, category, type, data].
        for (event, owner) in zip(events, ["local", "remote"]) {
            XCTAssertEqual(Self.string(event[1]), "TRANSPORT")
            XCTAssertEqual(Self.string(event[2]), "PARAMETERS_SET")
            let parameters = try XCTUnwrap(event[3] as? [String: Any])
            XCTAssertEqual(Self.string(parameters["owner"]), owner)
            XCTAssertNotNil(Self.string(parameters["initial_source_connection_id"]))
            XCTAssertNotNil(Self.int64(parameters["initial_max_data"]))
        }
        for (event, packetEvent) in zip(events.dropFirst(2), packetEvents) {
            let category: String
            let type: String
            switch packetEvent.kind {
            case .sent: (category, type) = ("TRANSPORT", "PACKET_SENT")
            case .received: (category, type) = ("TRANSPORT", "PACKET_RECEIVED")
            case .lost: (category, type) = ("RECOVERY", "PACKET_LOST")
            }
            XCTAssertEqual(Self.int64(event[0]), startTime.duration(to: packetEvent.time).milliseconds)
            XCTAssertEqual(Self.string(event[1]), category)
            XCTAssertEqual(Self.string(event[2]), type)
            let packet = try XCTUnwrap(event[3] as? [String: Any])
            let header = try XCTUnwrap(packet["header"] as? [String: Any])
            XCTAssertEqual(Self.string(header["packet_number"]), String(packetEvent.packetNumber))
            XCTAssertEqual(Self.int64(header["packet_size"]), Int64(packetEvent.size))
            XCTAssertEqual((packet["frames"] as? [Any])?.count, packetEvent.frames.count)
        }
        // The client's first Initial: CRYPTO with the ClientHello, padded.
        let first = try XCTUnwrap(events[2][3] as? [String: Any])
        XCTAssertEqual(Self.string(first["packet_type"]), "initial")
        let frames = try XCTUnwrap(first["frames"] as? [[String: Any]])
        XCTAssertEqual(frames.map { Self.string($0["frame_type"]) }, ["crypto", "padding"])
    }

    /// The file's top-level title and description are those of the configuration.
    func testTheFileHasTheTitleAndDescriptionOfTheConfiguration() throws {
        let directory = NSTemporaryDirectory() + "QLogWriterTests-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let configured = QLog(
            configuration: QLogConfiguration(logTitle: "Title", logDescription: "A description", logPath: directory),
            startTime: .zero
        )
        let path = try XCTUnwrap(configured.writeFile(flowType: .server, connectionName: "C1"))
        let root = try XCTUnwrap(
            JSONSerialization.jsonObject(with: try XCTUnwrap(FileManager.default.contents(atPath: path)))
                as? [String: Any]
        )
        XCTAssertEqual(Self.string(root["title"]), "Title")
        XCTAssertEqual(Self.string(root["description"]), "A description")

        // Without a description, the file has none.
        let untitled = QLog(configuration: QLogConfiguration(logPath: directory), startTime: .zero)
        let untitledPath = try XCTUnwrap(untitled.writeFile(flowType: .client, connectionName: "C2"))
        let untitledRoot = try XCTUnwrap(
            JSONSerialization.jsonObject(with: try XCTUnwrap(FileManager.default.contents(atPath: untitledPath)))
                as? [String: Any]
        )
        XCTAssertNil(untitledRoot["title"])
        XCTAssertNil(untitledRoot["description"])
    }

    func testWithoutAConfigurationNothingIsWritten() {
        let qlog = QLog(startTime: .zero)
        XCTAssertNil(qlog.writeFile(flowType: .server, connectionName: "C1"))
    }
}

#endif
